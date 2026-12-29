"""Audit indépendant d'un préfixe scellé. Lit uniquement GET, jamais d'écriture sur les sources."""
import argparse
from collections import Counter, defaultdict
import csv
import datetime as dt
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import random
import re
import runpy
import statistics
import sys

ZERO = "0"*64
REG = "trg.aks.watchdog/1"
SEG = "trg.aks.segments/1"
STATUSES = ("favorable", "defavorable", "censure", "inconclusif", "invalide")
MAX, CHUNK = 5 << 20, 4 << 20
KEYS = ("version", "famille", "serie", "version_source")
FIELDS = ("prevu", "tente", "recevable", "favorable", "defavorable", "censure", "inconclusif",
          "restant", "non_resolu")


def demand(ok):
    if not ok:
        raise ValueError("preuve absente ou contradictoire")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(s):
    demand(isinstance(s, str) and re.fullmatch("[0-9a-f]{64}", s))
    return s


def label(s):
    demand(isinstance(s, str) and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,126}", s)
           and not s.endswith("."))
    return s


def pack(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def unique(items):
    obj = dict(items)
    demand(len(obj) == len(items))
    return obj


def doc(raw):
    answer = json.loads(raw, object_pairs_hook=unique)
    demand(type(answer) is dict and pack(answer) == raw)
    return answer


def inflate(data, cap):
    demand(0 < len(data) <= MAX)
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(cap+1)
    demand(0 < len(raw) <= cap)
    return raw


class Mirror:
    def __init__(self, path):
        self.home = Path(path).resolve(strict=True)
        demand(self.home.is_dir())

    def get(self, key):
        p = self.home.joinpath(*(label(s) for s in key.split("/")))
        demand(p.resolve(strict=True) == p and p.is_file() and 0 < p.stat().st_size <= MAX)
        return p.read_bytes()


def coordinates(ids):
    names = ("campaign", "version", "block", "trial", "attempt")
    demand(set(ids) == set(names))
    return "trg/v1/" + "/".join(label(ids[key]) for key in names)


def stamp(now):
    demand(type(now) is int)
    return dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def seconds(z):
    n = int(dt.datetime.strptime(z, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp())
    demand(stamp(n) == z)
    return n


def parse_plan(raw, expected):
    demand(pin(expected) == sha(raw))
    result, known = [], set()
    part, count = 0, 0
    for i, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        row = json.loads(line, object_pairs_hook=unique)
        for key in ("id", "bloc", *KEYS):
            label(row[key])
        demand(row["id"] not in known and type(row["ordre"]) is int and row["ordre"] == i)
        known.add(row["id"])
        current = row["tranche"]
        demand(type(current) is int and current > 0 and current in (part, part+1))
        count = count+1 if current == part else 1
        demand(count <= 3 and row.get("rang", count) == count)
        part = current
        result.append(row)
    demand(result)
    return result


class Archive:
    def __init__(self, stores, campaign, plan_pin, head):
        self.a, self.b, self.state = stores
        demand(self.a is not self.b)
        self.campaign = label(campaign)
        self.pin, self.head = pin(plan_pin), pin(head)
        self.control = "trg/control/v1/" + campaign + "/"
        self.claimed = defaultdict(list)
        self.interrupted, self.closed, self.measures = [], {}, {}

    def both(self, key):
        a = self.a.get(key)
        demand(a == self.b.get(key) and 0 < len(a) <= MAX)
        return a

    def stream(self, ids, digest, consume):
        prefix = coordinates(ids)
        commit = self.state.get(prefix + "/commit.json")
        demand(commit == pack(dict(schema=SEG, ids=ids, manifest_sha256=pin(digest), replicas=2)))
        body = self.both(prefix + "/manifest.json")
        demand(sha(body) == digest)
        obj = doc(body)
        spec = obj["stream"]
        count = spec["count"]
        demand(type(count) is int and 1 <= count <= 9999999)
        checksum = hashlib.sha256()
        size, previous = 0, ZERO
        for seq in range(1, count+1):
            payload = self.both(prefix + f"/segments/{seq:08d}.gz")
            plain = inflate(payload, CHUNK)
            entry = self.both(prefix + f"/journal/{seq:08d}.json")
            demand(entry == pack(dict(schema=SEG, ids=ids, seq=seq, previous=previous,
                                      plain_bytes=len(plain), plain_sha256=sha(plain),
                                      bytes=len(payload), sha256=sha(payload))))
            previous = sha(entry)
            checksum.update(plain)
            size += len(plain)
            consume(plain)
        expected = dict(count=count, bytes=size, sha256=checksum.hexdigest())
        demand(body == pack(dict(schema=SEG, ids=ids, complete=True, stream=expected,
                                 journal_sha256=previous)))
        return expected

    def history(self, seal):
        cursor = self.head
        items = []
        n = seal["committed_events"]
        demand(type(n) is int and 1 <= n <= 1000000)
        for pos in range(n, 0, -1):
            key = self.control + f"events/{pos:012d}/{pin(cursor)}.json"
            data = self.both(key)
            demand(sha(data) == cursor)
            item = doc(data)
            demand(set(item) == {"event","after"})
            items.append((cursor, item["event"], item["after"]))
            cursor = item["event"]["prev"]
        demand(cursor == ZERO)
        return reversed(items)

    def verify(self, reader):
        initial = self.state.get("watchdog.json")
        current = doc(initial)
        demand(current["stop"] is True and current["head"] == self.head and current["plan"] == self.pin
               and current["campaign"] == self.campaign and current["schema"] == REG)
        self.rows = parse_plan(inflate(self.both(self.control + "plan/" + self.pin + ".gz"), 32 << 20), self.pin)
        key = self.control+"seals/"+self.head+".json"
        seal = self.both(key)
        prev = None
        for cursor, event, after in self.history(doc(seal)):
            if not prev:
                demand(event["op"] == "init" and event["campaign"] == self.campaign and
                       event["plan"] == self.pin and event["prev"] == ZERO)
                s = stamp(event["at"])
                end = seconds(event["limit"])
                demand(event["at"]+20 < end)
                w = dict(schema=REG, campaign=self.campaign, plan=self.pin, total=len(self.rows),
                         utcLimit=event["limit"], progressUTC=s, progress=0, stop=False,
                         leaseUTC=stamp(min(event["at"]+600, end)), updatedUTC=s, phase="idle", seq=1,
                         epoch=0, owner=None, active=None, batch=None)
            else:
                w = self.transition(prev, event, reader)
            demand(pack(w) == pack(after))
            prev = dict(w, head=cursor)
        demand(pack(prev) == initial == self.state.get("watchdog.json"))
        counts = Counter(item["verdict"] for item in self.closed.values())
        demand(seal == pack(dict(schema=REG, campaign=self.campaign, plan=self.pin, head=self.head,
                                 committed_events=prev["seq"], covered=len(self.closed), planned=len(self.rows),
                                 interrupted=len(self.interrupted), unresolved=prev["active"],
                                 verdicts=dict(counts), phase=prev["phase"])))
        self.last = prev
        return self

    def transition(self, prev, event, reader):
        now, op = event["at"], event["op"]
        s = stamp(now)
        demand(event["prev"] == prev["head"] and prev["phase"] != "closed"
               and now >= seconds(prev["updatedUTC"]) and prev["progress"] == len(self.closed))
        w = {k: v for k,v in prev.items() if k != "head"}
        w.update(seq=w["seq"]+1, updatedUTC=s)
        end, lease = seconds(w["utcLimit"]), seconds(w["leaseUTC"])
        row = self.rows[w["progress"]]
        if op == "stop":
            label(event["reason"])
            demand(not w["stop"])
            w.update(phase="stopped", stop=True, leaseUTC=s, owner=None)
            return w
        actor = pin(event["owner"])
        demand(actor != ZERO and now+20 < end)
        if op in ("resume", "acquire"):
            if op == "resume":
                demand((w["stop"] or now >= lease) and event["arm"] == sha(pack(prev))
                       and event["interrupted"] == w["active"])
                if w["active"]:
                    self.interrupted.append(w["active"])
            else:
                demand(w["phase"] == "idle" and now+20 < lease and not w["stop"]
                       and w["owner"] is None and w["active"] is None)
            w.update(phase="leased", owner=actor, epoch=w["epoch"]+1, active=None,
                     batch=row["tranche"], stop=False, leaseUTC=stamp(min(now+120, end)))
            return w
        demand(not w["stop"] and now+20 < lease and actor == w["owner"]
               and w["phase"] == "leased" and w["batch"] == row["tranche"])
        w["leaseUTC"] = stamp(min(now+120, end))
        if op == "heartbeat":
            return w
        if op == "release":
            demand(w["active"] is None)
            w.update(phase="idle", owner=None, batch=None, leaseUTC=stamp(min(now+600, end)))
            return w
        if op == "claim":
            demand(w["active"] is None)
            attempt = "a%08d-%08d" % (w["epoch"], row["ordre"])
            w["active"] = dict(campaign=self.campaign, version=row["version"], block=row["bloc"],
                               trial=row["id"], attempt=attempt)
            self.claimed[row["id"]].append((attempt, now))
            return w
        demand(op == "finish" and w["active"] and event["ids"] == w["active"] and
               event["verdict"] in STATUSES and row["id"] not in self.closed)
        trace = reader(row, event["ids"], self.pin)
        spec = self.stream(w["active"], event["manifest"], trace.feed)
        self.measures[row["id"]] = trace.close(event["verdict"])
        self.closed[row["id"]] = dict(verdict=event["verdict"], manifest=event["manifest"],
                                      stream=spec["sha256"], attempt=w["active"]["attempt"],
                                      duree_s=now-self.claimed[row["id"]][-1][1])
        w.update(progress=len(self.closed), active=None, progressUTC=s)
        if len(self.closed) == len(self.rows):
            w.update(phase="closed", stop=True, leaseUTC=s, batch=None, owner=None)
        elif self.rows[w["progress"]]["tranche"] != w["batch"]:
            w.update(phase="idle", batch=None, owner=None, leaseUTC=stamp(min(now+600, end)))
        return w


class Opaque:
    """L'intégrité d'octets scellés n'est pas un verdict scientifique."""
    def __init__(self, row, ids, plan_pin):
        pass

    def feed(self, chunk):
        pass

    def close(self, declared):
        return None


def counts(state, selection, declared):
    closed = state.closed
    n = len(selection)
    tried = sum(bool(state.claimed.get(t["id"])) for t in selection)
    results = Counter()
    for t in selection:
        k = t["id"]
        if k not in closed:
            continue
        if declared:
            result = closed[k]["verdict"]
        else:
            result = state.measures[k]
            demand(result is None or result in STATUSES and result == closed[k]["verdict"])
        results[result] += 1
    admissible = sum(results[r] for r in STATUSES[:3])
    return dict(zip(FIELDS, (n, tried, admissible, results["favorable"], results["defavorable"],
                              results["censure"], tried-admissible, n-tried, n-admissible), strict=True))


def coverage(state, declared=False):
    groups = defaultdict(list)
    for row in state.rows:
        groups[tuple(row[k] for k in KEYS)].append(row)
    for key, items in sorted(groups.items()):
        yield {**dict(zip(KEYS, key)), **counts(state, items, declared)}


def batches(state):
    groups = defaultdict(list)
    for r in state.rows:
        groups[r["tranche"]].append(r)
    for batch, items in groups.items():
        total = sum(len(state.claimed.get(t["id"], ())) for t in items)
        closes = sum(t["id"] in state.closed for t in items)
        interruptions = sum(a["trial"] in {t["id"] for t in items} for a in state.interrupted)
        unresolved = total - closes - interruptions
        demand(unresolved in (0, 1) and len(items) <= 3)
        yield dict(tranche=batch, commandes=total, terminees=closes, interrompues=interruptions,
                   ouvertes=unresolved, **counts(state, items, True))


def positions(state):
    for t in state.rows:
        key = t["id"]
        end = state.closed.get(key, {})
        claims = state.claimed.get(key, [])
        yield dict(ordre=t["ordre"], tranche=t["tranche"], id=key, tentatives=len(claims),
                   premiere_cloturee=int(bool(end) and len(claims) == 1),
                   verdict_declare=end.get("verdict",""), verdict_rejoue=state.measures.get(key) or "",
                   duree_administrative_s=end.get("duree_s",""), manifeste=end.get("manifest",""),
                   flux_sha256=end.get("stream",""))


def contrasts(rows):
    # Contrastes du coût d'exploitation administratif. Une entrée du tirage = un bloc entier.
    groups = defaultdict(lambda: defaultdict(list))
    for r in rows:
        kind, series, stimulus = r["famille"], r["serie"], r["stimulus"]
        if kind == "principal_31":
            groups[(series, 310129)][r["bloc"]].append((stimulus["backend"], r["id"]))
        elif kind == "bg_nominal":
            groups[("BG", 311974)][r["bloc"]].append((stimulus["arm"], r["id"]))
        elif kind == "charge":
            groups[("charge", 310129)][r["bloc"]].append((stimulus["condition"], r["id"]))
        elif kind in ("panne_31", "temoin_panne_31"):
            name = "panne-"+stimulus["backend"]+"-"+stimulus["scenario"]
            groups[(name, 310129)][r["paire"]].append(("incident" if stimulus["injection"]
                                                       else "temoin", r["id"]))
        elif kind in ("historique_31", "apparie_historique") and r["paire"]:
            key = "version-"+series
            arm = "multi" if kind == "historique_31" else "historique"
            groups[(key, 20261227)][stimulus["block"]].append((arm, r["id"]))
    for (name, seed), units in sorted(groups.items()):
        if name in ("P2","P14"):
            pairs = [("C","B"),("C","A"),("B","A")]
        elif name == "BG":
            pairs = [("E","R")]
        elif name == "charge":
            pairs = [("full","base"),("monitor","base")]
        elif name.startswith("panne-"):
            pairs = [("incident","temoin")]
        else:
            pairs = [("multi","historique")]
        for plus, minus in pairs:
            yield name, seed, plus, minus, units


def percentile(values, p):
    i = p*(len(values)-1)
    lo, hi = math.floor(i), math.ceil(i)
    return values[lo] + (i-lo)*(values[hi]-values[lo])


def bootstrap(state):
    for name, seed, plus, minus, units in contrasts(state.rows):
        for first in (False, True):
            values = []
            for members in units.values():
                if any(k not in state.closed or first and len(state.claimed[k]) != 1 for _, k in members):
                    continue
                by_arm = defaultdict(list)
                for arm, k in members:
                    by_arm[arm].append(state.closed[k]["duree_s"])
                demand(len(by_arm[plus]) == len(by_arm[minus]) > 0)
                values.append(statistics.median(a-b for a, b in zip(by_arm[plus], by_arm[minus])))
            lo = hi = ""
            if len(values) >= 2:
                rng = random.Random(seed)
                draw = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(5000))
                lo, hi = percentile(draw, .025), percentile(draw, .975)
            yield dict(groupe=name, bras=plus, reference=minus, premiere_seulement=int(first),
                       blocs_prevus=len(units), blocs_complets=len(values), manquants=len(units)-len(values),
                       delta_median_s=statistics.median(values) if values else "", p025_s=lo, p975_s=hi,
                       graine=seed, tirages=5000 if lo != "" else 0)


def table(entries):
    data = list(entries)
    if not data:
        return b""
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=list(data[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(data)
    return out.getvalue().encode()


def files(state):
    parts = list(batches(state))
    demand(sum(t["terminees"] for t in parts) == state.last["progress"])
    demand(sum(t["ouvertes"] for t in parts) == int(state.last["active"] is not None))
    demand(sum(t["interrompues"] for t in parts) == len(state.interrupted))
    durations = [e["duree_s"] for e in state.closed.values()]
    summary = dict(schema="trg.aks.seal-audit/1", plan=state.pin, head=state.head,
                   phase=state.last["phase"], evenements=state.last["seq"],
                   tranches=len(parts), tranches_closes=sum(p["terminees"] == p["prevu"] for p in parts),
                   clotures=len(state.closed), interruptions=len(state.interrupted),
                   ouvertes=int(state.last["active"] is not None),
                   duree_administrative_mediane_s=statistics.median(durations) if durations else None,
                   declares=counts(state, state.rows, True), rejoues=counts(state, state.rows, False),
                   note="Durée administrative claim→finish en secondes. Aucun délai technique de révocation déduit.")
    return {"resume.json": pack(summary)+b"\n", "tranches.csv": table(parts),
            "coverage-registre.csv": table(coverage(state, True)),
            "coverage-rejeu.csv": table(coverage(state)), "positions.csv": table(positions(state)),
            "bootstrap-administratif.csv": table(bootstrap(state))}


def output(destination, material):
    destination.mkdir(mode=0o700, exist_ok=False)
    digests = []
    for name, body in sorted(material.items()):
        with (destination/name).open("xb") as f:
            f.write(body)
        digests.append(sha(body)+"  "+name+"\n")
    with (destination/"SHA256SUMS").open("xb") as f:
        f.write("".join(digests).encode("ascii"))


def main():
    parser = argparse.ArgumentParser(description="Contrôle indépendant après scellement sur Azure")
    parser.add_argument("plan")
    parser.add_argument("head")
    parser.add_argument("dest", type=Path)
    parser.add_argument("--campaign", default=os.environ.get("TRG_CAMPAIGN"))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--mirrors", nargs=3, metavar=("A", "B", "STATE"))
    mode.add_argument("--storage", type=Path)
    args = parser.parse_args()
    demand(os.name == "posix" and not args.dest.exists())
    if args.mirrors:
        stores = [Mirror(p) for p in args.mirrors]
        roots = {s.home for s in stores}
        demand(len(roots) == 3 and not any(args.dest.resolve().is_relative_to(root) for root in roots))
    else:
        module = (args.storage/"blob.py").resolve(strict=True)
        demand(module == (Path(__file__).resolve().parents[1]/"storage"/"blob.py").resolve(strict=True))
        stores = runpy.run_path(str(module))["stores"](os.environ.get("TRG_IDENTITY","wi"))
    archive = Archive(stores, args.campaign, args.plan, args.head).verify(Opaque)
    material = files(archive)
    output(args.dest, material)
    print("AUDIT_OK", len(archive.rows), len(archive.closed), len(archive.interrupted))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("AUDIT_REFUS")

