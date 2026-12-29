"""Relecture P1/P4, P3 et P5 sur les projections de C1. Bibliothèque standard."""
from pathlib import Path
import argparse
import csv
import hashlib
import io
import json
import math
import random
import statistics

HERE = Path(__file__).resolve().parent
PINS = {
    "p14/resultats/essais.csv": "ff1336fcf4dd9c3337f98dc9b5e6d4fc9e247ce10053437a2036c4c3e8ba8933",
    "p3/mesures.csv": "bcf69555f917a5414e13ddcc833908f91e498e6e324fad4dd147d6d3af7171a0",
    "p3/resultats/blocs.csv": "dc70efa847339124c4ca386af86d54edbdf7f97e19f76f0ca94e68a818fb961c",
    "p3/resultats/censure.csv": "cc544c495f236791895fd8654fb3154be274c75a68c186eb397dfeabb45cb5d1",
    "p5/out/contrastes.csv": "4935aabb1d16698ec05472328cd7daef598a4001dd8502c4594403a10b072607",
    "p5/out/cout.csv": "d14c763372b43ff17f58441a416826e62ee832d9ad668e2f02a45123974fb4cf",
    "p5/out/distribution.csv": "f3602027c16d4e59ac50ff7ab0b03f22bc6e1990216af7a1a344e4d8e4ce694e",
    "p5/out/paires.csv": "ded3866deb441e8145fbac8dfda6cd67682c937562377df1ac2f8d1972a7474d",
}
SOURCE = "227ba21209353ebd4ab29a9b8e71e8f1fffec189255779916464db689e5eb2a6"
SMALL = "985b36b43fa9c942760f426699709cc162ae0a7a8b8f9a84ad586cc14f08be8d"
U, A = "PeriodicUniform", "Adaptive"
LEVELS = ("High", "Medium", "Low")


def check(ok, *message):
    if not ok:
        raise ValueError(message)


def pinned(path, digest):
    b = path.read_bytes()
    check(hashlib.sha256(b).hexdigest() == digest, path.name)
    return b


def rows(data):
    return list(csv.DictReader(io.StringIO(data.decode("utf8"))))


def projection(root):
    """Le détail des GET hors bornes est ramené aux compteurs utiles."""
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    keys = "pair strategy slot post0 post1 first_read0 first_read1 last_trusted0 revoked1".split()
    w.writerow(keys + ["nominal", "between", "max_gap_ns", "n_gaps", "over_tau"])
    budgets = {r["pair"]: int(r["budget"]) for r in rows(pinned(
        root / "p5/out/paires.csv", PINS["p5/out/paires.csv"]))}
    for r in rows(pinned(root / "p5/series.csv", SOURCE)):
        t = [int(x.partition(":")[0]) for x in r["reads"].split()]
        window = [x for x in t if 0 <= x < 72_000_000_000]
        gaps = [b-a for a, b in zip(window, window[1:])]
        tau = (720 if r["strategy"] == U else 1080) * 10**9 // budgets[r["pair"]]
        check(t == sorted(t) and gaps, "dates GET")
        w.writerow([r[k] for k in keys] + [len(window), sum(0 <= x < int(r["finish"]) for x in t),
                   max(gaps), len(gaps), sum(x > tau for x in gaps)])
    return out.getvalue().encode()


def inputs(root):
    data = {}
    for rel, digest in PINS.items():
        local = pinned(HERE / "csv" / Path(rel).name, digest)
        if root:
            check(local == pinned(root / rel, digest), rel)
        data[Path(rel).stem] = rows(local)
    small = pinned(HERE / "csv/evenements.csv", SMALL)
    if root:
        check(small == projection(root), "projection de C1")
    data["events"] = rows(small)
    return data


def total(rr, k):
    return sum(int(x[k]) for x in rr)


def p14(rr):
    check(len(rr) == len({x["trial"] for x in rr}) == 100, "essais")
    for x in rr:
        check(x["linux"] == x["cri"] == x["linux_after_state"] and
              (x["verdict"] == "failed") == (x["running"] == "1" or x["linux"] == "1")
              and x["cpu"] == x["useful_capacity"] == "unmeasured", x["trial"])

    def subset(which):
        z = [x for x in rr if which(x)]
        result = {k: total(z, k) for k in (
            "running", "ready", "uid_other", "api_other", "linux_after_state",
            "linux_after_api", "linux_after_cri", "global_confirmed", "retry",
            "replacement_201", "first_ready_after_own_post", "status_409")}
        result.update(n=len(z), failed=sum(x["verdict"] == "failed" for x in z),
                      censored=len(z)-result["global_confirmed"],
                      failed_without_conflict=sum(x["verdict"] == "failed" and x["status_409"] == "0" for x in z))
        return result

    return {
        "total": subset(lambda x: True),
        "profiles": {p: subset(lambda x: p == ("long" if x["series"].endswith("long") else x["profile"]))
                     for p in ("default", "grace0", "sigterm", "long")},
        "both": sum(x["linux"] == x["running"] == "1" for x in rr),
        "runtime_only": sum(int(x["linux"]) > int(x["running"]) for x in rr),
        "running_only": [x["trial"] for x in rr if int(x["running"]) > int(x["linux"])],
    }


def p3(data):
    grid = {(int(r["block"]), int(r["size"]), int(r["workers"])): r
            for r in data["mesures"] if r["stage"] == "main"}
    check(len(grid) == 160, "grille")
    valid = [x for x in grid.values() if x["initial"] == "1"]
    z = [x for x in valid if x["size"] == "80"]
    out = dict(initial=len(valid), digests=total(valid, "size"), waves80=len(z),
               follow3=sum(float(x["mono_tail"]) >= 3 for x in valid),
               fully10=sum(x["c10"] == "80" for x in z), conflicts80=total(z, "conflicts"))
    by = {}
    for m in data["censure"]:
        workers = m["workers"]
        rr = [x for x in z if x["workers"] == workers]
        v = {k: total(rr, k) for k in ("early10", "c10", "c20", "c30", "c60", "revised_after10", "reappeared")}
        check(v["early10"] == v["c10"] + v["revised_after10"], workers)
        lo = 100 * v["c10"] / int(m["total"])
        hi = lo + 100 * int(m["invalid"]) * 80 / int(m["total"])
        check(len(rr) == int(m["valid"]) and (lo, hi) == (float(m["worst"]), float(m["best"])), workers)
        by[workers] = dict(v, waves=len(rr), n=total(rr, "size"), c10_pct_bounds=[lo, hi])
    out["workers"] = by
    checks = {int(r["block"]): r for r in data["blocs"] if r["view"] == "initial" and r["size"] == "80"}
    contrasts = {}
    for b in range(1, 11):
        u, a = grid[b, 80, 1], grid[b, 80, 8]
        if "0" in (u["initial"], a["initial"]):
            continue
        check(u["version"] == a["version"], b)
        for k in ("last_s", "cpu", "early10", "c10", "c20"):
            name = k if k in ("last_s", "cpu") else k + "_pp"
            v = (float(a[k])-float(u[k])) * (1 if name == k else 100/80)
            check(abs(v-float(checks[b][name])) < 1e-8, b, name)
            contrasts.setdefault(name, []).append(round(v, 9))
    check(len(checks) == len(contrasts["last_s"]) == 9, "blocs")
    out["eight_minus_one"] = {k: dict(n=len(v), median=statistics.median(v), rank2=sorted(v)[1],
        rank8=sorted(v)[-2], negative=sum(x < 0 for x in v), positive=sum(x > 0 for x in v))
        for k, v in contrasts.items()}
    return out


def paired_bounds(values):
    rng = random.Random(20261229)
    n = len(values)
    draws = [rng.choices(values, k=n) for _ in range(5000)]
    lo = sorted(sum(t[0] for t in s) / (n * 1e9) for s in draws)
    hi = sorted(sum(t[1] for t in s) / (n * 1e9) for s in draws)
    return dict(n=n, lo=statistics.mean(t[0] for t in values)/1e9,
                hi=statistics.mean(t[1] for t in values)/1e9, ci_low=lo[124], ci_high=hi[4874],
                negative=sum(t[1]<0 for t in values), positive=sum(t[0]>0 for t in values))


def p5(data, budget):
    pairs = [x for x in data["paires"] if int(x["budget"]) == budget]
    order = [x["pair"] for x in pairs]
    cost = {(x["pair"], x["strategy"]): x for x in data["cout"] if int(x["budget"]) == budget}
    check(len(order) == len(set(order)) == 30 and len(cost) == 60, budget)
    events = [x for x in data["events"] if x["pair"] in order]
    counts = {(x["level"], x["strategy"]): x for x in data["distribution"] if int(x["budget"]) == budget}
    check(len(events) == len({(x["pair"],x["slot"],x["strategy"]) for x in events}) == 720, budget)
    series = {}
    mismatches = []
    for arm in (U, A):
        for p in order:
            z = [x for x in events if x["pair"] == p and x["strategy"] == arm]
            c = cost[p, arm]
            check(len(z)==12 and all(int(c[k]) == total(z,k) for k in ("nominal","between")), p)
            if c["increments"] != c["nominal"]:
                mismatches.append({k:c[k] for k in ("design","strategy","nominal","increments","between")})
        series[arm] = {}
        for level in LEVELS:
            z = [x for x in events if x["strategy"] == arm and x["slot"].split("-")[0].title() == level]
            for x in z:
                post0,post1,t0,t1 = (int(x[k]) for k in ("post0","post1","last_trusted0","revoked1"))
                x["bounds"] = (max(0,t0-post1),t1-post0)
                check(0<=post0<=post1<=int(x["first_read1"])<=t1 and t0<=t1, "bornes")
            s = dict(n=len(z), gets=total(z,"nominal"), closed_gaps=total(z,"n_gaps"),
                     over_tau=total(z,"over_tau"), maximum_gap=max(int(x["max_gap_ns"]) for x in z)/1e9,
                     yes10=sum(x["bounds"][1]<=10**10 for x in z),
                     late5=sum(x["bounds"][0]>5*10**9 for x in z),
                     maybe_late5=sum(x["bounds"][1]>5*10**9 for x in z))
            check(len(z)==120 and all(float(counts[level, arm][k])==v for k,v in s.items()), arm, level)
            series[arm][level] = s
    def aggregate(p, arm, level):
        z=[x["bounds"] for x in events if x["pair"]==p and x["strategy"]==arm and x["slot"].startswith(level.lower()+"-")]
        check(len(z)==4,p)
        return tuple(sum(t[i] for t in z)/4 for i in (0,1))
    by_pair={}
    for pair in pairs:
        p=pair["pair"]
        vv={}
        for level in LEVELS:
            a,u=aggregate(p,A,level),aggregate(p,U,level)
            vv[level]=(a[0]-u[1],a[1]-u[0])
        gain=vv["High"][1]<0
        loss=vv["Low"][0]>0
        check(all(pair[k]==str(v) for k,v in dict(h_gain=gain,l_loss=loss,both=gain and loss).items()),p)
        for key,w in (("equal",(1,1,1)),("high_weight",(6,3,1))):
            vv[key]=tuple(sum(vv[g][i]*coeff for g,coeff in zip(LEVELS,w))/sum(w) for i in (0,1))
        by_pair[p]=vv
    effects={}
    for level in (*LEVELS,"equal","high_weight"):
        values=[by_pair[p][level] for p in order]
        z=paired_bounds(values)
        target,=[x for x in data["contrastes"] if int(x["budget"])==budget and
                  x["sample"]=="all" and x["utility"]==level and x["metric"]=="api"]
        check(all(abs(float(target[k])-v)<1e-8 for k,v in z.items()), budget,level)
        effects[level]=z
    totals={arm:sum(x["gets"] for x in series[arm].values()) for arm in (U,A)}
    return dict(pairs=len(order), events=len(events), mismatch=mismatches, gets=totals,
                retried_pairs=sum(any(cost[p,arm]["retry"]!="0" for arm in (U,A)) for p in order),
                certain_tradeoff=sum(x["both"]=="True" for x in pairs), arm=series, adaptive_minus_uniform_s=effects)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--c1", type=Path, help="copie de référence pour une vérification additionnelle")
    parser.add_argument("--stdout", action="store_true", help="produire le JSON calculé sur stdout")
    args=parser.parse_args()
    data=inputs(args.c1)
    result=dict(p14=p14(data["essais"]), p3=p3(data), p5={str(b):p5(data,b) for b in (120,180)})
    raw=json.dumps(result,sort_keys=True,ensure_ascii=False,indent=2,allow_nan=False)+"\n"
    if args.stdout:
        print(raw,end="")
    else:
        check(raw.encode()==(HERE/"results.json").read_bytes(),"résultats divergents")
        print("P1/P4, P3 et P5, entrées et recalculs conformes")


if __name__=="__main__":
    main()

