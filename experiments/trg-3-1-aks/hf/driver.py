# SPDX-License-Identifier: Apache-2.0
"""ACR uniquement. Transformer dans /p5 trois sources HC épinglées.

Le témoin HF utilise le stimulus complet de H31, sans nouvelle position
principale. Le rang physique réservé r01 dans les deux namespaces HC est
distinct de l'emplacement H31. Aucun artefact du lot HC ne peut être repris.
Le Dockerfile fournit séparément le binaire, son empreinte et dual.py pour hf/.
"""
import hashlib
from pathlib import Path
import sys

ROOT = Path("/p5")
INPUTS = {
    "arm.py": "f29c17071d114ffa40736475fd9d14cdcf2fe2ce5265be82d9744ae8019fb656",
    "plan.py": "6bd2ca0dc539e1a8e84c462456a595a2e5189499fa57f157cf624515def49236",
    "run.py": "d45c04e285676abda4b96df70e61d54584b790d9a620f428c1e29343c2496246",
}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def once(src, before, after):
    require(src.count(before) == 1, "unexpected HC marker " + before[:40])
    return src.replace(before, after, 1)


def section(src, begin, end, replacement):
    require(src.count(begin) == src.count(end) == 1, "unexpected HC section")
    i = src.index(begin)
    j = src.index(end, i + len(begin))
    return src[:i] + replacement + src[j:]


def plan_view(src):
    # Keep the complete 420-row reference and all twelve event times.
    src = section(src, "def batch(", "def _p5(", '''def batch(start, stop, *, retry_sha256=None):
    """HF uniquement. Le nom du mot-clé provient du moteur de rendu HC.
    Il identifie le reçu acquis de hc/r04. Aucune reprise H31 n'est admise.
    L'empreinte seule ne donne aucune autorisation de mesure.
    """
    check(type(start) is int and type(stop) is int and start == stop == 1, "rang de contrôle HF")
    check(isinstance(retry_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", retry_sha256)
          and retry_sha256 != "0"*64, "référence r04 requise")
    return [first_pair()]


''')
    src = once(src, '    check(batch(2, 4) == _pairs()[1:4] and batch(60, 60) == _pairs()[-1:], "sélection HC")',
               '    _hf_selection_checks()')
    return once(src, "def main():", '''def _hf_selection_checks():
    # Identifiants de test en mémoire, jamais utilisés pour un départ.
    test = "1" * 64
    check(batch(1, 1, retry_sha256=test) == [first_pair()], "sélection HF")
    for lo, hi, pin in ((2, 4, test), (60, 60, test), (True, 1, test), (1, 2, test),
                        (1, 1, None), (1, 1, "0"*64), (1, 1, "1"*63)):
        try:
            batch(lo, hi, retry_sha256=pin)
        except ValueError:
            continue
        raise ValueError("sélection hors contrôle HF")


def main():
    _hf_selection_checks()''')


def arm_view(src):
    src = once(src, "type(rank) is int and 1 <= rank <= 60 and campaign == CAMPAIGN",
               "type(rank) is int and rank == 1 and campaign == CAMPAIGN")
    src = once(src, 'expected = "hc" +', 'expected = "hf" +')
    src = section(src, "        require(1 <= self.first <= rank", '        require(re.fullmatch("[a-z0-9](?:',
                  '''        require(self.first == self.last == rank == 1, "hf_rank")
        previous = os.environ.get("HC_PREVIOUS_SHA256", "")
        require(re.fullmatch(r"[0-9a-f]{64}", previous) and previous != "0"*64,
                "hf_r04_receipt_required")
''')
    # The unfiltered inventory is important. A fifth rank, unknown owner,
    # already-used target, partial previous rank or a status reset is fatal.
    src = once(src, '1 <= int(tag[1:]) <= self.last', '1 <= int(tag[1:]) <= 4')
    src = once(src, 'require(n < self.rank or not item.get("status"), "stale_rank")',
               '''require(self.rank == 1 and (
                (n == 1 and not item.get("status")) or
                (2 <= n <= 4 and type(item.get("status")) is dict and bool(item["status"]))
            ), "hf_status_partition")''')
    return section(src, "        require(all(n == 12 for n in counts.values())",
                   "        raw = json.dumps(sorted(records)",
                   '''        require(counts == {"r01":12, "r02":12, "r03":12, "r04":12}
                and len([k for k in self.pins if k[0] == "ArtifactTrustAssessment"]) == 12,
                "incomplete_rank")
''')


LINK = '''def start_link(batch):
    """Reconstruct H31 -> HC 02 -> 03 -> 04 from both accounts, without listing."""
    need(batch["first"] == batch["last"] == 1, "hf_batch")
    seed = "7a8b08dac5c7984dffa598dcbb3af992f84b97e670fc3d20051df46a5439811a"
    pin = batch["previous_sha256"]
    need(re.fullmatch("[a-f0-9]{64}", pin) and pin not in ("0"*64, seed), "hf_r04_pin")
    boundary = group = host_id = child = None
    for rank in (4, 3, 2, 1):
        key = "h31" if rank == 1 else f"hc/r{rank:02d}"
        link, opened, result = predecessor(key, rank, pin)
        if child is not None:
            need(child == link, "hf_link")
        if rank == 1:
            need(pin == seed and opened["revision"] == "2804b082d4c4b62751364893ca5f8816602b9efb",
                 "hf_h31_pin")
            break
        need(opened["revision"] == "f83d35977e26197181588467abc2880632b45f7d"
             and opened["batch"] == result["batch"] and opened["predecessor"] == result["predecessor"],
             "hf_prior_identity")
        if rank == 4:
            boundary = link
            group, host_id = opened["batch"], opened["identity"]
            need(group["first"] == 2 and group["last"] == 4 and group["previous_sha256"] == seed,
                 "hf_prior_batch")
        need(opened["batch"] == group and opened["identity"] == host_id, "hf_prior_pod")
        child = result["predecessor"]
        pin = child["sha256"]
        need(re.fullmatch("[a-f0-9]{64}", pin) and (rank != 2 or pin == seed), "hf_prior_hash")
    return boundary


'''


def run_view(src):
    src = section(src, '"""AKS TRG 3.1 P5,', 'Private replay:', '''"""Paire de contrôle HF hors des 420 positions. /p5/run.py, un processus.
HC_FIRST=HC_LAST=1, HC_PREVIOUS_SHA256=SHA-256 du résultat scellé hc/r04.
La campagne de déploiement, les clés de filiation du stimulus et le schéma
restent compatibles HC. Les preuves appartiennent uniquement à hf/r01.

''')
    src = once(src, 'BASE = Path("/evidence/hc")', 'BASE = Path("/evidence/hf")')
    src = section(src, '    need(re.fullmatch(r"(?:(?:hc[ua]', '    keep(ROOT / name, raw)',
                  r'''    need(ROOT == BASE / "r01" and re.fullmatch(
        r"(?:opening|result|clock(?:-pre)?)\.json|hf[au]01/(?:plan\.json|result\.json|"
        r"evidence\.json\.gz(?:\.[0-9]{3})?)", name) and 0 < len(raw) <= LIMIT, "blob_scope")
''')
    src = once(src, 'dual.put("hc/" + ROOT.name + "/" + name, raw)', 'dual.put("hf/r01/" + name, raw)')
    src = once(src, 'attempts = [dict(attempt="hc" +', 'attempts = [dict(attempt="hf" +')
    src = once(src, 'first <= last <= first + 2 and re.fullmatch("[a-f0-9]{64}", pin)',
               'first == last == 1 and pin != "0"*64 and re.fullmatch("[a-f0-9]{64}", pin)')
    src = once(src, '    need(file_sha(BINARY) == pin and sys.version_info[:3] == (3,12,16), "runtime_pin")',
               '''    need(rank == 1 and pair == p5.plan(accelerated=True)[0], "hf_control_only")
    need(pin != "b621001d71ef5f8763471735b34376b952d5692209dd841d9dbf73b01d9edae7", "old_hc_binary")
    need(file_sha(BINARY) == pin and sys.version_info[:3] == (3,12,16), "runtime_pin")''')
    src = section(src, '    need(re.fullmatch(r"(?:h31/', '    tenant, stores = dual._config()',
                  r'''    need(re.fullmatch(r"(?:h31/(?:h31[ua]01/)?|hc/r(0[234])/(?:hc[ua]\1/)?|"
                      r"hf/r01/(?:hf[ua]01/)?)(?:opening|result)\.json", name), "predecessor_scope")
    need(type(expected) is str and re.fullmatch("[0-9a-f]{64}", expected), "receipt_pin")
''')
    src = once(src, 'def predecessor(prefix, rank, pin, *, retry=False):',
               'def predecessor(prefix, rank, pin):')
    src = once(src, '    campaign = "trg31-" + ns', '''    campaign = "trg31-" + ns
    stem = "hf" if prefix == "hf/r01" else ns
    need((prefix in ("hf/r01", "h31") and rank == 1)
         or (2 <= rank <= 4 and prefix == f"hc/r{rank:02d}"), "receipt_rank")''')
    src = once(src, 'expected = [ns + ("u"', 'expected = [stem + ("u"')
    src = once(src, 'and [x["strategy"] for x in obj["attempts"]] == pair["order"], "predecessor_identity")',
               '''and [x["strategy"] for x in obj["attempts"]] == pair["order"]
             and all(x["namespace"] == campaign + "-" + ("u" if x["strategy"] == "PeriodicUniform" else "a")
                     for x in obj["attempts"]), "predecessor_identity")''')
    src = section(src, "    if retry:\n", '    need(prior["completed"] is True', '')
    src = once(src, '    return dict(prefix=prefix, rank=rank, sha256=sha, disposition="acquired")',
               '''    need(all(x["phase"] == "not_started" and x["attempted"] is False
             and x["completed"] is False for x in opened["attempts"]), "opening_state")
    return dict(prefix=prefix, rank=rank, sha256=sha, disposition="acquired"), opened, prior''')
    src = section(src, "def start_link(batch):", "def lineage_pins():", LINK)
    src = section(src, '    selected = plan.batch(batch["first"]', '    return 0\n\n\nif __name__',
                  '''    selected = plan.batch(1, 1, retry_sha256=link["sha256"])
    need(selected == [p5.plan(accelerated=True)[0]], "batch_plan")
    global ROOT
    permitted(600)
    ROOT = BASE / "r01"
    result, pin = one_rank(1, batch, link)
    if not result["completed"]:
        return 2
    _, opened, saved = predecessor("hf/r01", 1, pin)
    need(opened["revision"] == os.environ["REVISION"]
         and opened["predecessor"] == saved["predecessor"] == link
         and opened["batch"] == saved["batch"] == batch
         and pack(saved) == pack(json.loads(pack(result))), "hf_receipt_binding")
    print("HF_SEALED", 1, pin, flush=True)
''')
    for event in ("OPENED", "ARM", "END", "REFUSED"):
        src = once(src, 'print("HC_' + event + '"', 'print("HF_' + event + '"')
    return src


def install():
    output = {}
    for name, transform in (("plan.py", plan_view), ("arm.py", arm_view), ("run.py", run_view)):
        path = ROOT / name
        raw = path.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == INPUTS[name], "HC input drift: " + name)
        body = transform(raw.decode("utf-8"))
        compile(body, str(path), "exec")
        output[path] = body.encode("utf-8")
    for path, data in output.items():
        path.write_bytes(data)
        require(path.read_bytes() == data, "HF output drift")
    print("HF_DRIVER", "hf/r01", "hfa01", "hfu01", "anchor=hc/r04", "primary_positions=0")


def self_check():
    """ACR offline regression tests. No token, HTTP, mounted disk or production state."""
    from unittest.mock import patch

    def offline(event, args):
        if event in ("socket.connect", "socket.bind", "socket.getaddrinfo", "subprocess.Popen"):
            raise RuntimeError("offline fixtures only")

    sys.addaudithook(offline)
    sys.path.insert(0, str(ROOT))
    import run
    import plan
    import arm
    import dual

    def reject(f, *args):
        try:
            f(*args)
        except (ValueError, dual.Fault):
            return
        raise ValueError("HF malformed fixture accepted")

    plan._hf_selection_checks()
    pair = plan.first_pair()
    require(run.BASE == Path("/evidence/hf") and run.arm.main_pair(pair["pair_id"]) == pair,
            "HF paths")
    require(len(run.lineage_rows(pair, 1)) == 2, "HF stimuli")
    # Use the real path predicates, replacing only the final storage transport.
    data = {}
    seen = []

    def transport(tenant, replica, name, payload=None):
        seen.append((replica, name, payload is not None))
        if payload is not None:
            require(name.startswith("hf/r01/"), "write outside HF")
            data[replica, name] = payload
        return '"fixture"', data[replica, name]

    with patch.object(dual, "_config", return_value=(None, (1, 2))), \
         patch.object(dual, "_transfer", side_effect=transport), \
         patch.object(run, "ROOT", run.BASE / "r01"), patch.object(run, "keep"):
        for name in ("opening.json", "clock-pre.json", "clock.json", "hfa01/plan.json",
                     "hfa01/evidence.json.gz.000", "hfu01/evidence.json.gz", "hfu01/result.json"):
            run.put(name, b"{}")
            require(seen[-4:] == [(i, "hf/r01/" + name, w) for w in (True, False) for i in (1, 2)],
                    "dual write path")
        for bad in ("hca01/result.json", "hfa02/result.json", "../hc/r04/result.json", "hf/r01/result.json"):
            reject(run.put, bad, b"{}")
        reject(dual.put, "hc/r04/result.json", b"{}")
        pin = run.digest(b"{}")
        for key in ("h31/h31a01/result.json", "hc/r02/hcu02/result.json",
                    "hc/r03/opening.json", "hc/r04/result.json", "hf/r01/opening.json"):
            for replica in (1, 2):
                data[replica, key] = b"{}"
            require(run.previous_file(key, pin) == ({}, pin), "receipt reader")
        data[2, "hc/r04/result.json"] = b"[]"
        reject(run.previous_file, "hc/r04/result.json", pin)
        for key in ("hc/r01/result.json", "hc/r05/result.json", "hc/r02/hcu03/result.json",
                    "hf/r01/hcu01/result.json", "hf/r01/hfu01/plan.json"):
            reject(run.previous_file, key, pin)

    # Check the H31 anchor and the three linked dual summaries independently
    # of the path test. A changed predecessor or a discontinuity must stop HF.
    pins = ["7a8b08dac5c7984dffa598dcbb3af992f84b97e670fc3d20051df46a5439811a",
            "2"*64, "3"*64, "4"*64]
    links = [dict(prefix="h31" if r == 1 else f"hc/r{r:02d}", rank=r,
                  sha256=pins[r-1], disposition="acquired") for r in range(1, 5)]
    anchor = dict(first=1, last=1, previous_sha256=pins[-1])
    hc = dict(first=2, last=4, previous_sha256=pins[0])

    def summary(prefix, rank, pin):
        link = links[rank-1]
        run.need(prefix == link["prefix"] and pin == link["sha256"], "fixture_binding")
        if rank == 1:
            return link, dict(revision="2804b082d4c4b62751364893ca5f8816602b9efb"), {}
        item = dict(predecessor=links[rank-2], batch=hc)
        return link, dict(item, revision="f83d35977e26197181588467abc2880632b45f7d",
                          identity="one-pod"), item

    with patch.object(run, "predecessor", side_effect=summary):
        require(run.start_link(anchor) == links[-1], "prior continuity")
        reject(run.start_link, dict(anchor, previous_sha256=pins[2]))
        reject(run.start_link, dict(anchor, first=2))
        hc["first"] = 3
        reject(run.start_link, anchor)

    # Only the blank r01 can become active. Prior objects must still exist.
    for strategy, ns in arm.TARGETS.items():
        a = object.__new__(arm.Arm)
        a.namespace, a.campaign, a.rank, a.tag = ns, run.CAMPAIGN, 1, "r01"
        a.strategy, a.pins = strategy, {}
        a.refs = {s: "fixture.invalid/trg/p5@sha256:" + f"{i:064x}"
                  for i, s in enumerate(run.p5.SLOTS, 1)}
        items = []
        for rank, record in enumerate(run.p5.plan(accelerated=True)[:4], 1):
            tag = f"r{rank:02d}"
            for slot, cls in run.p5.SLOTS.items():
                spec = run.p5.settings(record["budget_cpm"], strategy, cls)
                spec.update(artifactRef=a.refs[slot],
                            workload=dict(kind="Deployment", name="p5-"+slot, namespace=ns))
                md = dict(namespace=ns, uid=tag+"-"+slot, name=f"p5-{tag}-{slot}",
                          generation=1, resourceVersion="1",
                          labels={arm.LABEL:run.CAMPAIGN, arm.RANK:tag, arm.SLOT:slot})
                row = dict(metadata=md, spec=spec)
                if rank > 1:
                    row["status"] = {"observedGeneration": 1}
                items.append(row)
        obj = dict(kind="ArtifactTrustAssessmentList",apiVersion=arm.p5_live.ATA,
                   metadata={"resourceVersion":"1"},items=items)
        require(a._inventory(obj)["counts"] == {"r01":12,"r02":12,"r03":12,"r04":12}, "inventory")
        reject(a._inventory, dict(obj, items=items[:-1]))
        reject(a._inventory, dict(obj, items=[*items, items[0]]))
        reject(a._inventory, dict(obj, items=[dict(items[0], status={"observedGeneration":1}), *items[1:]]))
        reject(a._inventory, dict(obj, items=[*items[:-1], dict(items[-1], status={})]))
    print("HF_SELF_CHECK", "offline", "selection dual receipts inventory")


if __name__ == "__main__":
    require(Path(__file__).resolve() == ROOT / "driver.py", "image only")
    if len(sys.argv) == 1:
        install()
    elif sys.argv[1:] == ["--self-check"]:
        self_check()
    else:
        raise SystemExit("usage: driver.py [--self-check]")
