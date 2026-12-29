"""Job distinct du banc. Validation, double copie, audit de la qualification."""
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bounds as b
from probe import context, digest_files


def evaluate(cfg, key, saved):
    reports = {}
    try:
        for role in ("a","b"):
            b.need(role in saved, "missing")
            reports[role] = b.authentic(key["proof-"+role], saved[role])
        return b.replay(cfg, reports)
    except b.Reject as exc:
        return dict(status="REFUSED", reason=str(exc))
    except Exception:
        return dict(status="REFUSED", reason="shape")


def available():
    result = {}
    for role in ("a","b"):
        folder = Path("/reports")/role
        try:
            if (folder/"state").read_text() == "sealed":
                data = (folder/"record.json").read_bytes()
                if len(data) < 700000:
                    result[role] = json.loads(data)
        except (ValueError,OSError):
            pass
    return result


def main():
    cfg, key = context("seal")
    folder = Path("/opt/trg/storage")
    b.need(digest_files(folder, ("collector.py","blob.py")) == cfg["storage_sha256"], "storage_pin")
    sys.path.insert(0, str(folder))
    import collector as c
    import blob
    stores = blob.stores("wi")
    ids = c.scope(cfg["campaign"], "preflight-v1", "batch-%04d" % cfg["batch"], "nodecheck", cfg["session"])
    prefix = c.path_for(ids)
    if len(sys.argv) == 1:
        saved = available()
        verdict = evaluate(cfg, key, saved)
        now = time.time_ns()
        if not cfg["opens_ns"] <= now < cfg["expires_ns"]:
            verdict = dict(status="REFUSED", reason="expired")
        raw = b.pack(dict(schema="trg.aks.nodecheck-trace/1", scope=ids, evaluated_ns=now,
                          inventory_sha256=b.sha(b.pack(cfg)), saved=saved, verdict=verdict))
        b.need(len(raw) <= c.CHUNK, "size")
        with c.Attempt(Path("/spool"), ids, stores) as txn:
            b.need(txn.count == 0, "duplicate")
            txn.add(1, raw)
            pin = txn.seal(c.expectation(1,len(raw),b.sha(raw)))
    else:
        b.need(len(sys.argv) == 3 and sys.argv[1] == "verify" and b.re.fullmatch(b.PIN,sys.argv[2]), "usage")
        pin = sys.argv[2]
    commit = stores[2].get(prefix+"/commit.json")
    b.need(commit == b.pack(dict(schema=c.SCHEMA,ids=ids,manifest_sha256=pin,replicas=2)), "commit")
    first = []
    for store in stores[:2]:
        expected = c.unpack(store.get(prefix+"/manifest.json"))
        b.need(expected["stream"]["count"] == 1, "scope")
        pieces = []
        c.verify(store, ids, pin, consume=lambda seq,chunk: pieces.append(chunk))
        b.need(len(pieces) == 1, "pieces")
        if first:
            b.need(first == pieces, "replica")
        first = pieces
    obj = c.unpack(first[0])
    b.need(obj["schema"] == "trg.aks.nodecheck-trace/1" and obj["scope"] == ids
           and obj["inventory_sha256"] == b.sha(b.pack(cfg)), "binding")
    result = evaluate(cfg, key, obj["saved"])
    if not cfg["opens_ns"] <= obj["evaluated_ns"] < cfg["expires_ns"]:
        result = dict(status="REFUSED", reason="expired")
    b.need(obj["verdict"] == result, "replay")
    print("NODECHECK_MANIFEST", pin, result["status"], flush=True)
    b.need(result["status"] == "QUALIFIED" and cfg["opens_ns"] <= time.time_ns() < cfg["expires_ns"], "gate")
    print("NODECHECK_ADMISSIBLE", cfg["batch"])


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("NODECHECK_REFUS")
