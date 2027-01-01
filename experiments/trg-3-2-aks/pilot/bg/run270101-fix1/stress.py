"""Renouvellements accélérés : l'agent lit pendant que le contrôleur écrit.

usage: stress.py {origine|fix1} REGISTRY_FQDN TRG_BG_BINARY EVIDENCE_DIR RUN_ID SECONDS
Même installation que pilot.py. Aucun retrait et aucune charge HTTPS : Blue reste de confiance,
seuls les renouvellements signés se succèdent sans attendre 3,5 s.
"""
import json
import sys
import time
from pathlib import Path

ARM, SECONDS = sys.argv[1], int(sys.argv[6])
assert ARM in ("origine", "fix1")
sys.argv = ["pilot.py", "targeting", *sys.argv[2:6]]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pilot  # noqa: E402

c = pilot.c
if ARM == "origine":
    pilot.AGENT = "sha256:eaa687bd913ae80edc7574a6e0af433de783bb873e05bf0a1e27c09da5d10b7a"


def main():
    pilot.EVIDENCE.mkdir(parents=True)
    node_a, node_b = c.nodes()
    pilot.note("start", pilot="stress", arm=ARM, agent=pilot.AGENT, seconds=SECONDS, node_a=node_a, node_b=node_b)
    c.drop_namespaces(c.LAB, c.SYS)
    pilot.cluster_scoped_cleanup()
    cfg, doc = pilot.render()
    docs = pilot.index(doc)
    pilot.place(docs, node_a, node_b)
    pilot.clean_nodes(docs, (node_a, node_b))
    pilot.install(docs)
    lab = pilot.Lab(cfg, doc, docs)
    lab.first_issue()
    time.sleep(3)
    lab.act("start-backend")
    lab.act("start-proxy")
    c.wait(lambda: pilot.ready("backend") and pilot.ready("proxy"), 180, "backend and proxy")
    for side in ("blue", "green"):
        lab.wait_trusted(side)
        lab.act("start-" + side)
        c.wait(lambda: pilot.ready(side), 300, side + " ready", every=2)
    time.sleep(10)
    lab.stop.set()
    time.sleep(1)
    pilot.note("stress_start")
    end, renewals, errors = time.monotonic() + SECONDS, 0, []
    while time.monotonic() < end:
        try:
            with lab.lock:
                lab.renew()
            renewals += 1
        except Exception as e:
            errors.append(str(e)[:200])
        time.sleep(0.2)
    pilot.note("stress_end", renewals=renewals, errors=len(errors), first_errors=errors[:3])
    for name in ("controller", "guard"):
        pilot.save(name + ".log", c.k("logs", "-n", c.SYS, "deployment/" + name, timeout=120))
    for p in c.get("pods", "-n", c.SYS, "-l", "app=agent")["items"]:
        label = "a" if p["spec"]["nodeName"] == node_a else "b"
        pilot.save("agent-%s.jsonl" % label, c.k("logs", "-n", c.SYS, p["metadata"]["name"], timeout=120))
    pilot.note("complete", summary=summary(pilot.EVIDENCE))


def summary(directory):
    """Depuis la première autorisation de Blue : écritures d'ancre, refus de l'agent et relectures."""
    import gzip

    def rows(name):
        path = directory / name
        text = path.read_text() if path.exists() else gzip.decompress((directory / (name + ".gz")).read_bytes()).decode()
        return [json.loads(line) for line in text.splitlines() if line.startswith("{")]
    agent, controller = rows("agent-a.jsonl"), rows("controller.log")
    first = next(e["mono_ns"] for e in agent if e.get("allow"))
    last = max(e["mono_ns"] for e in agent if e.get("allow"))
    commits = sum(r.get("event") == "anchor_commit" and r.get("side") == "blue" and first < r["before"]["MonoLo"] < last
                  for r in controller)
    window = [e for e in agent if first <= e["mono_ns"] <= last]
    reasons = {}
    cuts, allowed = 0, True
    for e in window:
        if not e.get("allow"):
            reasons[e.get("reason")] = reasons.get(e.get("reason"), 0) + 1
            cuts += allowed
        allowed = bool(e.get("allow"))
    return {"seconds_observed": round((last - first) / 1e9, 1), "anchor_commits": commits, "cuts": cuts,
            "denied_cycles_by_reason": reasons, "cycles": len(window),
            "rereads": max((e.get("decision_rereads", 0) for e in agent), default=0),
            "rereads_exhausted": max((e.get("decision_rereads_exhausted", 0) for e in agent), default=0)}


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        pilot.note("abort", error=repr(e)[:600], trace=traceback.format_exc()[-1500:])
        raise
