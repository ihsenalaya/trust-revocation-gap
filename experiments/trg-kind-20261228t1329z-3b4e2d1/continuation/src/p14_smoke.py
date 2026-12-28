"""Démarrage passif des agents sur les deux nœuds identifiés. Aucun workload."""
import hashlib
import json
import re
import subprocess
import time
import uuid
from . import p14_live as live, p14_trial as trial, p14 as p


def main():
    proof = json.loads(live.IDENTITY.read_text())
    blob = live.AGENT.read_bytes()
    for node in trial.NODES:
        cid = proof[node]
        p.require(re.fullmatch("[a-f0-9]{64}", cid), "bad_docker_id")
        info = json.loads(subprocess.check_output(["docker", "inspect", cid], timeout=4))[0]
        labels = info["Config"]["Labels"]
        p.require(info["Name"] == "/" + node and info["Id"] == cid and info["State"]["Running"] and
                  labels["io.x-k8s.kind.cluster"] == "trg-suite-3b4e2d1" and labels["io.x-k8s.kind.role"] == "worker",
                  "wrong_target")
        print("verified", node, flush=True)
        args = ["docker", "exec", "-i", cid, "sh", "-ec", live.INSTALL, "observer",
                str(len(blob)), hashlib.sha256(blob).hexdigest(),
                "trg-smoke-" + uuid.uuid4().hex[:8], "smoke-" + uuid.uuid4().hex[:8],
                node, "5", ",".join(sorted(trial.DIGESTS))]
        proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        proc.stdin.write(blob)
        proc.stdin.flush()
        time.sleep(1)
        out, err = proc.communicate(b"sync-smoke\nstop\n", timeout=8)
        print("rc", proc.returncode, "stderr_bytes", len(err))
        if err:
            print("reason", [s for s in ("Permission denied", "not found", "Text file busy", "No such file",
                "node_mismatch", "read-only", "exec format error", "Operation not permitted") if s.encode() in err])
        records = [json.loads(line) for line in out.splitlines()]
        print("events", [(r["probe"], r["state"], r["rc"], r["error"]) for r in records])
        p.require(proc.returncode == 0 and {r["probe"] for r in records} == {"linux", "cri", "sync", "witness"}
                  and all(r["state"] in ("ABSENT", "OK") and not r["error"] and r["rc"] == 0
                          for r in records), "agent_failed")


if __name__ == "__main__":
    main()

