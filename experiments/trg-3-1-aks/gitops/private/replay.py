#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Relecture locale au contrôleur indépendant dans Azure, sans API."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit as a
import manifest as m


def exact(value, expected):
    a.need(a.pack(value) == a.pack(expected), "identity")


def spec(actual, wanted):
    for k in ("serviceAccountName", "automountServiceAccountToken", "enableServiceLinks", "restartPolicy",
              "terminationGracePeriodSeconds", "nodeSelector", "volumes", "securityContext"):
        exact(actual[k], wanted[k])
    for k in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace", "initContainers",
              "ephemeralContainers", "hostAliases", "runtimeClassName"):
        a.need(not actual.get(k), "identity")
    # Defaults injected in the Pod envelope do not grant any container field override.
    exact(actual["containers"], wanted["containers"])


def verify(cfg, job, pods, job_pin, pod_pin, stdout=None):
    _, wanted = m.build(cfg)
    a.need(a.pin(job_pin) and a.pin(pod_pin) and job_pin != pod_pin, "identity")
    j = job["metadata"]
    a.need(job["apiVersion"] == "batch/v1" and job["kind"] == "Job" and
           a.ident(j["uid"]) == job_pin and j["name"] == m.name(cfg) and j["namespace"] == a.NS and
           not j.get("deletionTimestamp") and not job["spec"].get("suspend") and
           job["spec"].get("ttlSecondsAfterFinished") is None, "identity")
    for k, value in wanted["spec"].items():
        if k != "template":
            exact(job["spec"][k], value)
    spec(job["spec"]["template"]["spec"], wanted["spec"]["template"]["spec"])
    status = job["status"]
    a.need(status.get("succeeded") == 1 and not status.get("failed") and not status.get("active") and
           any(v["type"] == "Complete" and v["status"] == "True" for v in status["conditions"]), "incomplete")
    a.need(pods["apiVersion"] == "v1" and pods["kind"] == "PodList" and not pods["metadata"].get("continue")
           and pods["metadata"].get("remainingItemCount",0) == 0 and len(pods["items"]) == 1, "incomplete")
    pod = pods["items"][0]
    p = pod["metadata"]
    a.need(pod.get("kind", "Pod") == "Pod" and pod.get("apiVersion", "v1") == "v1" and
           p["namespace"] == a.NS and a.ident(p["uid"]) == pod_pin and not p.get("deletionTimestamp")
           and len(p["ownerReferences"]) == 1, "identity")
    owner = p["ownerReferences"][0]
    a.need(owner["kind"] == "Job" and owner["apiVersion"] == "batch/v1" and owner["uid"] == j["uid"]
           and owner["name"] == j["name"] and owner["controller"] is True, "identity")
    for meta in (j, job["spec"]["template"]["metadata"], p):
        for k in ("labels", "annotations"):
            for name, value in wanted["metadata"][k].items():
                exact(meta[k][name], value)
    spec(pod["spec"], wanted["spec"]["template"]["spec"])
    a.need(pod["status"]["phase"] == "Succeeded" and len(pod["status"]["containerStatuses"]) == 1,
           "incomplete")
    c = pod["status"]["containerStatuses"][0]
    term = c["state"]["terminated"]
    a.need(c["name"] == "inventory" and c["restartCount"] == 0 and not c.get("lastState") and
           term["exitCode"] == 0 and term["reason"] == "Completed" and not term.get("signal"), "incomplete")
    msg = term["message"]
    report = a.decode(msg)
    if stdout is not None:
        a.need(stdout == msg.encode("ascii")+b"\n", "format")
    result = a.summary(cfg, report, pod_pin)
    return dict(observations=report, result=result, job_uid_sha256=job_pin, message_sha256=a.key(msg),
                stdout_cross_checked=stdout is not None)


def read(path, limit):
    with Path(path).open("rb") as f:
        data = f.read(limit+1)
        a.need(len(data) <= limit, "size")
        return data


def main(args):
    a.need(len(args) in (6,7), "config")
    cfg = m.load(args[0], args[1])
    job, pods = [a.parse(read(p, 1048576)) for p in args[2:4]]
    result = verify(cfg, job, pods, args[4], args[5], read(args[6], a.MAX+1) if len(args)==7 else None)
    print(a.pack(result).decode("ascii"))
    return 0 if result["result"]["status_consistent"] else 3


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception:
        sys.exit("PRIVATE_REPLAY_REFUS")
