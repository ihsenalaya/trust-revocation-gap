"""Sondes P1/P4 passives. Aucun montage ni changement de namespace, de CRI ou de cgroup."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import uuid

if __package__:
    from .p14 import INTERVAL, SECOND, api_items, digest, require, verify_digests
else:
    from p14 import INTERVAL, SECOND, api_items, digest, require, verify_digests

PROC = Path("/proc")
CG = Path("/sys/fs/cgroup")
BOOT = ((PROC / "sys/kernel/random/boot_id").read_text().strip() if sys.platform == "linux"
        else "session-" + uuid.uuid4().hex)
HOST = socket.gethostname()


def start():
    return dict(start_ns=time.monotonic_ns(), start_utc_ns=time.time_ns())


def finish(d):
    d.update(end_utc_ns=time.time_ns(), end_ns=time.monotonic_ns())


def observe(probe, attempt, scope, read):
    """read(calls) renvoie un dict contenant items. Chaque sous-appel est comptabilisé."""
    require(attempt and scope and probe, "missing_ids")
    row = dict(host=HOST, boot=BOOT, attempt=attempt, event=uuid.uuid4().hex, probe=probe, scope=scope,
               resolution_s={k: time.get_clock_info(k).resolution for k in ("time", "monotonic")},
               calls=[], state="UNKNOWN", rc=None, error=None, **start())
    try:
        data = read(row["calls"])
        items = data["items"]
        require(isinstance(items, list) and all(type(i["running"]) is bool for i in items), "bad_projection")
        row.update(data, rc=0, state="PRESENT" if any(i["running"] for i in items) else "ABSENT")
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as exc:
        # Stderr et chaînes arbitraires peuvent contenir des secrets.
        row["error"] = type(exc).__name__
        if isinstance(exc, ValueError) and re.fullmatch("[a-z_]{1,60}", str(exc)):
            row["error"] += ":" + str(exc)
        if isinstance(exc, subprocess.CalledProcessError):
            row["rc"] = exc.returncode
    finally:
        finish(row)
    return row


def call_json(calls, kind, cmd, timeout=1.5):
    record = dict(kind=kind, rc=None, error=None, **start())
    calls.append(record)
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
        record.update(rc=result.returncode, bytes=len(result.stdout), stderr_bytes=len(result.stderr),
                      stdout_sha256=hashlib.sha256(result.stdout).hexdigest())
        result.check_returncode()
        return json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        record["error"] = type(exc).__name__
        raise
    finally:
        finish(record)


def check_ns(namespace):
    require(re.fullmatch("trg-[a-z0-9][a-z0-9-]{0,57}", namespace), "unsafe_namespace")


def api_once(context, namespace, labels, digests, attempt):
    check_ns(namespace)
    require(context and not context.startswith(("-", "kind-")), "context_required")
    cmd = ["kubectl", "--context", context, "--request-timeout=1s", "get",
           "--raw=/api/v1/namespaces/" + namespace + "/pods"]

    def read(calls):
        raw = call_json(calls, "PodList", cmd)
        items = api_items(raw, namespace, labels, digests)
        return dict(items=items, resource_version=raw["metadata"]["resourceVersion"])

    return observe("api", attempt, namespace, read)


def cri_cmd(endpoint):
    require(re.fullmatch(r"unix:///(?:var/)?run/[a-zA-Z0-9_/-]+\.sock", endpoint), "unsafe_endpoint")
    return ["crictl", "--runtime-endpoint", endpoint, "--timeout", "1s"]


def cri_items(reply, namespace, digests):
    verify_digests(digests)
    check_ns(namespace)
    require(isinstance(reply["containers"], list) and not reply.get("continue") and
            not reply.get("nextPageToken"), "invalid_cri_list")
    records, seen = [], set()
    for c in reply["containers"]:
        ls = c["labels"]
        require(ls["io.kubernetes.pod.namespace"] == namespace and c["state"] == "CONTAINER_RUNNING",
                "wrong_cri_scope")
        image, ref = c["image"]["image"], c["imageRef"]
        name = c["metadata"]["name"]
        if digest(image) not in digests and digest(ref) not in digests and digest(c.get("imageId")) not in digests:
            # « app » est réservé au workload observé dans ce namespace.
            require(name != "app", "unmatched_target_digest")
            continue
        require(digest(ref) in digests or digest(c.get("imageId")) in digests, "unverified_runtime_digest")
        uid = ls["io.kubernetes.pod.uid"]
        cid = c["id"]
        require(uid and re.fullmatch("[a-f0-9]{64}", cid) and cid not in seen, "missing_cri_identity")
        seen.add(cid)
        records.append(dict(cid=cid, uid=uid, pod=ls["io.kubernetes.pod.name"], name=name, running=True,
                            image=image, image_ref=ref, image_id=c.get("imageId")))
    return records


def cri_once(endpoint, namespace, digests, attempt):
    check_ns(namespace)
    # Le filtre est celui du namespace, jamais un préfixe de nom de Pod.
    cmd = cri_cmd(endpoint) + ["ps", "--state", "Running", "--label",
                               "io.kubernetes.pod.namespace=" + namespace, "--output", "json"]
    return observe("cri", attempt, namespace, lambda calls: dict(
        items=cri_items(call_json(calls, "ListContainers", cmd), namespace, digests)))


def stat_pid(pid, proc=PROC):
    # Le deuxième champ peut contenir des parenthèses et des espaces.
    record = (proc / str(pid) / "stat").read_text()
    front, sep, rest = record.rpartition(")")
    require(sep and int(front.split()[0]) == pid and pid > 0, "wrong_pid")
    fields = rest.split()
    return dict(pid=pid, state=fields[0], ppid=int(fields[1]), start_ticks=int(fields[19]))


def process(pid, proc=PROC):
    item = stat_pid(pid, proc)
    directory = proc / str(pid)
    status = (directory / "status").read_text().splitlines()
    nspid = [v.split()[1:] for v in status if v.startswith("NSpid:")]
    require(len(nspid) == 1 and int(nspid[0][0]) == pid, "unknown_pid_namespace")
    groups = [line[3:] for line in (directory / "cgroup").read_text().splitlines() if line.startswith("0::/")]
    require(len(groups) == 1 and ".." not in Path(groups[0]).parts, "no_unified_cgroup")
    require(stat_pid(pid, proc)["start_ticks"] == item["start_ticks"], "pid_reused")
    return dict(item, nspid=[int(n) for n in nspid[0]], cgroup=groups[0])


def inode(path):
    s = path.stat()
    return s.st_dev, s.st_ino


class LinuxContainer:
    """Suivi d'un cgroup v2 préalablement lié à un Pod et un container ID."""

    def __init__(self, uid, cid, pid, image_ref, *, proc=PROC, root=CG):
        require(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid)
                and re.fullmatch("[a-f0-9]{64}", cid) and digest(image_ref), "bad_container_identity")
        require((root / "cgroup.controllers").is_file(), "not_cgroup_v2")
        self.root, self.proc = root.resolve(strict=True), proc
        self.mount = inode(self.root)
        initial = process(pid, proc)
        path = self.root / initial["cgroup"].lstrip("/")
        require(path.resolve(strict=True) == path and self.root in path.parents, "bad_path")
        require("pod" + uid in initial["cgroup"].replace("_", "-") and cid in path.name,
                "container_not_bound")
        require(len(initial["nspid"]) >= 2 and initial["nspid"][-1] == 1, "not_host_view_of_pid_one")
        self.cid, self.uid, self.path, self.cg_inode = cid, uid, path, inode(path)
        self.init = pid, initial["start_ticks"]
        self.image_ref = image_ref
        self.live = {self.init}

    def read(self):
        require(inode(self.root) == self.mount and (self.root / "cgroup.controllers").is_file(), "mount_changed")
        gone = False
        try:
            require(inode(self.path) == self.cg_inode, "cgroup_reused")
        except FileNotFoundError:
            gone = True
        processes, live = [], set()
        if not gone:
            pending = [self.path]
            while pending:
                directory = pending.pop()
                pending.extend(p for p in directory.iterdir() if not p.is_symlink() and p.is_dir())
                pids = (directory / "cgroup.procs").read_text().split()
                for pid in set(map(int, pids)):
                    info = process(pid, self.proc)
                    require(self.root / info["cgroup"].lstrip("/") == directory, "migration")
                    key = (pid, info["start_ticks"])
                    require(info["state"] not in ("Z", "X", "x"), "exiting_process")
                    processes.append(dict(info, role="pid1" if key == self.init else "member"))
                    live.add(key)
            events = dict(line.split() for line in (self.path / "cgroup.events").read_text().splitlines())
            require(events["populated"] == str(int(bool(live))) and inode(self.path) == self.cg_inode,
                    "inconsistent_cgroup")
        for pid, ticks in self.live - live:
            try:
                status = stat_pid(pid, self.proc)
            except FileNotFoundError:
                require((self.proc / "self/stat").is_file(), "proc_unavailable")
                continue
            require(status["start_ticks"] != ticks or status["state"] in ("Z", "X", "x"), "untracked_process")
        self.live = live
        return dict(uid=self.uid, cid=self.cid, image_ref=self.image_ref, cgroup="/" + str(self.path.relative_to(self.root)),
                    cgroup_inode=self.cg_inode, cgroup_removed=gone, init_pid=self.init[0], init_ticks=self.init[1],
                    ticks_per_s=os.sysconf("SC_CLK_TCK") if sys.platform == "linux" else None,
                    processes=processes, running=bool(live))


def bind_linux(endpoint, namespace, row, digests, attempt):
    """Inspecter une seule fois par liaison. Conserver le premier événement avec les sondages."""
    check_ns(namespace)
    verify_digests(digests)
    uid, cid = row["uid"], row["cid"]
    require(re.fullmatch("[a-f0-9]{64}", cid), "bad_cid")
    bound = []

    def read(calls):
        raw = call_json(calls, "ContainerStatus", cri_cmd(endpoint) + ["inspect", "--output", "json", cid])
        s = raw["status"]
        labels = s["labels"]
        require(s["id"] == cid and s["state"] == "CONTAINER_RUNNING" and
                labels["io.kubernetes.pod.uid"] == uid and labels["io.kubernetes.pod.namespace"] == namespace and
                s["metadata"]["name"] == "app" and digest(s["imageRef"]) in digests, "wrong_binding")
        target = LinuxContainer(uid, cid, int(raw["info"]["pid"]), s["imageRef"])
        item = target.read()
        require(item["running"] and any(p["role"] == "pid1" for p in item["processes"]), "missing_pid_one")
        bound.append(target)
        return dict(items=[item])

    event = observe("bind", attempt, namespace, read)
    return (bound[0] if bound else None), event


def linux_once(targets, attempt, namespace):
    check_ns(namespace)
    require(targets and len({t.cid for t in targets}) == len(targets), "invalid_linux_population")
    return observe("linux", attempt, namespace, lambda _: dict(items=[c.read() for c in targets]))


def poll(read, emit, stop, duration_s, interval_ns=INTERVAL):
    """Un flux par tâche. Les exceptions de stockage ou d'exécution remontent à l'appelant."""
    require(0 < duration_s <= 600 and interval_ns > 0, "bad_duration")
    due = time.monotonic_ns()
    deadline = due + int(duration_s * SECOND)
    omitted = 0
    while not stop.is_set() and time.monotonic_ns() < deadline:
        row = read()
        row["missed_before"] = omitted
        emit(row)
        due += interval_ns
        now = time.monotonic_ns()
        omitted = max(0, (now - due + interval_ns - 1) // interval_ns)
        due += omitted * interval_ns
        stop.wait(max(0, min(due, deadline) - now) / SECOND)



def witness(emit, duration_ns=600_000_000, expected_rc=0):
    """Témoin /proc autonome. Réservé à Linux, sans privilège ni modification des cgroups."""
    require(sys.platform == "linux" and 200_000_000 <= duration_ns <= 2 * SECOND, "unsupported_witness")
    attempt = "local-proc-" + uuid.uuid4().hex
    child = ("import sys,time\n"
             "start = time.monotonic_ns()\n"
             "time.sleep(int(sys.argv[1]) / 1e9)\n"
             "print(start, time.monotonic_ns(), flush=True)\n"
             "sys.exit(int(sys.argv[2]))")
    summary = dict(attempt=attempt, host=HOST, boot=BOOT, event=uuid.uuid4().hex,
                   scope="local-wsl-proc-control", requested_ns=duration_ns, **start())
    with subprocess.Popen([sys.executable, "-B", "-c", child, str(duration_ns), str(expected_rc)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        try:
            init = process(proc.pid)
            summary.update(pid=proc.pid, start_ticks=init["start_ticks"], ticks_per_s=os.sysconf("SC_CLK_TCK"))
            last = first = None
            n = gaps = high = 0

            def read(calls):
                info = process(proc.pid)
                require(init["start_ticks"] == info["start_ticks"], "pid_reused")
                return dict(items=[dict(info, running=info["state"] not in ("Z", "X", "x"))])

            while time.monotonic_ns() - summary["start_ns"] < 5 * SECOND:
                item = observe("proc_witness", attempt, summary["scope"], read)
                emit(item)
                n += 1
                if item["state"] == "PRESENT":
                    if last is not None:
                        high = max(high, item["end_ns"] - last["end_ns"])
                    last = item
                elif item["state"] == "ABSENT":
                    first = item
                    break
                else:
                    gaps += 1
                time.sleep(.02)
            out, errors = proc.communicate(timeout=3)
            finish(summary)
            summary.update(samples=n, unknown=gaps, rc=proc.returncode, stderr_bytes=len(errors))
            if proc.returncode:
                summary.update(state="UNKNOWN", error="witness_nonzero_exit")
            else:
                start_child, end_child = map(int, out.split())
                require(last and first and start_child < end_child <= first["end_ns"], "witness_not_observed")
                summary.update(state="OK", error=None, child_start_ns=start_child, child_wake_ns=end_child,
                               actual_sleep_ns=end_child - start_child, max_gap_ns=max(high, first["end_ns"] - last["end_ns"]),
                               last_event=last["event"], first_event=first["event"],
                               exit_interval_ns=[last["start_ns"], first["end_ns"]],
                               exit_width_ns=first["end_ns"] - last["start_ns"])
            emit(summary)
            return summary
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    if sys.argv[1:] != ["selftest"]:
        raise SystemExit("usage: python3 -B src/p14_observe.py selftest")
    result = witness(lambda row: print(json.dumps(row, separators=(",", ":")), flush=True))
    raise SystemExit(0 if result["state"] == "OK" else 1)

