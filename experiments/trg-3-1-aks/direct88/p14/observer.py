"""AKS P1/P4. Read-only node observer, no API token, shell, listener or remote command."""
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

NS = "trg31-hc-u"
CG = Path("/host-cgroup")
CRI = "/bin-host/crictl"
SOCK = "/cri/containerd.sock"
SECOND = 10**9
PERIOD = SECOND // 4
IDS = {
    "sha256:8c07cbfaf0baa3598dd780f788ce88caf74cc26e4d8cf9c0ab73a2fbc337c620",
    "sha256:324712fb61971664d40e7e2d97626d920d02cbc6516f27e753aea4b8dc5023da",

}
now = time.monotonic_ns


def need(v, msg):
    if not v:
        raise ValueError(msg)


def stamp():
    return [now(), time.time_ns(), now()]


def wait(ns):
    while now() < ns:
        time.sleep(max(0, ns-now())/SECOND)


def pack(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def cri(cid=None):
    if cid is None:
        args = ["ps", "--state", "Running", "--label", "io.kubernetes.pod.namespace="+NS,
                "--label", "io.kubernetes.container.name=app", "--output", "json"]
    else:
        need(re.fullmatch("[a-f0-9]{64}", cid), "cid")
        args = ["inspect", "--output", "json", cid]
    p = subprocess.run([CRI, "--runtime-endpoint", "unix://"+SOCK, "--timeout", "1s", *args],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=1.5, env={"HOME": "/tmp"})
    need(p.returncode == 0, "cri-read")
    return json.loads(p.stdout)


def image(value):
    return (value or "").split("@")[-1].split("://")[-1]


def identity(c):
    labels = c["labels"]
    need(labels["io.kubernetes.pod.namespace"] == NS and c["metadata"]["name"] == "app", "cri-scope")
    pod = labels["io.kubernetes.pod.name"]
    need(pod.startswith("p14-work-") and re.fullmatch(r"[a-z0-9-]+", pod), "foreign-app")
    need(c["state"] == "CONTAINER_RUNNING", "runtime-state")
    # AKS containerd can expose the manifest in ListContainers and the config
    # in ContainerStatus, or the reverse. Only this verified pair is admitted
    # (p5q/azure.json, P5_TRANSPORT_SLOT high-1). Reject conflicting IDs.
    refs = {k:image(c.get(k)) for k in ("imageRef","imageId","imageID") if c.get(k)}
    need(refs, "runtime-image-absent")
    for field,digest in refs.items():
        need(digest in IDS, "runtime-"+field.lower())
    uid, cid = labels["io.kubernetes.pod.uid"], c["id"]
    need(re.fullmatch("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", uid)
         and re.fullmatch("[a-f0-9]{64}", cid), "runtime-id")
    return dict(uid=uid, cid=cid, pod=pod, image=next(iter(refs.values())), running=True)


def inspect_bound(listed, status):
    try:
        inspected = identity(status)
    except ValueError as exc:
        raise ValueError("inspect-"+str(exc)) from exc
    for field in ("cid","uid","pod","running"):
        need(inspected[field] == listed[field], "inspect-"+field)
    need(image(listed["image"]) in IDS, "list-image")
    need(inspected["image"] in IDS, "inspect-image")
    return inspected["image"]


def running():
    data = cri()
    need(isinstance(data.get("containers"), list) and not data.get("continue")
         and not data.get("nextPageToken"), "cri-list")
    rows = [identity(c) for c in data["containers"]]
    need(len({c["cid"] for c in rows}) == len(rows), "cri-duplicate")
    return rows


def process(pid):
    need(type(pid) is int and pid > 0, "pid")
    line = Path("/proc", str(pid), "stat").read_text()
    front, sep, rest = line.rpartition(")")
    v = rest.split()
    need(sep and int(front.split()[0]) == pid and len(v) >= 20, "pid-stat")
    return dict(pid=pid, ticks=int(v[19]), state=v[0], parent=int(v[1]), cpu=int(v[11])+int(v[12]))


def member(pid, cid, uid):
    row = process(pid)
    root = Path("/proc", str(pid))
    line, = [l[3:] for l in (root/"cgroup").read_text().splitlines() if l.startswith("0::/")]
    # In a private cgroup namespace the kernel may prepend "../". Never use
    # these strings as host paths. Verify only the pod and container suffix.
    parts = Path(line).parts
    need(len(parts) >= 3 and "pod"+uid in parts[-2].replace("_", "-")
         and parts[-1] in (cid, "cri-containerd-"+cid+".scope"), "cg-id")
    ids, = [s.split()[1:] for s in (root/"status").read_text().splitlines() if s.startswith("NSpid:")]
    need(len(ids) >= 2 and int(ids[0]) == pid and process(pid)["ticks"] == row["ticks"], "pid-change")
    return dict(row, namespace_pid=int(ids[-1]), leaf=parts[-1])


def locate(uid, cid, leaf):
    need((CG/"cgroup.controllers").is_file(), "not-v2")
    token = uid.replace("-", "_")
    choices = [CG/"kubepods.slice"/"kubepods-burstable.slice"/("kubepods-burstable-pod"+token+".slice")/leaf,
               CG/"kubepods"/"burstable"/("pod"+uid)/leaf]
    dirs = [d for d in choices if d.is_dir() and d.resolve(strict=True) == d]
    need(len(dirs) == 1 and cid in dirs[0].name, "cg-path")
    return dirs[0]


class Bound:
    def __init__(self, c):
        raw = cri(c["cid"])
        self.inspected_image = inspect_bound(c, raw["status"])
        self.c = c
        pid = int(raw["info"]["pid"])
        init = member(pid, c["cid"], c["uid"])
        need(init["namespace_pid"] == 1, "pid1")
        self.root = locate(c["uid"], c["cid"], init["leaf"])
        self.inode = self.root.stat().st_ino
        self.init = (pid, init["ticks"])
        self.last = {self.init}

    def sample(self):
        rows, live = [], set()
        need((CG/"cgroup.controllers").is_file(), "cg-mount")
        try:
            inode = self.root.stat().st_ino
        except FileNotFoundError:
            inode = None
        if inode is not None:
            need(inode == self.inode, "cg-reused")
            todo = [self.root]
            while todo:
                directory = todo.pop()
                todo.extend(d for d in directory.iterdir() if d.is_dir() and not d.is_symlink())
                for pid in sorted(set(map(int, (directory/"cgroup.procs").read_text().split()))):
                    r = member(pid, self.c["cid"], self.c["uid"])
                    k = pid, r["ticks"]
                    need(r["state"] not in ("Z", "X") and r["leaf"] == directory.name, "member-transition")
                    rows.append(dict(r, role="pid1" if k == self.init else "member"))
                    live.add(k)
            pop = dict(l.split() for l in (self.root/"cgroup.events").read_text().splitlines())
            need(pop["populated"] == str(int(bool(live))) and self.root.stat().st_ino == inode, "cg-populated")
        for pid, ticks in self.last-live:
            try:
                row = process(pid)
                need(row["ticks"] != ticks or row["state"] in ("Z", "X"), "pid-escaped")
            except FileNotFoundError:
                need(Path("/proc/self/stat").is_file(), "proc-unavailable")
        self.last = live
        return dict(self.c, inspected_image=self.inspected_image, running=bool(live), processes=rows, init=self.init, inode=self.inode,
                    cgroup=str(self.root.relative_to(CG)), removed=inode is None)


def witness():
    start = now()
    with subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(1)"]) as p:
        rows = []
        while True:
            point = process(p.pid)
            rows.append([now(), point])
            need(rows[-1][0]-start < 1_750_000_000 and rows[0][1]["ticks"] == point["ticks"], "witness-time")
            if point["state"] in ("Z", "X"):
                break
            time.sleep(.1)
        need(p.wait() == 0 and rows[-1][0]-start >= SECOND and len(rows) >= 3, "witness")
    return dict(start=start, points=rows)


def check():
    need((CG/"cgroup.controllers").is_file() and Path(SOCK).is_socket(), "mount")
    need(not running(), "existing-target")
    return dict(probe="check", binary_sha256=hashlib.sha256(Path(CRI).read_bytes()).hexdigest(),
                own_witness=witness(), boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip())


def main():
    report = check()
    if sys.argv[1:] == ["check"]:
        print(json.dumps(dict(state="ok", sha=report["binary_sha256"], witness="ok")))
        return
    need(sys.argv[1:] == ["observe"], "mode")
    sys.path.insert(0,"/code")
    from emit import observe
    observe(report)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(json.dumps(dict(state="invalid", error=str(exc) if type(exc) is ValueError
                              and re.fullmatch("[a-z0-9-]+", str(exc)) else type(exc).__name__)))
        raise SystemExit(2)

