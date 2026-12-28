"""Collecte P1/P4 locale pour kind. Les appels Kubernetes sont exclusivement en lecture.

Exige inventory/cluster-id.json préparé par la création du lab isolé et un
kubectl proxy épinglé à ce lab sur loopback. Aucun secret n'est journalisé.
"""
from __future__ import annotations

import hashlib
import http.client
import json
from pathlib import Path
import re
import subprocess
import threading
import time
import uuid
from urllib.parse import urlsplit

if __package__:
    from . import p14 as p
    from . import p14_observe as o
else:
    import p14 as p
    import p14_observe as o

ROOT = Path(__file__).resolve().parents[1]
from .lab import source_path
AGENT = source_path("tools/p14-agent")
IDENTITY = ROOT / "inventory/cluster-id.json"

# Dépôt temporaire exclusivement dans les conteneurs kind identifiés par ID.
# Après « head », le flux stdin est réservé à la synchronisation et à l'arrêt.
INSTALL = r'''umask 077
dir=$(mktemp -d /var/tmp/trg-p14.XXXXXXXX)
trap 'rm -f -- "$dir/probe"; rmdir -- "$dir"' EXIT
head -c "$1" > "$dir/probe"
shift
test "$(sha256sum "$dir/probe" | cut -d ' ' -f1)" = "$1"
shift
chmod 500 "$dir/probe"
"$dir/probe" "$@"
'''


def intervals(rows, clocks, stable_ns=p.SECOND, gap_ns=p.GAP):
    info = p.windows(rows, stable_ns, gap_ns)
    stable = info["stable"]
    epochs = {k: (v["event"] if v else None) for k, v in (stable or {}).items()}
    report = {k: v for k, v in info.items() if k not in ("sequences", "stable")}
    report.update(events=epochs, sequences=len(info["sequences"]),
                  first_negative=info["sequences"][0]["first"]["event"] if info["sequences"] else None)
    if stable and stable["previous_presence"] is None:
        # Un nœud sans conteneur initial sert à rechercher les remplaçants.
        report["no_baseline_presence"] = True
    return p.endpoints(info, clocks), report


def analyze(rows, before, clocks, *, stable_ns=p.SECOND, gap_ns=p.GAP):
    """Recalcul à partir des événements projetés. Le premier échantillon de
    chaque flux doit correspondre à la population validée à l'armement."""
    result = {"stats": {}, "replicas": {}, "replacement_uids": [], "replacement_cids": []}
    uid_set = {pod["uid"] for pod in before}
    cid_set = {pod["cid"] for pod in before}
    nodes = sorted({pod["node"] for pod in before})
    seen_uids, seen_cids = set(), set()
    for (probe, host), samples in rows.items():
        key = probe + "/" + host
        if not samples:
            raise ValueError("empty_stream")
        point, report = intervals(samples, clocks, stable_ns, gap_ns)
        result["stats"][key] = report
        if probe == "api":
            result["api"] = point
        for row in samples:
            for c in row.get("items", []):
                if c["running"]:
                    seen_uids.add(c["uid"])
                    if c.get("cid"):
                        seen_cids.add(c["cid"])
        for pod in before:
            if probe != "api" and host != pod["node"]:
                continue
            replicas = result["replicas"].setdefault(pod["uid"], {})
            track = list(p.project(samples, pod["uid"], pod["cid"]))
            replicas[probe], replicas[probe + "_stats"] = intervals(track, clocks, stable_ns, gap_ns)
    result["replacement_uids"] = sorted(seen_uids - uid_set)
    result["replacement_cids"] = sorted(seen_cids - cid_set)
    for probe in ("cri", "linux"):
        result[probe] = p.aggregate({node: intervals(rows[probe, node], clocks, stable_ns, gap_ns)[0] for node in nodes}, nodes)
    # Même règle en cas de déplacement. Indiquer séparément la perte de
    # continuité : un retour ne prouve pas une désactivation durable.
    result["initial_stop"] = p.aggregate({uid: result["replicas"][uid]["linux"] for uid in uid_set}, uid_set)
    result["confirmed"] = all(result[k]["confirmed"] for k in ("api", "cri", "linux"))
    result["reappeared"] = bool(result["replacement_cids"] or result["replacement_uids"] or
                                any(v["reappearances"] for v in result["stats"].values()))
    return result


class Live:
    def __init__(self, namespace, labels, profile, digests, attempt, nodes, proxy, emit, duration_s=235):
        o.check_ns(namespace)
        p.verify_digests(digests)
        p.require(labels and profile in p.PROFILES and attempt and 15 <= duration_s <= 600, "invalid_configuration")
        addr = urlsplit(proxy)
        p.require(addr.scheme == "http" and addr.hostname == "127.0.0.1" and
                  addr.port and not addr.username and not addr.password and
                  addr.path in ("", "/") and not addr.query, "loopback_required")
        self.ns, self.labels, self.profile = namespace, labels, profile
        self.digests, self.attempt, self.nodes = sorted(digests), attempt, sorted(nodes)
        self.port, self.emit, self.duration = addr.port, emit, int(duration_s)
        self.stop = threading.Event()
        self.lock = threading.RLock()
        self.failure = []
        self.pending, self.sync_records = {}, []
        self.processes, self.threads, self.started = {}, [], {}
        self.rows = {("api", o.HOST): []}
        for node in nodes:
            for probe in ("cri", "linux"):
                self.rows[probe, node] = []
        self.bindings, self.witness_records = [], []
        self.in_followup = False
        self.armed = False
        self.closed = False
        self.baseline = None
        self.clocks = {(o.HOST, o.BOOT): [-1_000, 1_000]}
        self.arm_events = {}
        self.deadline = 0

    def send(self, row):
        with self.lock:
            self.emit(dict(row, p14=True))

    def get(self, path, calls):
        record = dict(kind=path.split("/")[-1], rc=None, error=None, **o.start())
        calls.append(record)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1.5)
        try:
            conn.request("GET", path)
            reply = conn.getresponse()
            body = reply.read()
            record.update(rc=reply.status, bytes=len(body), sha256=hashlib.sha256(body).hexdigest())
            p.require(reply.status == 200 and body, "api_failed")
            return json.loads(body)
        except http.client.HTTPException as exc:
            record["error"] = type(exc).__name__
            raise ValueError("http_error") from exc
        except (OSError, ValueError) as exc:
            record["error"] = type(exc).__name__
            raise
        finally:
            o.finish(record)
            conn.close()

    def api(self):
        def read(calls):
            reply = self.get("/api/v1/namespaces/" + self.ns + "/pods", calls)
            items = p.api_items(reply, self.ns, self.labels, self.digests)
            if not self.armed:
                p.baseline(reply, self.ns, self.labels, self.profile, self.digests)
            return {"items": items, "resource_version": reply["metadata"]["resourceVersion"]}

        return dict(o.observe("api", self.attempt, self.ns, read), interval_ns=p.INTERVAL)

    def owners(self):
        def read(calls):
            items = []
            for name in ("deployments", "replicasets"):
                reply = self.get("/apis/apps/v1/namespaces/" + self.ns + "/" + name, calls)
                p.require(reply["kind"] in ("DeploymentList", "ReplicaSetList") and not reply["metadata"].get("continue")
                          and isinstance(reply["items"], list), "incomplete_owner_list")
                for wrk in reply["items"]:
                    m = wrk["metadata"]
                    labels = wrk["spec"]["template"]["metadata"]["labels"]
                    if not all(labels.get(k) == v for k, v in self.labels.items()):
                        continue
                    desired = wrk["spec"]["replicas"]
                    items.append({"kind": name, "name": m["name"], "uid": m["uid"], "running": desired > 0,
                                  "parent": next((o["uid"] for o in m.get("ownerReferences", []) if o.get("controller")), None),
                                  "desired": desired, "current": wrk.get("status", {}).get("replicas"),
                                  "evict_scale_zero": m.get("annotations", {}).get("trustgap.io/evict-scaled-to-zero"),
                                  "resource_version": m["resourceVersion"]})
            return {"items": items}

        row = o.observe("owners", self.attempt, self.ns, read)
        self.send(row)
        return row

    def record(self, row):
        row["arrival_ns"] = time.monotonic_ns()
        row["arrival_utc_ns"] = time.time_ns()
        with self.lock:
            key = row["probe"], row["host"]
            if key in self.rows:
                self.rows[key].append(row)
            elif row["probe"] == "bind":
                self.bindings.append(row)
            elif row["probe"] == "witness":
                self.witness_records.append(row)
            self.send(row)
            if row["probe"] == "sync":
                token = row["key"]
                event, start = self.pending.pop(token)
                record = dict(host=row["host"], boot=row["boot"], key=token,
                              offset_bounds_ns=[start["start_utc_ns"] - row["end_utc_ns"],
                                                row["arrival_utc_ns"] - row["start_utc_ns"]],
                              roundtrip_ns=row["arrival_ns"] - start["start_ns"])
                self.sync_records.append(record)
                event.set()
            elif row["probe"] == "bind" and row["state"] == "UNKNOWN":
                self.failure.append("binding_failed:" + str(row["error"]))

    def node_loop(self, node):
        proc = self.processes[node]
        for line in proc.stdout:
            row = json.loads(line)
            p.require(row["attempt"] == self.attempt and row["scope"] == self.ns and row["host"] == node
                      and row["probe"] in ("cri", "linux", "bind", "sync", "witness"), "event_mismatch")
            self.record(row)
        if not self.stop.is_set():
            raise ValueError("node_observer_stopped")

    def launch(self, fn, *args):
        def guard():
            try:
                fn(*args)
            except BaseException as exc:
                with self.lock:
                    self.failure.append(type(exc).__name__)

        t = threading.Thread(target=guard, daemon=True)
        self.threads.append(t)
        t.start()

    def check(self):
        if self.failure:
            raise RuntimeError("p14: " + ",".join(self.failure))
        if time.monotonic() > self.deadline:
            raise TimeoutError("p14 observation deadline")
        if self.armed and not self.closed and not self.in_followup:
            with self.lock:
                for key, records in self.rows.items():
                    latest = next((r for r in reversed(records) if r["state"] != "UNKNOWN"), None)
                    if latest is None or time.monotonic_ns() - latest["arrival_ns"] > 3 * p.SECOND:
                        raise RuntimeError("p14 instrument absent: " + "/".join(key))

    def sync(self):
        for node in self.nodes:
            records = []
            for _ in range(3):
                key = "sync-" + uuid.uuid4().hex
                msg = threading.Event()
                self.pending[key] = msg, o.start()
                self.processes[node].stdin.write((key + "\n").encode())
                self.processes[node].stdin.flush()
                if not msg.wait(3):
                    self.check()
                    raise TimeoutError("sync timeout")
                records.append(self.sync_records[-1])
            best = min(records, key=lambda x: x["roundtrip_ns"])
            k = best["host"], best["boot"]
            a, b = best["offset_bounds_ns"]
            p.require(a <= b and b - a < 500_000_000, "clock_offset")
            old = self.clocks.get(k)
            self.clocks[k] = [min(old[0], a) if old else a, max(old[1], b) if old else b]
        self.send({"probe": "sync_bounds", "attempt": self.attempt, "event": uuid.uuid4().hex,
                   "records": list(self.sync_records[-3 * len(self.nodes):])})

    def ready(self):
        with self.lock:
            if len(self.witness_records) != len(self.nodes):
                return False
            if not all(len(rows) >= 2 for rows in self.rows.values()):
                return False
            latest = [s[-1] for s in self.rows.values()]
            if any(row["state"] == "UNKNOWN" for row in latest):
                return False
            pods = self.rows["api", o.HOST][-1]["items"]
            if len(pods) != 2 or any(pod["node"] not in self.nodes for pod in pods):
                return False
            for node in self.nodes:
                expected = {(c["uid"], c["cid"]) for c in pods if c["node"] == node}
                for key in ("cri", "linux"):
                    items = self.rows[key, node][-1]["items"]
                    if expected != {(c["uid"], c["cid"]) for c in items if c["running"]}:
                        return False
            return True

    def __enter__(self):
        try:
            ident = json.loads(IDENTITY.read_text())
            expected = sorted(k for k in ident if re.fullmatch("trg-[a-z0-9-]+-worker[0-9]*", k))
            p.require(self.nodes and self.nodes == expected and
                      all(re.fullmatch("[a-f0-9]{64}", ident[n]) for n in self.nodes), "wrong_cluster_nodes")
            self.deadline = time.monotonic() + self.duration
            def validate(calls):
                uid = self.get("/api/v1/namespaces/kube-system", calls)["metadata"]["uid"]
                p.require(uid and uid == ident["system_uid"], "wrong_cluster")
                return dict(items=[{"uid": uid, "running": True}])
            proof = o.observe("identity", self.attempt, self.ns, validate)
            self.send(proof)
            p.require(proof["state"] == "PRESENT", "unverified_cluster")
            p.require(AGENT.resolve(strict=True) == AGENT, "binary_link")
            binary = AGENT.read_bytes()
            sha = hashlib.sha256(binary).hexdigest()
            for node in self.nodes:
                cmd = ["docker", "exec", "-i", ident[node], "sh", "-ec", INSTALL, "observer",
                       str(len(binary)), sha, self.ns, self.attempt, node, str(self.duration), ",".join(self.digests)]
                self.started[node] = o.start()
                proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, bufsize=-1)
                self.processes[node] = proc
                self.launch(self.node_loop, node)
                proc.stdin.write(binary)
                proc.stdin.flush()
            self.launch(o.poll, self.api, self.record, self.stop, self.duration)
            timeout = time.monotonic() + 15
            while not self.ready():
                self.check()
                if time.monotonic() > timeout:
                    raise TimeoutError("p14 baseline timeout")
                time.sleep(.05)
            self.sync()
            owners = self.owners()
            with self.lock:
                self.check()
                p.require(self.ready(), "baseline_lost")
                self.baseline = self.rows["api", o.HOST][-1]["items"]
                owned = owners.get("items", [])
                rs = [item for item in owned if item["kind"] == "replicasets"]
                deps = [item for item in owned if item["kind"] == "deployments"]
                p.require(len(rs) == len(deps) == 1 and rs[0]["parent"] == deps[0]["uid"]
                          and rs[0]["uid"] == self.baseline[0]["rs_uid"]
                          and rs[0]["desired"] == deps[0]["desired"] == 2, "wrong_owner")
                self.rows = {k: [v[-1]] for k, v in self.rows.items()}
                self.arm_events = {"/".join(k): v[0]["event"] for k, v in self.rows.items()}
                self.armed = True
                self.send(dict(probe="armed", event=uuid.uuid4().hex, attempt=self.attempt,
                               arm_events=self.arm_events, baseline=self.baseline, **o.start()))
            return self
        except BaseException:
            self.close()
            raise

    def summary(self):
        self.check()
        if not self.closed:
            self.sync()
            self.owners()
        with self.lock:
            result = analyze(self.rows, self.baseline, self.clocks)
            result.update(clocks=[{"host": k[0], "boot": k[1], "offset_bounds_ns": interval}
                                  for k, interval in self.clocks.items()], arm_events=self.arm_events)
            return result

    def close(self):
        if self.closed:
            return
        self.stop.set()
        for proc in self.processes.values():
            try:
                proc.stdin.write(b"stop\n")
                proc.stdin.close()
            except BrokenPipeError:
                pass
        for node, proc in self.processes.items():
            try:
                rc = proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.wait(timeout=3)
                self.failure.append("agent_stop_timeout")
            err = proc.stderr.read()
            reason = next((name for name in ("Permission denied", "not found", "Text file busy",
                           "No such file", "exec format error", "node_mismatch", "read-only")
                           if name.encode() in err), "exec")
            status = dict(self.started[node], probe="docker_agent", attempt=self.attempt,
                          host=o.HOST, boot=o.BOOT, node=node, event=uuid.uuid4().hex, rc=rc,
                          stderr_bytes=len(err), error=reason if rc else None)
            o.finish(status)
            self.send(status)
            if rc:
                self.failure.append("agent_exit_" + str(rc))
        for t in self.threads:
            t.join(timeout=3)
            if t.is_alive():
                self.failure.append("thread_stalled")
        for proc in self.processes.values():
            proc.stdout.close()
            proc.stderr.close()
        self.closed = True

    def __exit__(self, exc_type, exc, tb):
        self.close()
        if exc is None:
            self.check()

