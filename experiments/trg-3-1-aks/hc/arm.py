# SPDX-License-Identifier: Apache-2.0
"""AKS adapter for one TRG 3.1 P5 main arm. No operator lifecycle here.

Use the frozen P5 measurement modules. Set p5_source.ROOT to the absolute private
directory before making the embedded source, mkdir ROOT/raw/attempt privately,
open journal there as a new text file, then start srv.serve_forever in a thread.
    srv = p5_source.make_server("raw", campaign, attempt, port=18773,
                                embedded=True, target="aks")
    a = Arm(path, journal, campaign=campaign, attempt=attempt, namespace=ns,
            strategy=strategy, pair=main_pair(pair_id), images=ordered_12_refs,
            registries={registry_host}, image_ids={ref: [digest, ...], ...},
            srv=srv, collector_log=absolute_path_for_TRG_COLLECTOR)
    a.prepare()  # operator MUST still be stopped, Flux objects provisioned
    # Spawn a fresh, directly supervised child with TRG_COLLECTOR and TRG_STATUS.
    a.setup(operator=identity(proc.pid, expected_executable_sha256))
    a.measure()
    # In finally stop and reap the child, shutdown/join/close srv, preserve logs.
    row = a.reduce()  # only after success, with journal still open

Journal and row are private. The phase and constant diagnostic of a Refusal
are safe for the supervisor. Never publish exception bodies or headers. No
Kubernetes mutation except one POST after a named ConfigMap NotFound. No attempt may reuse the
ConfigMap or any observed ATA. Only the inert workloads are shared across ranks. No automatic cleanup.
"""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import time
from urllib.parse import quote

from src import p5, p5_live, p5_source, p5_accounting

SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
TARGETS = {"PeriodicUniform": "trg31-hc-u", "Adaptive": "trg31-hc-a"}
RANK = "trg31.io/rank"
CAMPAIGN = "trg31-hc"
LABEL, SLOT = p5_live.LABEL, p5_live.APP
stamp = p5_source.stamp


class Refusal(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refusal(reason)


def main_pair(pair_id):
    """Use the uncompressed p5v3 order and timings, without reshuffling."""
    pairs = p5.plan(accelerated=True)
    require(len(pairs) == 60 and len({p["pair_id"] for p in pairs}) == 60, "main_population")
    matches = [p for p in pairs if p["pair_id"] == pair_id]
    require(len(matches) == 1, "unknown_pair")
    pair = matches[0]
    duration, events = p5_live.schedule(pair, False, False)
    require(duration == 72 and pair["budget_cpm"] in (120, 180)
            and sorted(pair["order"]) == sorted(p5.STRATEGIES)
            and 0 <= pair["warmup_ms"] < 4000 and len(events) == 12
            and {e["slot"] for e in events} == set(p5.SLOTS)
            and all(10000 <= e["offset_ms"] < 28000 for e in events), "main_design")
    return pair


def manifests(rank, ns, campaign, images, pair, strategy, source_port, public):
    """Own only the ranked ATA and evidence names. Keep the 12 workloads unchanged."""
    require(type(rank) is int and 1 <= rank <= 60 and campaign == CAMPAIGN
            and ns == TARGETS.get(strategy) and strategy in pair["order"]
            and source_port == 18773 and pair == p5.plan(accelerated=True)[rank-1],
            "manifest_rank")
    cfg, deps, atas = p5_live.manifests(ns, campaign, images, pair, strategy, source_port, public)
    tag = f"r{rank:02d}"
    cfg["metadata"]["name"] = p5_live.SOURCE_NAME + "-" + tag
    cfg["metadata"]["labels"][RANK] = tag
    cfg["immutable"] = True
    # p5_live shares each metadata dict between its Deployment and ATA.
    for slot, ata in zip(p5.SLOTS, atas, strict=True):
        md = ata["metadata"]
        ata["metadata"] = dict(md, name=f"p5-{tag}-{slot}", labels={**md["labels"], RANK:tag})
    return cfg, deps, atas


def _live(pid):
    require(type(pid) is int and pid > 1, "operator_pid")
    proc = Path("/proc") / str(pid)
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    require(fields[0] not in ("Z", "X") and int(fields[1]) == os.getpid()
            and int(fields[19]) > 0, "operator_not_live_child")
    exe = (proc / "exe").stat()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(boot and os.readlink(proc / "ns/time") == os.readlink("/proc/self/ns/time"),
            "operator_clock")
    return dict(pid=pid, starttime=int(fields[19]), identity=f"{boot}:{pid}:{fields[19]}",
                exe=[exe.st_dev, exe.st_ino, exe.st_size, exe.st_ctime_ns])


def identity(pid, expected_sha256):
    """Use the verified binary's lowercase hex SHA-256, not an image digest."""
    require(re.fullmatch("[a-f0-9]{64}", expected_sha256), "operator_pin")
    live = _live(pid)
    with open(f"/proc/{pid}/exe", "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    require(live == _live(pid) and digest == expected_sha256, "operator_binary")
    return dict(live, sha256=digest)


def _subset(actual, expected):
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(k in actual and _subset(actual[k], v)
                                                for k, v in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and len(actual) == len(expected) and all(
            _subset(a, b) for a, b in zip(actual, expected))
    return type(actual) is type(expected) and actual == expected


def _owner(meta, parent):
    refs = meta.get("ownerReferences", [])
    require(len(refs) == 1 and _subset(refs[0], parent), "controller_owner")


def _pod_spec(spec, expected):
    require(_subset(spec, expected) and not any(spec.get(k) for k in (
        "initContainers", "ephemeralContainers", "hostNetwork", "hostPID", "hostIPC",
        "shareProcessNamespace", "volumes")), "pod_spec")
    c = spec["containers"][0]
    require(not any(c.get(k) for k in ("args", "env", "envFrom", "volumeMounts",
            "volumeDevices", "lifecycle", "startupProbe", "livenessProbe", "readinessProbe"))
            and not c["securityContext"].get("privileged")
            and not c["securityContext"]["capabilities"].get("add")
            and c["resources"] == expected["containers"][0]["resources"], "container_spec")


class Arm(p5_live.Arm):
    """The schedule, signature validation, publication, measure and reduce are inherited."""

    def __init__(self, path, journal, *, campaign, attempt, namespace, strategy, images,
                 registries, image_ids, srv, collector_log, pair=None,
                 metrics_port=18771, source_port=18773):
        require(namespace == TARGETS.get(strategy) and namespace, "strategy_namespace")
        require((source_port, metrics_port) == (18773, 18771), "main_ports")
        require(type(pair) is dict, "main_pair_required")
        selected = main_pair(pair["pair_id"])
        require(pair == selected, "main_pair")
        require(campaign == CAMPAIGN, "campaign")
        expected = "hc" + ("u" if strategy == "PeriodicUniform" else "a")
        rank = p5.plan(accelerated=True).index(selected)+1
        require(attempt == expected + f"{rank:02d}", "main_attempt")
        self.rank, self.tag = rank, f"r{rank:02d}"
        first, last = (os.environ.get(k, "") for k in ("HC_FIRST", "HC_LAST"))
        require(all(re.fullmatch(r"[1-9][0-9]?", n) for n in (first,last)), "range_required")
        self.first, self.last = int(first), int(last)
        require(1 <= self.first <= rank <= self.last <= 60
                and self.last - self.first < 3, "rank_outside_range")
        if self.first == 1:
            previous = os.environ.get("HC_PREVIOUS_SHA256", "")
            require(re.fullmatch(r"[0-9a-f]{64}", previous) and previous != "0"*64,
                    "retry_receipt_required")
        require(re.fullmatch("[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?", campaign), "campaign_label")
        path = Path(path)
        require(path.is_absolute() and path.resolve() == path and path.is_dir()
                and path == p5_source.ROOT / "raw" / p5_source.checked_id(attempt),
                "attempt_directory")
        require(srv.server_address == ("127.0.0.1", source_port)
                and _subset(srv.journal.base, dict(campaign=campaign, attempt=attempt,
                                                   scope="raw", target="aks"))
                and not srv.journal.records, "fresh_source")
        require(isinstance(registries, (set, list, tuple, frozenset)) and registries
                and all(re.fullmatch("[a-z0-9][a-z0-9.-]*[a-z0-9]", r) for r in registries),
                "registry_hosts")
        images = list(images)
        require(len(images) == 12 and len(set(images)) == 12
                and all(p5.REF.fullmatch(x) and x.partition("@")[0] in
                        {r + "/trg/p5" for r in registries} for x in images), "image_refs")
        allowed = {}
        for ref in images:
            values = image_ids.get(ref, [ref.split("@")[1]])
            require(isinstance(values, (list, tuple, set)) and values and
                    all(re.fullmatch(r"sha256:[a-f0-9]{64}", d) for d in values), "cri_pins")
            allowed[ref] = sorted(set(values))
        require(len(set().union(*allowed.values())) == sum(map(len, allowed.values())),
                "ambiguous_cri_pins")
        super().__init__(path, journal, campaign=campaign, attempt=attempt, namespace=namespace,
                         images=images, strategy=strategy, pair=selected, pilot=False,
                         calibration=False, srv=srv, image_ids=allowed,
                         metrics_port=metrics_port, source_port=source_port)
        self.meta["target"] = "aks"
        self.public = srv.RequestHandlerClass.store.public_key_b64
        require(len(base64.b64decode(self.public, validate=True)) == 32, "public_key")
        self.cfg, deps, atas = manifests(rank, namespace, campaign, images, self.pair,
                                                strategy, source_port, self.public)
        self.deps = dict(zip(p5.SLOTS, deps))
        self.atas_expected = dict(zip(p5.SLOTS, atas))
        self.rspath = self.deppath.rsplit("/", 1)[0] + "/replicasets"
        self.podpath = self.core + "/pods"
        self.cms = self.core + "/configmaps"
        self.cmname = self.cfg["metadata"]["name"]
        self.cm = self.cms + "/" + self.cmname
        self.meta.update(hc_rank=rank, hc_evidence_name=self.cmname)
        self.inventory_path = self.atapath
        self.atapath += "?labelSelector=" + quote(RANK + "=" + self.tag, safe="")
        self.collector_log = Path(collector_log)
        self.pins = {}
        self.owners = {}
        self.hashes = {}
        self.phase = "new"

    def check_target(self):
        require((SA / "namespace").read_text().strip() == "trg-q1"
                and TARGETS[self.strategy] == self.namespace, "collector_namespace")
        self.ctx = ssl.create_default_context(cafile=str(SA / "ca.crt"))
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def create(self, url, body):
        raise Refusal("legacy_create_disabled")

    def _api(self, name, url, view, *, absent=False, create=False):
        if create:
            require(url == self.cms and not absent and self.phase == "cm-create", "write_scope")
        else:
            require(url in (self.cm, self.deppath, self.rspath, self.atapath, self.podpath, self.inventory_path)
                    and (not absent or url == self.cm), "read_scope")
        conn = http.client.HTTPSConnection("kubernetes.default.svc", 443, timeout=6, context=self.ctx)
        start, code = stamp(), None
        try:
            token = (SA / "token").read_text().strip()
            require(token and not any(c.isspace() for c in token), "service_account_token")
            conn.request("POST" if create else "GET", url,
                         body=json.dumps(self.cfg).encode() if create else None,
                         headers={"Authorization": "Bearer " + token,
                                  "Content-Type": "application/json", "Accept": "application/json"})
            reply = conn.getresponse()
            code, data = reply.status, reply.read()
            end = stamp()
            expected = 404 if absent else (201 if create else 200)
            require(code == expected, "config_exists" if absent and code == 200 else "api_http")
            obj = json.loads(data)
            if absent:
                require(_subset(obj, {"kind": "Status", "reason": "NotFound", "code": 404,
                                      "details": {"name": self.cmname, "kind": "configmaps"}}),
                        "config_absence_unconfirmed")
                result = {"absent": True}
            else:
                result = view(obj)
            return self.log(name, start, end, result=result, code=code)
        except Exception as exc:
            reason = str(exc) if isinstance(exc, Refusal) else type(exc).__name__
            self.log(name, start, stamp(), rc=1, code=code, error=reason)
            raise Refusal(name + "_" + reason) from None
        finally:
            conn.close()

    def call(self, name, url, *, port=None, body=None, view=lambda x: x, plaintext=False):
        if port is not None:
            metric = (name, url, port, body, plaintext) == (
                "metrics", "/metrics", self.metrics_port, None, True)
            revoke = (name == "revoke" and port == self.source_port and body == {}
                      and not plaintext and url in {
                          "/admin/revoke/" + quote(x, safe="") for x in self.images})
            require(metric or revoke, "loopback_scope")
            return super().call(name, url, port=port, body=body, view=view, plaintext=plaintext)
        require(body is None and not plaintext and url in (self.atapath, self.podpath),
                "sampling_scope")

        def checked(obj):
            self._objects(obj, "Pod" if url == self.podpath else "ArtifactTrustAssessment")
            return view(obj)
        return self._api(name, url, checked)

    def _metadata(self, obj, kind, version):
        md = obj["metadata"]
        require(obj.get("kind", kind) == kind and obj.get("apiVersion", version) == version
                and md["namespace"] == self.namespace and md["labels"].get(LABEL) == self.campaign
                and md["uid"] and md["resourceVersion"] and not md.get("deletionTimestamp"),
                "object_identity")
        return md

    def _inventory(self, obj):
        """One bounded, unfiltered list. Reject any unrelated or ambiguous enrollment."""
        require(obj["kind"] == "ArtifactTrustAssessmentList" and obj["apiVersion"] == p5_live.ATA
                and obj["metadata"]["resourceVersion"], "rank_inventory")
        ids, names, records, counts = set(), set(), [], {}
        pairs = p5.plan(accelerated=True)
        for item in p5_live.listing(obj):
            md = self._metadata(item, "ArtifactTrustAssessment", p5_live.ATA)
            tag, slot = md["labels"].get(RANK, ""), md["labels"].get(SLOT)
            require(re.fullmatch("r[0-9]{2}", tag) and 1 <= int(tag[1:]) <= self.last
                    and slot in self.refs and md["name"] == f"p5-{tag}-{slot}"
                    and md["uid"] not in ids and md["name"] not in names
                    and md["generation"] == 1 and not md.get("ownerReferences"), "foreign_rank")
            n = int(tag[1:])
            expected = p5.settings(pairs[n-1]["budget_cpm"], self.strategy, p5.SLOTS[slot])
            expected.update(artifactRef=self.refs[slot],
                            workload=dict(kind="Deployment", name="p5-"+slot, namespace=self.namespace))
            require(item["spec"] == expected, "rank_spec")
            require(n < self.rank or not item.get("status"), "stale_rank")
            ids.add(md["uid"])
            names.add(md["name"])
            counts[tag] = counts.get(tag, 0) + 1
            if tag == self.tag:
                self.pins["ArtifactTrustAssessment", slot] = md["uid"]
            records.append([tag, slot, md["uid"], md["name"], md["resourceVersion"],
                            md["generation"], bool(item.get("status"))])
        require(all(n == 12 for n in counts.values())
                and all(f"r{i:02d}" in counts for i in range(self.first, self.last+1)),
                "incomplete_rank")
        raw = json.dumps(sorted(records), separators=(",", ":"), allow_nan=False).encode()
        return dict(counts=counts, rank=self.tag, sha256=hashlib.sha256(raw).hexdigest())

    def _objects(self, obj, kind):
        version = {"Pod": "v1", "ArtifactTrustAssessment": p5_live.ATA}.get(kind, "apps/v1")
        require(obj["kind"] == kind + "List" and obj["apiVersion"] == version
                and obj["metadata"]["resourceVersion"], "list_identity")
        observed = {}
        for item in p5_live.listing(obj):
            md = self._metadata(item, kind, version)
            slot = md["labels"][SLOT]
            require(slot in self.refs and slot not in observed, "foreign_or_duplicate_slot")
            role = (kind, slot)
            uid = md["uid"]
            require(self.pins.setdefault(role, uid) == uid, "object_replaced")
            observed[slot] = dict(uid=uid, name=md["name"], rv=md["resourceVersion"])
            spec = item["spec"]
            dep = self.deps[slot]
            expected = dep["spec"]["template"]["spec"]
            labels = dep["metadata"]["labels"]
            if kind in ("Deployment", "ArtifactTrustAssessment"):
                names = self.atas_expected if kind == "ArtifactTrustAssessment" else self.deps
                require(md["name"] == names[slot]["metadata"]["name"] and md["generation"] >= 1
                        and not md.get("ownerReferences"), "managed_object_scope")
                observed[slot]["generation"] = md["generation"]
            if kind == "ArtifactTrustAssessment":
                require(md["labels"].get(RANK) == self.tag and md["generation"] == 1
                        and spec == self.atas_expected[slot]["spec"], "ata_spec")
                if self.phase != "operator":
                    require(not item.get("status"), "stale_assessment")
                continue
            if kind == "Deployment":
                require(spec["replicas"] == 1 and not spec.get("paused")
                        and spec["selector"] == {"matchLabels": labels}
                        and spec["template"]["metadata"]["labels"] == labels, "deployment_spec")
                _pod_spec(spec["template"]["spec"], expected)
            elif kind == "ReplicaSet":
                _owner(md, self.owners["Deployment", slot])
                h = md["labels"].get("pod-template-hash")
                self.hashes[slot] = h
                complete = dict(labels, **{"pod-template-hash": h})
                require(h and spec["replicas"] == 1 and md["name"] == dep["metadata"]["name"] + "-" + h
                        and spec["selector"] == {"matchLabels": complete}
                        and spec["template"]["metadata"]["labels"] == complete, "replica_spec")
                _pod_spec(spec["template"]["spec"], expected)
            else:
                _owner(md, self.owners["ReplicaSet", slot])
                _pod_spec(spec, expected)
                require(md["labels"].get("pod-template-hash") == self.hashes[slot], "pod_template")
                status = item.get("status", {})
                states = status.get("containerStatuses", [])
                require(status.get("phase") not in ("Succeeded", "Failed")
                        and len(states) <= 1 and all(s["name"] == "target" and
                        s["restartCount"] == 0 for s in states), "pod_status")
                if states and states[0].get("ready"):
                    require(spec.get("nodeName") and status.get("phase") == "Running", "pod_node")
            if kind in ("Deployment", "ReplicaSet"):
                self.owners[role] = dict(kind=kind, apiVersion=version, name=md["name"],
                                         uid=uid, controller=True)
        require(len(observed) == len({v["uid"] for v in observed.values()}), "duplicate_uid")
        if kind != "Pod" and (kind != "ReplicaSet" or self.phase != "workload"):
            require(set(observed) == set(p5.SLOTS), "missing_" + kind)
        return observed

    def _config(self, obj):
        md = self._metadata(obj, "ConfigMap", "v1")
        require(_subset(obj, self.cfg) and obj["data"] == self.cfg["data"]
                and not obj.get("binaryData") and not md.get("ownerReferences"), "config_drift")
        return dict(uid=md["uid"], rv=md["resourceVersion"],
                    key_sha256=hashlib.sha256(base64.b64decode(self.public)).hexdigest())

    def prepare(self):
        require(self.phase == "new", "prepare_once")
        start = stamp()
        try:
            self.phase = "preflight"
            self.check_target()
            log = self.collector_log
            require(log.is_absolute() and log.resolve() == log and log.parent.is_dir()
                    and not os.path.lexists(log), "collector_path")
            self._api("config-absent", self.cm, None, absent=True)
            atas = list(self.atas_expected.values())
            initial = stamp()
            self.log("plan", initial, initial, result=dict(events=self.events, duration_s=self.duration,
                     warmup_ms=self.pair["warmup_ms"],
                     refs=self.refs, specs=[x["spec"] for x in atas], columns=[
                     "slot","uid","rv","generation","observed_generation","state","action",
                     "evidence_timestamp","last_checked_at","deletion"]))
            self.phase = "workload"
            self._api("deployments", self.deppath, lambda d: self._objects(d, "Deployment"))
            deadline = time.monotonic() + 90
            while True:
                replicas = self._api("replicasets", self.rspath,
                                     lambda d: self._objects(d, "ReplicaSet"))["result"]
                if len(replicas) == 12 and self.pods():
                    break
                require(time.monotonic() < deadline, "workload_not_ready")
                time.sleep(.5)
            self.phase = "unobserved"
            self._api("rank-inventory", self.inventory_path, self._inventory)
            records = self._api("assessments-before", self.atapath,
                                lambda d: self._objects(d, "ArtifactTrustAssessment"))["result"]
            self.uids = {s: v["uid"] for s, v in records.items()}
            self.phase = "cm-create"
            created = self._api("config-create", self.cms, self._config, create=True)["result"]
            self.phase = "cm-confirm"
            self.config = self._api("config-confirm", self.cm, self._config)["result"]
            require(created == self.config, "config_changed")
            require(not self.srv.journal.records and not self.srv.journal.failed.is_set()
                    and not os.path.lexists(log), "premature_activity")
            self.phase = "prepared"
            self.prepared_ns = time.monotonic_ns()
            return self.log("prepared", start, stamp(), result=dict(
                config=self.config, assessments=self.uids, image_ids=self.image_ids,
                assessment_names={k: v["metadata"]["name"] for k, v in self.atas_expected.items()}))
        except Exception as exc:
            reason = str(exc) if isinstance(exc, Refusal) else type(exc).__name__
            self.log("prepare-refused", start, stamp(), rc=1, error=self.phase + "_" + reason)
            self.phase = "refused"
            raise Refusal(reason) from None

    def setup(self, *, operator):
        require(self.phase == "prepared", "not_prepared")
        self.operator = identity(operator["pid"], operator["sha256"])
        require(self.operator == operator, "operator_identity")
        self.phase = "operator"
        now = stamp()
        self.log("operator", now, now, result=self.operator)
        deadline = time.monotonic() + 45
        while True:
            sample, states = self.atas()
            if len(states) == 12 and all(s == "TRUSTED" for s in states.values()):
                break
            require(time.monotonic() < deadline, "initial assessments not trusted")
            time.sleep(.25)
        self.pods()
        if self.pair.get("warmup_ms", 0) and not self.pilot:
            start = stamp()
            time.sleep(self.pair["warmup_ms"] / 1000)
            self.log("window-shift", start, stamp(), result=self.pair["warmup_ms"])
            sample, states = self.atas()
            require(len(states) == 12 and set(states.values()) == {"TRUSTED"}, "shift safety gate")
            self.pods()
        self.before = sample
        # The source log follows socket writes and can lag the API observation slightly.
        deadline = time.monotonic() + 2
        while True:
            with self.srv.journal.lock:
                got = list(self.srv.journal.records)
            for x in got:
                self.verify(x["record"], x["subject"], "trusted")
            if {r["subject"] for r in got} == set(self.images):
                break
            require(time.monotonic() < deadline, "missing successful initial GET")
            time.sleep(.05)

    def _operator_id(self):
        live = _live(self.operator["pid"])
        require(_subset(self.operator, live), "operator_changed")
        return live["identity"]

    def read_metrics(self):
        ident = self._operator_id()

        def select(text):
            relevant = [line for line in text.splitlines() if line.startswith((
                "process_start_time_seconds ", "trustgap_collector_calls_total{",
                "trustgap_collector_calls_skipped_total{", "process_cpu_seconds_total ",
                "process_resident_memory_bytes "))]
            require(ident == self._operator_id(), "operator_changed_during_scrape")
            return dict(p5_live.metrics("\n".join(relevant), self.strategy), lines=relevant,
                        operator_identity=ident)
        return self.call("metrics", "/metrics", port=self.metrics_port, plaintext=True, view=select)

    def account(self):
        # The compatible Go trace opens TRG_COLLECTOR with O_EXCL and emits one record
        # per operation. Its reconcile_id is <PID>-<sequence>. Read after reap.
        require(self.phase == "operator" and self.srv.journal.file.closed
                and not self.srv.journal.failed.is_set(), "source_incomplete")
        path = self.collector_log
        require(path.resolve() == path and path.is_file() and path.stat().st_nlink == 1,
                "collector_missing_or_linked")
        raw = path.read_bytes()
        require(raw.endswith(b"\n"), "collector_truncated")
        operations = [json.loads(line) for line in raw.splitlines()]
        prefix = str(self.operator["pid"]) + "-"
        for op in operations:
            rid = op["reconcile_id"]
            require(re.fullmatch(prefix + r"[1-9][0-9]*", rid)
                    and re.fullmatch(rid + r"-[1-9][0-9]*", op["request_id"])
                    and op["artifact_ref"] in self.images and op["strategy"] == self.strategy
                    and op["source_type"] == "ControlledEvidence"
                    and op["start_mono_ns"] >= self.prepared_ns, "collector_scope")
        result = p5_accounting.account(self.begin, self.end, operations,
                                       self.srv.journal.records, set(self.images),
                                       self.strategy, self.duration)
        t = stamp()
        self.log("collector", t, t, result=dict(sha256=hashlib.sha256(raw).hexdigest(),
                                                operations=len(operations)))
        return result
