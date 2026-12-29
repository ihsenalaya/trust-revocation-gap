"""Un essai local TRG signé P1/P4. L'appelant détient le verrou et gère le namespace."""
from __future__ import annotations

from datetime import datetime
import http.client
import gzip
import hashlib
import shutil
import json
import os
import re
from pathlib import Path
import threading
import time
import urllib.parse
import uuid

from . import p14 as p, p14_live as live, p14_observe as o, p5_source, p14_follow as verify, status_join

CAMPAIGN = "trg-kind-20261228t1329z-3b4e2d1"
PROXY = "http://127.0.0.1:18770"
SOURCE_PORT = 18773
LABEL = "trg.campaign/id"
TARGET = "kind-wsl"
NODES = ["trg-suite-3b4e2d1-worker", "trg-suite-3b4e2d1-worker2"]
DIGESTS = {p.digest(p.REF),
           "sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f",
           "sha256:b116e155074440ffd9e449559433feb4cd2341eb3554b1da1c638c976e56451d"}
ATA = "trust.trustgap.io/v1alpha1"
NAME = "p14-work"
ENC = urllib.parse.quote(p.REF, safe="")


def utc_ns(iso):
    dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    p.require(dt.utcoffset() is not None, "missing_timezone")
    return int(dt.timestamp()) * p.SECOND + dt.microsecond * 1000


def manifests(ns, profile, block, long, public):
    o.check_ns(ns)
    p.require(profile in p.PROFILES and isinstance(block, int) and block >= 1, "invalid_profile_or_block")
    labels = {LABEL: CAMPAIGN, "app": NAME}
    cfg = dict(apiVersion="v1", kind="ConfigMap",
               metadata=dict(name="trustgap-controlled-evidence", namespace=ns, labels={LABEL: CAMPAIGN}),
               data=dict(baseURL=f"http://127.0.0.1:{SOURCE_PORT}", trustedPublicKeyB64=public))
    grace, cmd = p.PROFILES[profile]
    c = dict(name="app", image=p.REF, imagePullPolicy="IfNotPresent", command=cmd,
             resources=dict(requests=dict(cpu="5m", memory="4Mi"), limits=dict(cpu="100m", memory="32Mi")),
             securityContext=dict(allowPrivilegeEscalation=False, capabilities=dict(drop=["ALL"]),
                                  readOnlyRootFilesystem=True))
    pod = dict(serviceAccountName="workload", automountServiceAccountToken=False,
               securityContext=dict(runAsNonRoot=True, runAsUser=65534,
                                    seccompProfile=dict(type="RuntimeDefault")), containers=[c])
    if grace == 0:
        pod["terminationGracePeriodSeconds"] = 0
    if not long:
        pod["nodeSelector"] = {"kubernetes.io/hostname": NODES[(block - 1) % len(NODES)]}
    else:
        pod["topologySpreadConstraints"] = [dict(topologyKey="kubernetes.io/hostname", maxSkew=1,
            whenUnsatisfiable="ScheduleAnyway", labelSelector=dict(matchLabels=labels))]
    meta = dict(name=NAME, namespace=ns, labels=labels)
    dep = dict(apiVersion="apps/v1", kind="Deployment", metadata=meta,
               spec=dict(replicas=2, selector=dict(matchLabels=labels),
                         template=dict(metadata=dict(labels=labels), spec=pod)))
    spec = dict(artifactRef=p.REF, criticality="Critical", stalenessBudget="5s", schedulingStrategy="PeriodicUniform",
                sources=[dict(type="ControlledEvidence", degradedCeiling="3s", untrustedCeiling="10s")],
                enforcementPolicy=dict(onRevoked="evict", onDegraded="audit", onUntrusted="audit"),
                workload=dict(kind="Deployment", name=NAME, namespace=ns))
    ata = dict(apiVersion=ATA, kind="ArtifactTrustAssessment", metadata=meta, spec=spec)
    return cfg, dep, ata


def statement(record, public, kind):
    s = record["statement"]
    p.require(s["subject"] == p.REF and s["version"] == (2 if kind == "revoked" else 1)
              and s["status"] == kind and record["signing_key_b64"] == public
              and p5_source.source.verify_statement(record), "invalid_signed_statement")
    return dict(s, committed=record["server_committed_at"], payload_sha256=record["payload_sha256"])


# Le protocole du binaire distingue sa cible de liaison par « target ».
# Le journal de campagne réserve ce nom à l'environnement de mesure.
BIND_FIELDS = ("uid", "cid", "pod", "image", "image_id", "image_ref", "name", "running")


def check_event(row, meta):
    p.require(meta.get("target") == TARGET and all(
        key in row and type(row[key]) is type(value) and row[key] == value for key, value in meta.items()
    ), "metadata_drift")
    if row["probe"] != "bind":
        p.require("binding_target" not in row, "unexpected_binding_target")
        return
    target = row.get("binding_target")
    p.require(type(target) is dict and set(target) == set(BIND_FIELDS)
              and all(type(target[k]) is str for k in BIND_FIELDS if k != "running")
              and re.fullmatch(r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}", target["uid"])
              and re.fullmatch(r"[a-f0-9]{64}", target["cid"]) and target["pod"]
              and target["name"] == "app" and target["running"] is True
              and p.digest(target["image_ref"] or target["image_id"]) in DIGESTS,
              "invalid_binding_target")
    if row["state"] == "UNKNOWN":
        # Conserver le diagnostic. La collecte et le rejeu refusent une liaison échouée.
        p.require(row.get("error") and not row.get("items"), "invalid_binding_failure")
        return
    items = row.get("items")
    p.require(row["state"] == "PRESENT" and isinstance(items, list) and len(items) == 1
              and items[0].get("running") is True
              and all(items[0].get(k) == v for k,v in target.items()), "binding_target_mismatch")


def journal_payload(row):
    """Séparer uniquement la cible du bind, sans modifier l'événement de l'agent."""
    p.require("binding_target" not in row, "duplicate_binding_target")
    payload = dict(row)
    if row["probe"] == "bind":
        p.require("target" in payload, "missing_binding_target")
        payload["binding_target"] = payload.pop("target")
    return payload


class Trial:
    def __init__(self, path, meta, f):
        self.path, self.meta, self.f = path, meta, f
        self.ns = meta["namespace"]
        self.core = "/api/v1/namespaces/" + self.ns
        self.apps = "/apis/apps/v1/namespaces/" + self.ns
        self.atas = "/apis/" + ATA + "/namespaces/" + self.ns + "/artifacttrustassessments"
        self.seq, self.lock = 0, threading.Lock()
        self.statuses = []
        self.labels = {LABEL: CAMPAIGN, "app": NAME}

    def emit(self, row):
        with self.lock:
            self.seq += 1
            r = dict(self.meta, host=o.HOST, boot=o.BOOT, event=uuid.uuid4().hex)
            r.update(journal_payload(row), seq=self.seq)
            check_event(r, self.meta)
            self.f.write(json.dumps(r, separators=(",", ":"), allow_nan=False) + "\n")
            self.f.flush()
            return r

    def call(self, kind, path, view, body=None, port=18770):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        row = dict(probe=kind, state="UNKNOWN", rc=None, code=None, error=None,
                   resolution_s={k: time.get_clock_info(k).resolution for k in ("time", "monotonic")}, **o.start())
        try:
            headers = {"Content-Type": "application/json"}
            if port == SOURCE_PORT:
                headers["X-TRG-Observer"] = "p14"
            conn.request("GET" if body is None else "POST", path,
                         body=None if body is None else json.dumps(body).encode(), headers=headers)
            response = conn.getresponse()
            row["code"] = response.status
            data = response.read()
            row["bytes"] = len(data)
            p.require(response.status in (200, 201), "wrong_http_status")
            row.update(result=view(json.loads(data)), rc=0, state="OK")
        except Exception as exc:
            row.update(error=type(exc).__name__, rc=1)
            raise
        finally:
            o.finish(row)
            conn.close()
            result = self.emit(row)
        return result

    def create(self, endpoint, body):
        def match(obj):
            m = obj["metadata"]
            p.require(m["namespace"] == self.ns and m["name"] == body["metadata"]["name"] and m["uid"]
                      and m["labels"][LABEL] == CAMPAIGN and not m.get("deletionTimestamp"), "creation_mismatch")
            return dict(uid=m["uid"], name=m["name"], rv=m["resourceVersion"])
        return self.call("create_" + body["kind"], endpoint, match, body)["result"]["uid"]

    def setup(self):
        ident = json.loads(live.IDENTITY.read_text())
        for ns in ("kube-system", self.ns):
            def check(reply):
                m = reply["metadata"]
                p.require(m["name"] == ns and m["uid"] and not m.get("deletionTimestamp"), "namespace_not_ready")
                if ns == self.ns:
                    p.require(m["labels"][LABEL] == CAMPAIGN, "wrong_campaign")
                else:
                    p.require(m["uid"] == ident["system_uid"], "wrong_cluster")
                return dict(uid=m["uid"], ns=ns)
            self.call("identity_ns", "/api/v1/namespaces/" + ns, check)

        def empty(reply):
            p.require(not reply["metadata"].get("continue") and reply["items"] == [], "residue_or_other_workload")
            return {"items": [], "rv": reply["metadata"]["resourceVersion"]}

        for endpoint in (self.atas, self.apps + "/deployments", self.apps + "/replicasets", self.core + "/pods"):
            self.call("no_residue_" + endpoint.split("/")[-1], endpoint, empty)
        cfg, dep, ata = manifests(self.ns, self.meta["profile"], self.meta["block"], self.meta["long"], self.public)
        self.emit(dict(probe="plan", dep=dep, ata=ata, digests=sorted(DIGESTS), protocol=verify.contract(self.meta["long"]), **o.start()))
        self.create(self.core + "/configmaps", cfg)
        self.create(self.apps + "/deployments", dep)

        def setup_pods(reply):
            p.require(not reply["metadata"].get("continue") and isinstance(reply["items"], list)
                      and len(reply["items"]) <= 2, "unexpected_setup_population")
            if len(reply["items"]) == 2 and all(
                    any(c.get("type") == "Ready" and c.get("status") == "True"
                        for c in r.get("status", {}).get("conditions", [])) for r in reply["items"]):
                return {"ready": True, "pods": p.baseline(reply, self.ns, self.labels, self.meta["profile"], DIGESTS)}
            return {"ready": False, "pods": [{"uid": r["metadata"]["uid"], "phase": r.get("status", {}).get("phase")}
                                             for r in reply["items"]]}
        deadline = time.monotonic() + 90
        while not self.call("starting_pods", self.core + "/pods", setup_pods)["result"]["ready"]:
            p.require(time.monotonic() < deadline, "startup_timeout")
            time.sleep(.5)
        self.uid = self.create(self.atas, ata)
        deadline = time.monotonic() + 45
        while self.ata()["result"]["trust"] != "TRUSTED":
            p.require(time.monotonic() < deadline, "ata_not_trusted")
            time.sleep(.25)

    def ata(self):
        def inspect(obj):
            m = obj["metadata"]
            p.require(m["uid"] == self.uid and m["namespace"] == self.ns and m["generation"] == 1
                      and not m.get("deletionTimestamp") and obj["spec"]["artifactRef"] == p.REF, "ata_changed")
            status = obj.get("status", {})
            trust = status.get("trustState")
            sources = status.get("sourceStates", [])
            if trust in ("TRUSTED", "REVOKED"):
                p.require(status.get("observedGeneration") == 1 and len(sources) == 1
                          and sources[0]["type"] == "ControlledEvidence" and sources[0].get("observed")
                          and sources[0].get("evidenceTimestamp"), "state_not_verified")
            return dict(uid=m["uid"], rv=m["resourceVersion"], trust=trust, sources=sources,
                        transition=status.get("lastTransition"), action=status.get("currentEnforcementAction"))

        sample = self.call("ata", self.atas + "/" + NAME, inspect)
        self.statuses.append(sample)
        return sample

    def access(self):
        p.require(not self.srv.journal.failed.is_set(), "source_instrumentation")
        with self.srv.journal.lock:
            return [r for r in self.srv.journal.records if r["route"] == "get" and not r.get("observer_probe")]

    def control(self, monitor):
        placement = {v["node"] for v in monitor.baseline}
        intended = set(NODES) if self.meta["long"] else {NODES[(self.meta["block"] - 1) % 2]}
        p.require(placement == intended, "wrong_placement")
        begin = o.start()
        self.emit(dict(probe="control_start", **begin))
        while True:
            monitor.check()
            current = self.ata()["result"]
            p.require(current["trust"] == "TRUSTED" and current["action"] != "evict", "control_transition")
            if time.monotonic_ns() - begin["start_ns"] >= 5 * p.SECOND:
                break
            time.sleep(.25)
        records = self.access()
        p.require(records and all(r["status"] == "OK" for r in records), "missing_control_reads")
        versions = {statement(r["record"], self.public, "trusted")["payload_sha256"] for r in records}
        p.require(len(versions) == 1, "evidence_changed")
        with monitor.lock:
            for (probe, host), samples in monitor.rows.items():
                expected = {(v["uid"], v["cid"]) for v in monitor.baseline if probe == "api" or v["node"] == host}
                p.require(all(s["state"] != "UNKNOWN" and
                              {(c["uid"], c["cid"]) for c in s["items"] if c["running"]} == expected
                              for s in samples), "control_workload_interrupted")
                if probe == "api":
                    p.require(all(len(s["items"]) == 2 and all(c["ready"] and not c["deleting"]
                              for c in s["items"]) for s in samples), "control_not_ready")
                p.require(not p.windows(samples)["gaps"], "control_sampling_gap")
        owners = monitor.owners()
        p.require(len(owners.get("items", [])) == 2 and all(c["desired"] == 2 for c in owners["items"]),
                  "control_scale_changed")
        o.finish(begin)
        self.control_record = self.emit(dict(probe="control_ok", reads=len(records),
            duration_s=(begin["end_ns"] - begin["start_ns"]) / p.SECOND,
            version=1, payload_sha256=next(iter(versions)), **begin))

    def measure(self):
        with live.Live(self.ns, self.labels, self.meta["profile"], DIGESTS,
                       self.meta["attempt"], NODES, PROXY, self.emit) as monitor:
            self.witness = verify.witnesses(monitor.witness_records, NODES)
            self.control(monitor)
            monitor.in_followup = True
            self.revoke = self.call("revoke", "/admin/revoke/" + ENC,
                lambda r: statement(r, self.public, "revoked"), body={}, port=SOURCE_PORT)
            self.available = self.call("availability", "/evidence/" + ENC,
                lambda r: statement(r, self.public, "revoked"), port=SOURCE_PORT)
            long = self.meta["long"]
            protocol = verify.contract(long)
            deadline = self.available["end_ns"] + protocol["before_reference_s"] * p.SECOND
            self.first_confirmed = refs = None
            self.follow_s = 0.0
            next_owner = 0
            snapshot_emitted = sync_done = False
            while True:
                monitor.check()
                self.access()
                sample = self.ata()
                if time.monotonic() >= next_owner:
                    monitor.owners()
                    next_owner = time.monotonic() + 1
                with monitor.lock:
                    rows, clocks, binds = monitor.rows, monitor.clocks, monitor.bindings
                    now = time.monotonic()
                    if not refs and time.monotonic_ns() < deadline and sample["result"]["trust"] == "REVOKED":
                        refs = verify.reference(rows, binds)
                        if refs:
                            self.first_confirmed = now
                            self.emit(dict(probe="confirmed", observed_mono_s=now, reference=refs, **o.start()))
                    expired = not refs and time.monotonic_ns() >= deadline
                    complete = False
                    if refs:
                        self.follow_s = now - self.first_confirmed
                        original = verify.deadline(rows, clocks, refs, long)
                        if time.time_ns() >= original:
                            state = verify.assess(rows, clocks, refs, long, binds)
                            expired = time.time_ns() >= state["cap_ns"]
                            if not snapshot_emitted and (state["legacy"]["covered"] or expired):
                                self.emit(dict(probe="legacy_snapshot", snapshot=state["legacy"], **o.start()))
                                snapshot_emitted = True
                            complete = state["covered"]
                    if (expired or complete) and sync_done:
                        self.follow = verify.assess(rows, clocks, refs, long, binds)
                        reason = "covered" if self.follow["covered"] else ("cap" if refs else "reference_timeout")
                        self.emit(dict(probe="observation_end", observed_mono_s=now, reason=reason,
                                       post_confirmation_target_s=protocol["original_s"], **o.start()))
                        break
                if expired or complete:
                    # Intégrer le second étalonnage avant de décider. Une correction des
                    # bornes peut imposer de reprendre les lectures sur certains flux.
                    monitor.sync()
                    sync_done = True
                    continue
                time.sleep(.25)
            self.final_owners = monitor.owners().get("items", [])
        self.observers = monitor.summary()
        self.identities = verify.identity(monitor.rows, monitor.baseline, monitor.bindings, DIGESTS)

    def reduce(self):
        t = self.revoke["result"]
        t0 = [utc_ns(t["issued_at"]), utc_ns(t["committed"]) + 999]
        p.require(t0[0] <= t0[1] and self.available["result"]["payload_sha256"] == t["payload_sha256"],
                  "bad_source_time")
        revoked = next((r for r in self.statuses if r["result"]["trust"] == "REVOKED"), None)
        reads = self.access()
        served = []
        for r in reads:
            if r["status"] == "OK":
                kind = r["record"]["statement"]["status"]
                statement(r["record"], self.public, kind)
                if kind == "revoked":
                    served.append(r)
        t_state = None
        if revoked:
            p.require(served, "missing_signed_response")
            previous = self.statuses[self.statuses.index(revoked) - 1]
            t_state = [max(previous["start_utc_ns"], served[0]["start"]["utc_ns"], t0[0]),
                       revoked["end_utc_ns"]]
            p.require(t_state[0] <= t_state[1], "reversed_status_clock")
        via = transport(self.meta["attempt"], self.ns,
                        served[0]["start"]["utc_ns"] if served else None,
                        revoked["end_utc_ns"] if revoked else None, revoked)
        outer_state = t_state
        if t_state and via.get("persisted"):
            t_state = [max(t_state[0], via["persisted"][0]), min(t_state[1], via["persisted"][1])]
            p.require(t_state[0] <= t_state[1], "status_transport_mismatch")
        obs = self.observers
        results = p.contrasts(obs["api"], obs["cri"], obs["initial_stop"], t0, t_state)
        status = "ok" if obs["confirmed"] and revoked and self.follow["covered"] else "censored"
        if obs["reappeared"] or (revoked and revoked["result"]["action"] != "evict"):
            status = "failed"
        event = served[0] if served else None
        timing = dict(t0=t0, t_state=t_state,
                      source_publication_issued=t["issued_at"], source_committed=t["committed"],
                      availability=[self.available[k] for k in ("start_utc_ns", "end_utc_ns")],
                      controller_get=[event[k]["utc_ns"] for k in ("start", "end")] if event else None,
                      transition_record=revoked["result"]["transition"] if revoked else None,
                      decision=via.get("decision"), eviction_request=via.get("eviction_request"),
                      state_outer_interval=outer_state, transport=via.get("calls"),
                      status_link=via.get("status_link"))
        return dict(self.meta, status=status, complete=True, timing_ns=timing, observers=obs,
                    control=self.control_record, follow_s=self.follow_s, final_owners=self.final_owners,
                    followup=self.follow, witnesses=self.witness, bindings=self.identities,
                    evidence=dict(ref=p.REF, v1=True, v2=True, controller_v2=bool(served),
                                  reads=len(reads), failed_reads=sum(r["status"] != "OK" for r in reads)),
                    contrasts_ns=results)


def run(*, campaign, attempt, namespace, profile, pilot, long, block, **kwargs):
    """Le gestionnaire externe assure isolation, RBAC, quotas et nettoyage par UID."""
    p.require(campaign == CAMPAIGN and profile in p.PROFILES and type(long) is bool
              and type(pilot) is bool and int(block) >= 1, "wrong_target_or_plan")
    o.check_ns(namespace)
    scope = "pilots" if pilot else "raw"
    path = live.ROOT / scope / p5_source.checked_id(attempt)
    p.require(path.resolve() == path, "linked_output")
    path.mkdir(mode=0o700, exist_ok=False)
    meta = dict(target=TARGET, campaign=campaign, attempt=attempt, namespace=namespace, profile=profile,
                block=int(block), pilot=pilot, long=long, series=kwargs.get("series","pilot" if pilot else "continuation"),
                experiment="P1-long" if long else "P4+P1")

    def save(row):
        with (path / "summary.json").open("x", encoding="utf-8") as out:
            json.dump(row, out, ensure_ascii=False, allow_nan=False, indent=2)
            out.flush()
            os.fsync(out.fileno())

    with (path / "raw.jsonl").open("x", encoding="utf-8") as f:
        trial = Trial(path, meta, f)
        try:
            with p5_source.make_server(scope, campaign, attempt, port=SOURCE_PORT,
                                       embedded=True, target=TARGET) as srv:
                trial.srv = srv
                trial.public = srv.RequestHandlerClass.store.public_key_b64

                class Tagged(srv.RequestHandlerClass):
                    def _json(self, code, obj):
                        self.event["observer_probe"] = self.headers.get("X-TRG-Observer") == "p14"
                        return super()._json(code, obj)

                srv.RequestHandlerClass = Tagged
                server = threading.Thread(target=srv.serve_forever, kwargs=dict(poll_interval=.05))
                server.start()
                try:
                    trial.setup()
                    trial.measure()
                finally:
                    srv.shutdown()
                    server.join(10)
            summary = trial.reduce()
            trial.emit(dict(probe="finished", status=summary["status"], **o.start()))
        except BaseException as exc:
            summary = dict(meta, status="invalid", complete=False, error=type(exc).__name__)
            trial.emit(dict(probe="aborted", state="UNKNOWN", error=summary["error"], **o.start()))
            save(summary)
            raise
        finally:
            f.flush()
            os.fsync(f.fileno())
        save(summary)
    compress_journal(path)
    return summary


def compress_journal(path):
    """Seulement à la clôture d'un essai créé par run(), sans toucher aux autres tentatives."""
    src, dst, checksum = (path / x for x in ("raw.jsonl", "raw.jsonl.gz", "raw.jsonl.sha256"))
    p.require(path.parent in (live.ROOT / "pilots", live.ROOT / "raw") and
              all(f.resolve() == f for f in (src, dst, checksum)) and
              src.stat().st_nlink == 1, "unowned_journal")
    if src.stat().st_size <= 100_000:
        return
    original = hashlib.sha256(src.read_bytes()).hexdigest()
    with src.open("rb") as f, dst.open("xb") as out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=out, compresslevel=5, mtime=0) as writer:
            shutil.copyfileobj(f, writer)
        out.flush()
        os.fsync(out.fileno())
    with gzip.open(dst, "rb") as f:
        p.require(hashlib.sha256(f.read()).hexdigest() == original, "gzip_verification")
    with checksum.open("x", encoding="ascii") as f:
        f.write(original + "  raw.jsonl\n")
        f.flush()
        os.fsync(f.fileno())
    p.require(hashlib.sha256(src.read_bytes()).hexdigest() == original, "changed_source")
    src.unlink()



def match_status(links, calls, observed):
    """Un PUT 200 isolé peut appartenir à une autre réconciliation ou répéter l'état."""
    if not observed:
        return None
    target = observed["result"]
    matches = []
    for link in links:
        decision, request, response = (link.get(k) for k in ("decision","request","response"))
        http = link.get("transport")
        rid = link.get("reconcile_id")
        if (link["evidence"] != "attributed" or not all((decision,request,response,http,rid))
                or http not in calls["status"] or http.get("reconcile_id") != rid
                or link["uid"] != target["uid"] or link["name"] != NAME
                or target["trust"] != "REVOKED" or target["action"] != "evict"):
            continue
        if not all(r["reconcile_id"] == rid and r["uid"] == target["uid"] and r["name"] == NAME
                   and r["state"] == target["trust"] and r["action"] == target["action"] and not r["failed"]
                   for r in (decision,request,response)):
            continue
        if not (decision["resource_version"] == request["resource_version"]
                and response["resource_version"] == target["rv"]
                and request["resource_version"] != target["rv"]
                and decision["mono_ns"] <= request["mono_ns"]):
            continue
        matches.append(dict(reconcile_id=rid, uid=target["uid"], request_rv=request["resource_version"],
            response_rv=target["rv"], status_http=http["code"], decision_event_utc_ns=decision["utc_ns"],
            decision_mono_ns=decision["mono_ns"], write_mono_ns=link["write_bounds"],
            write_utc_ns=[http["start_ns"],http["headers_ns"]], transport_sequence=http["sequence"],
            retry_after_conflict=link.get("retry_after_conflict"),
            action_sequences={k:[r["sequence"] for r in calls[k] if r.get("reconcile_id")==rid]
                              for k in ("patch","evict")}))
    return matches[0] if len(matches) == 1 else None


def transport(attempt, namespace, read_ns, observed_ns, observed=None):
    """Trace de transport limitée à cette unique ATA après la première lecture v2.

    Aucun contenu de requête n'est requis. En cas d'ambiguïté sur le PUT
    d'état, conserver les bornes plus larges des GET d'observation.
    """
    filename = live.ROOT / "logs" / (p5_source.checked_id(attempt) + "-transport.jsonl")
    p.require(filename.resolve() == filename, "linked_transport")
    if not filename.exists() or read_ns is None:
        return {}
    base = "/namespaces/" + namespace + "/"
    deploy = "/apis/apps/v1" + base + "deployments/" + NAME
    status = "/apis/" + ATA + base + "artifacttrustassessments/" + NAME + "/status"
    pods = "/api/v1" + base + "pods/"
    calls = {"patch": [], "evict": [], "status": []}
    with filename.open(encoding="utf-8") as log:
        for line in log:
            if not line.endswith("\n"):
                break
            r = json.loads(line)
            if r["start_ns"] < read_ns or (observed_ns is not None and r["start_ns"] > observed_ns):
                continue
            p.require(r["headers_ns"] >= r["start_ns"], "transport_clock")
            path = r["path"]
            if path == deploy and r["method"] == "PATCH":
                key = "patch"
            elif path.startswith(pods) and path.endswith("/eviction") and r["method"] == "POST":
                key = "evict"
            elif path == status and r["method"] == "PUT":
                key = "status"
            else:
                continue
            calls[key].append(r)
    status_file = live.ROOT / "logs" / (attempt + "-status.jsonl")
    p.require(status_file.resolve() == status_file, "linked_status_trace")
    link = None
    if observed and status_file.exists() and status_file.stat().st_size:
        link = match_status(status_join.for_attempt(live.ROOT, attempt), calls, observed)
    decision = [read_ns, calls["patch"][0]["start_ns"]] if calls["patch"] else None
    persisted = link["write_utc_ns"] if link else None
    return dict(calls=calls, decision=decision, persisted=persisted, status_link=link,
                eviction_request=[r["start_ns"] for r in calls["evict"]])

