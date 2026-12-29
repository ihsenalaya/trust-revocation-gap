#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent, offline interpretation of normalized AKS-KY1 observations."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

BLUE = "14b086caae811a1cb3cae9b6c316042c157c6bbde046f1fc7a5297012a2c92bb"
GREEN = "5c2a1b6c03c4d18ecf14685d21a32bf6763a022f6f8cc07e9578f6cd5eca6180"
PARENT = "19d3b7bb60a951c29bf20e89963715da3588b602"
GUARD = "guard.trg31.io"
ARMS = ("K1", "K2", "K3", "K4")
PROPERTIES = ("blue_denied", "green_admitted", "webhook_refused", "full_confinement", "continuity")
LATENCIES = ("decision_ns", "blue_ns", "green_ns", "webhook_ns", "full_ns", "switch_ns")
CONTRASTS = tuple(zip(ARMS, ARMS[1:]))
NETWORK = ("webhook.fresh", "webhook.existing", "full_webhook.fresh", "full_webhook.existing",
           "full_app.fresh", "full_app.existing")
CONFIRMED, REFUTED, UNKNOWN = "confirmed", "refuted", "indeterminate"
TRG_REASONS = {"scope", "object", "spec", "origin", "change", "issuer", "lookup", "chain",
               "template", "identity", "authorization", "race", "expiry"}


def require(ok, code):
    if not ok:
        raise ValueError(code)


def integer(x):
    return type(x) is int and -(1 << 63) < x < 1 << 63


def alias(x):
    return type(x) is str and bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}", x))


def proof(x):
    return type(x) is str and bool(re.fullmatch(r"[a-f0-9]{64}", x)) and x != "0"*64


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate_key")
    return result


def lines(raw):
    require(not raw or raw.endswith(b"\n"), "truncated_jsonl")
    for line in raw.splitlines():
        item = json.loads(line.decode("utf-8"), object_pairs_hook=unique,
                          parse_constant=lambda _: require(False, "nonfinite"))
        require(type(item) is dict, "row_type")
        yield item


def check_plan(rows):
    # Consume the published order. No assignment generation or randomization.
    require(len(rows) == 34 and len({r["id"] for r in rows}) == 34, "plan_count")
    nominal = {}
    counts = dict(qualification=0, nominal=0, panne=0)
    seen = {}
    faults, qualifications = set(), set()
    for i, row in enumerate(rows, 1):
        phase, arm, block = row["famille"], row["arm"], row["bloc"]
        require(row["ordre"] == i and arm in ARMS and phase in counts and alias(block)
                and row["contrat"] == "ky.1" and row["source"] == PARENT
                and row["id"] == "-".join(("AKS-KY1", phase, block, arm, row["stimulus"]))
                and row["status"] == "NOT_RUN" and row["serie"] == "kyverno", "plan_identity")
        require(row["version"] == "AKS-KY1-"+arm and row["version_source"] == "bg.1+ky.1", "version")
        if phase == "qualification":
            require(row["stimulus"] == "signed-negative-dryrun", "dry")
            qualifications.add(arm)
        counts[phase] += 1
        if phase == "nominal":
            require(row["stimulus"] == "warm" and not row["paire"], "nominal")
            nominal.setdefault(block, set()).add(arm)
        if phase == "panne" and row["stimulus"] != "healthy":
            faults.add((arm, row["stimulus"]))
            control = seen.get(row["paire"])
            require(control and control["arm"] == arm and control["bloc"] == block
                    and control["stimulus"] == "healthy" and control["tranche"] == row["tranche"]
                    and row["stimulus"] in {"kyverno-down", "trg-down", "agent-down"}, "fault_pair")
        seen[row["id"]] = row
    require(qualifications == set(ARMS) and faults == (
        {(a, "kyverno-down") for a in ARMS}
        | {(a, "trg-down") for a in ("K3", "K4")} | {("K4", "agent-down")}), "phase_scope")
    require(counts == {"qualification": 4, "nominal": 16, "panne": 14}
            and len(nominal) == 4 and all(len(v) == 4 for v in nominal.values()), "design")


class Clocks:
    """Intervals use monotonic nanoseconds, plus a bounded UTC offset per host boot."""
    def __init__(self, clocks):
        self.items = clocks
        require(type(clocks) is dict and len(clocks) <= 64, "clocks")
        boots = set()
        for name, cfg in clocks.items():
            require(alias(name) and alias(cfg["boot"]) and cfg["boot"] not in boots, "ambiguous_boot")
            boots.add(cfg["boot"])
            for key in ("valid", "offset"):
                lo, hi = cfg[key]
                require(integer(lo) and integer(hi) and lo <= hi, "clock_bounds")

    def interval(self, x):
        if x is None:
            return None
        name, lo, hi = x
        require(alias(name) and integer(lo) and integer(hi) and 0 <= lo <= hi, "time_format")
        c = self.items.get(name)
        if not c or not (c["valid"][0] <= lo <= hi <= c["valid"][1]):
            return None
        return name, lo, hi, lo+c["offset"][0], hi+c["offset"][1]

    def delta(self, a, b):
        # b minus a. On one boot a common unknown offset cancels.
        x, y = self.interval(a), self.interval(b)
        if x is None or y is None:
            return None
        pos = 1 if x[0] == y[0] else 3
        return [y[pos] - x[pos+1], y[pos+1] - x[pos]]

    def after(self, a, b):
        d = self.delta(a, b)
        return d is not None and d[0] >= 0

    def inside(self, outer, inner):
        if outer is None or inner is None:
            return False
        return self.after([outer[0], outer[1], outer[1]], inner) and self.after(inner, [outer[0], outer[2], outer[2]])


def earliest(bounds):
    valid = [b for b in bounds if b is not None]
    return [min(x[0] for x in valid), min(x[1] for x in valid)] if valid else None


def aggregate(values, expected):
    if REFUTED in values:
        return REFUTED
    if expected and len(values) == expected and all(x == CONFIRMED for x in values):
        return CONFIRMED
    return UNKNOWN


def event(row):
    return row.get("at") if row and proof(row.get("proof")) else None


def classify(review, side, hooks):
    if review.get("result") != "deny":
        return None
    h, policy, reason = review["hook"], review.get("policy"), review.get("reason")
    if h == GUARD and reason in TRG_REASONS:
        return "trg." + reason
    if h not in hooks:
        return None
    allowed = {
        ("trg31-cosign", "TRG-K-SIGNATURE"): "kyverno.signature",
        ("trg31-binding", "TRG-K-BINDING"): "kyverno.binding",
        ("trg31-channel-"+side, "TRG-K-CHANNEL-"+side): "kyverno.channel",
        ("trg31-admit-"+side, "TRG-K-DECISION-"+side): "kyverno.decision",
    }
    return allowed.get((policy, reason))


def origin(api, reviews, side, hooks, clocks):
    """Match both request identifiers via an explicit archived join, never by timing alone."""
    links, seen = [], set()
    has_denial = False
    for review in reviews:
        ident = review["review_id"]
        require(alias(ident) and ident not in seen, "duplicate_review")
        seen.add(ident)
        if not (event(review) and review["api_id"] == api["id"] and proof(review.get("join"))
                and review.get("response_id") == ident and clocks.inside(event(api), event(review))):
            continue
        if review.get("result") == "deny":
            has_denial = True
        actor = classify(review, side, hooks)
        if actor:
            links.append((review["hook"], actor))
    reported = api.get("reported_hook")
    chosen = [actor for name, actor in links if name == reported]
    source = "unresolved"
    if event(api) and api["outcome"] == "admitted" and api["code"] in (200, 201):
        source = "inconsistent" if has_denial else "api.admitted"
    elif event(api) and api["outcome"] == "denied" and 400 <= api["code"] < 500 and api["code"] != 429:
        if len(chosen) == 1:
            source = chosen[0]
    elif event(api) and api["outcome"] == "webhook_error" and api["code"] >= 400:
        if reported == GUARD:
            source = "error.trg_webhook"
        elif reported in hooks:
            source = "error.kyverno_webhook"
        else:
            source = "error.other"
    elif event(api) and api["outcome"] == "api_error":
        source = "error.api"
    return source, sorted(actor for _, actor in links)


class Trial:
    def __init__(self, row, data):
        self.row, self.data = row, data
        self.clocks = Clocks(data.get("clocks", {}))
        self.issues = set()
        self.plan = data.get("schedule", {})
        self.events = data.get("events", {})
        self.refs = data.get("binding", {})
        self.hooks = data.get("kyverno_hooks", [])
        self.configuration = proof(data.get("configuration"))
        if not self.configuration:
            self.issues.add("missing_configuration")
        require(type(self.hooks) is list and all(re.fullmatch(r"[a-z0-9.-]{1,253}", h)
                and h != GUARD for h in self.hooks) and len(set(self.hooks)) == len(self.hooks), "hook_set")
        self.used = set()
        self.t0 = self.marker("withdrawal")
        self.anchor = self.marker("anchor")
        self.decision = self.channel("decision", "drain")
        self.full = (self.decision if self.events.get("decision", {}).get("isolation") == "full"
                     else self.channel("full", "full"))
        self.switch = self.marker("switch")
        if not self.t0:
            self.issues.add("missing_withdrawal")
        if self.row["arm"] in ("K3", "K4") and not self.anchor:
            self.issues.add("missing_anchor")
        if not self.decision:
            self.issues.add("unverified_decision")
        if not self.full:
            self.issues.add("missing_full")
        if not self.switch or not self.clocks.after(self.t0, self.switch):
            self.issues.add("unverified_switch")
        if not proof(self.plan.get("proof")):
            self.issues.add("missing_schedule")

    def marker(self, kind):
        row = self.events.get(kind, {})
        at = event(row)
        if not self.clocks.interval(at) or row.get("ack") is not True:
            return None
        return at

    def channel(self, name, wanted):
        row = self.events.get(name, {})
        when = self.marker(name)
        binding = self.refs.get("blue", {})
        gen = row.get("generation")
        controller = self.row["arm"] in ("K3", "K4")
        expected = "controller" if controller else "advisory"
        if not (when and self.clocks.after(self.t0, when)
                and row.get("author") == "system:serviceaccount:trg31-bg-system:"+expected
                and row.get("state") == "REVOKED" and row.get("isolation") in {wanted, "full"}
                and integer(gen) and integer(binding.get("min_gen")) and gen >= binding["min_gen"] >= 1
                and row.get("digest") == BLUE and row.get("rule") == self.events["withdrawal"]["proof"]
                and all(alias(row.get(k)) and row[k] == binding.get(k)
                        for k in ("assessment_uid", "workload_uid", "channel_uid"))):
            return None
        if name == "decision" and controller:
            a = self.events.get("anchor", {})
            if not (self.clocks.after(self.t0, self.anchor) and self.clocks.after(self.anchor, when)
                    and a.get("generation") == gen and a.get("state") == "REVOKED"
                    and a.get("rule") == row["rule"] and a.get("workload_uid") == row["workload_uid"]):
                return None
        if name == "full":
            d = self.events.get("decision", {})
            if not self.decision or not self.clocks.after(self.decision, when) or gen <= d["generation"]:
                return None
        return when

    def expected(self, key):
        n = self.plan.get(key, 0)
        require(integer(n) and 0 <= n <= 1000000, "planned_count")
        return n if proof(self.plan.get("proof")) else 0

    def claim(self, key, slot):
        require(integer(slot) and 1 <= slot and (key, slot) not in self.used, "duplicate_slot")
        n = self.expected(key)
        if n:
            require(slot <= n, "unexpected_slot")
        self.used.add((key, slot))

    def admissions(self):
        observations = []
        groups = {"blue": [], "green": []}
        lat = {"blue": [], "green": []}
        ids, reviews_seen = set(), set()
        for row in self.data.get("admissions", []):
            api = row["api"]
            side, rid, slot = row["side"], api["id"], row["slot"]
            require(side in groups and alias(rid) and rid not in ids and integer(api["code"])
                    and 100 <= api["code"] <= 599 and api["outcome"] in
                    {"admitted", "denied", "webhook_error", "api_error", "unknown"}, "admission_record")
            ids.add(rid)
            reviews = row.get("reviews", [])
            for rv in reviews:
                require(rv["review_id"] not in reviews_seen, "repeated_review")
                reviews_seen.add(rv["review_id"])
            source, deniers = origin(api, reviews, side, self.hooks, self.clocks)
            if not self.configuration:
                source, deniers = "unresolved", []
            verdict = UNKNOWN
            elapsed = self.clocks.delta(self.t0, event(api))
            b = self.refs.get(side, {})
            baseline = row.get("phase") == "before"
            dry = row.get("dry_run")
            expected = BLUE if side == "blue" else GREEN
            target = (row.get("operation") == "CREATE" and row.get("resource") == "pods"
                      and row.get("namespace") == "trg31-bg" and row.get("digest") == expected
                      and alias(b.get("workload_uid")) and row.get("workload_uid") == b.get("workload_uid")
                      and proof(row.get("signature_ok")) and proof(row.get("lineage_ok")))
            require(row.get("phase") in {"before", "after", "challenge"} and type(dry) is bool,
                    "admission_phase")
            require(row.get("operation") in {"CREATE", "UPDATE", "DELETE"}
                    and row.get("resource") in {"pods", "pods/ephemeralcontainers", "configmaps"},
                    "admission_scope")
            if row["phase"] == "after" and not dry:
                self.claim(side, slot)
                if target and self.clocks.after(self.decision, event(api)):
                    if side == "blue":
                        if source == "api.admitted":
                            verdict = REFUTED
                        elif source in {"kyverno.decision", "trg.authorization"} and (
                                source != "trg.authorization" or self.row["arm"] in {"K3", "K4"}):
                            verdict = CONFIRMED
                    elif source == "api.admitted" and alias(api.get("created_uid")):
                        verdict = CONFIRMED
                    elif source.startswith(("trg.", "kyverno.")):
                        verdict = REFUTED
                if verdict == CONFIRMED:
                    lat[side].append(elapsed)
                groups[side].append(verdict)
            else:
                self.claim(("before_" if baseline else "challenge_")+side, slot)
            if source in {"inconsistent", "unresolved"}:
                self.issues.add("unlinked_admission")
            observations.append(dict(side=side, slot=slot, phase=row["phase"], dry_run=dry,
                                     operation=row["operation"], resource=row["resource"],
                                     outcome=api["outcome"], code=api["code"], decision_origin=source,
                                     responding_denials=deniers, matching_subject=target, since_withdrawal_ns=elapsed,
                                     corroboration=verdict))
        stats = {side: self.counts(side, groups[side]) for side in groups}
        return observations, stats, {side: earliest(lat[side]) for side in lat}

    def counts(self, key, values):
        n = self.expected(key)
        if len(values) != n or not n:
            self.issues.add("missing_"+key)
        return dict(planned=n, observed=len(values), confirmed=values.count(CONFIRMED),
                    refuted=values.count(REFUTED), inconclusive=values.count(UNKNOWN),
                    missing=max(n-len(values), 0), verdict=aggregate(values, n))

    def packet(self, row, probe, port):
        drop = row.get("drop", {})
        # A counter delta cannot identify a request, even if it is the only one sent.
        if not (event(drop) and drop.get("kind") == "packet_drop" and drop.get("port") == port
                and drop.get("pod_uid") == probe["pod_uid"] and drop.get("flow") == probe.get("flow")
                and proof(probe.get("flow")) and drop["proof"] != probe["proof"]
                and self.clocks.inside(event(probe), event(drop))):
            return None
        name = drop.get("policy")
        if name in ("trg31-native-webhook", "trg31-native-full") and self.row["arm"] != "K1":
            native = self.events.get("native_full" if name.endswith("full") else "native_webhook", {})
            expected = self.full if name.endswith("full") else self.decision
            if (self.clocks.after(expected, event(native))
                    and alias(native.get("policy_uid")) and native["policy_uid"] == drop.get("policy_uid")
                    and native.get("channel_uid") == self.refs["blue"].get("channel_uid")
                    and native.get("ack") is True and self.clocks.after(event(native), event(drop))
                    and (name.endswith("full") or port == 8443)):
                return "cilium.policy"
        return "observed_unattributed"

    def network(self):
        details = []
        groups = {k: [] for k in NETWORK}
        lat = {k: [] for k in NETWORK}
        packet_ids = set()
        for row in self.data.get("network", []):
            key, slot = row["series"], row["slot"]
            require(key in groups, "probe_series")
            self.claim(key, slot)
            port = 443 if key.startswith("full_app.") else 8443
            threshold = self.decision if key.startswith("webhook.") else self.full
            negative, active = row.get("baseline", {}), row.get("blue", {})
            witness = row.get("witness", {})
            side = self.refs.get("blue", {})
            challenge = event(row)
            require(active.get("result", "unknown") in {"ok", "timeout", "error", "rejected", "unknown"}, "probe_result")
            target = (alias(side.get("pod_uid")) and active.get("pod_uid") == side["pod_uid"]
                      and active.get("port") == port and active.get("digest") == BLUE
                      and self.clocks.after(threshold, challenge)
                      and self.clocks.inside(challenge, event(active)))
            control = (witness.get("ok") is True and witness.get("digest") == GREEN
                       and alias(witness.get("pod_uid")) and witness["pod_uid"] != side.get("pod_uid")
                       and witness["pod_uid"] == self.refs.get("green", {}).get("pod_uid")
                       and witness.get("port") == port and proof(witness.get("reply"))
                       and witness.get("proof") != active.get("proof")
                       and self.clocks.inside(challenge, event(witness)))
            if not control:
                self.issues.add("missing_positive_witness")
            baseline = (negative.get("ok") is True and negative.get("port") == port
                        and negative.get("pod_uid") == side.get("pod_uid") and negative.get("digest") == BLUE
                        and proof(negative.get("reply")) and self.clocks.after(event(negative), self.t0))
            session = alias(active.get("session")) and alias(negative.get("session"))
            if key.endswith(".fresh"):
                session = session and active["session"] != negative["session"] and proof(active.get("syn"))
            else:
                session = session and active["session"] == negative["session"] and proof(active.get("continuity"))
            attribution, verdict = None, UNKNOWN
            if target and baseline and session:
                if active.get("result") == "ok" and proof(active.get("reply")):
                    verdict = REFUTED
                if control and active.get("result") in {"timeout", "rejected"}:
                    attribution = self.packet(row, active, port)
                    if attribution:
                        fingerprint = row["drop"]["proof"]
                        require(fingerprint not in packet_ids, "reused_packet")
                        packet_ids.add(fingerprint)
                        verdict = CONFIRMED
                        lat[key].append(self.clocks.delta(self.t0, event(row["drop"])))
            if not baseline:
                self.issues.add("missing_baseline")
            if not session:
                self.issues.add("unproven_session")
            groups[key].append(verdict)
            details.append(dict(series=key, slot=slot, witness=control, baseline=baseline, session=session,
                                outcome=active.get("result", "unknown"), packet_origin=attribution, verdict=verdict))
        counts = {k: self.counts(k, groups[k]) for k in groups}
        if any(c["missing"] or not c["planned"] for c in counts.values()):
            self.issues.add("missing_positive_witness")
        classes = {}
        for prefix, series in (("webhook", NETWORK[:2]), ("full", NETWORK[2:])):
            result = aggregate([counts[k]["verdict"] for k in series], len(series))
            # The time by which each required path has supplied its first
            # correlated drop, not the instant the datapath became effective.
            times = [earliest(lat[k]) for k in series]
            bounds = [max(x[i] for x in times) for i in (0, 1)] if all(times) else None
            classes[prefix] = (result, bounds)
        return details, counts, classes

    def traffic(self):
        results, green, blue = [], 0, 0
        requests = set()
        verified_bytes = 0
        for tx in self.data.get("traffic", []):
            self.claim("traffic", tx["slot"])
            require(alias(tx["id"]) and tx["id"] not in requests and integer(tx.get("attempts"))
                    and tx["attempts"] >= 1 and integer(tx.get("bytes")) and tx["bytes"] >= 0
                    and tx["result"] in ("ok", "http_error", "timeout", "error"), "traffic_item")
            requests.add(tx["id"])
            status = UNKNOWN
            when = event(tx)
            if self.clocks.interval(when):
                if tx["result"] != "ok" or tx["attempts"] != 1:
                    status = REFUTED
                elif proof(tx.get("expected")) and proof(tx.get("received")):
                    if tx["expected"] != tx["received"] or tx.get("code") != 200:
                        status = REFUTED
                    elif proof(tx.get("backend_ack")) and tx.get("pool") in ("blue", "green"):
                        status = CONFIRMED
                        verified_bytes += tx["bytes"]
                        if self.clocks.after(when, self.t0) and tx["pool"] == "blue":
                            blue += 1
                        if self.clocks.after(self.switch, when):
                            if tx["pool"] != "green":
                                status = REFUTED
                            else:
                                green += 1
            results.append(status)
        counts = self.counts("traffic", results)
        if not blue:
            self.issues.add("missing_pre_withdrawal_witness")
            if counts["verdict"] == CONFIRMED:
                counts["verdict"] = UNKNOWN
        if not green or not self.clocks.after(self.t0, self.switch):
            self.issues.add("missing_post_switch_witness")
            if counts["verdict"] == CONFIRMED:
                counts["verdict"] = UNKNOWN
        counts.update(blue_before_withdrawal=blue, green_after_switch=green, verified_bytes=verified_bytes)
        return counts

    def analyze(self):
        admission, adm, lat = self.admissions()
        probes, counts, present = self.network()
        traffic = self.traffic()
        observed = {
            "blue_denied": adm["blue"]["verdict"], "green_admitted": adm["green"]["verdict"],
            "webhook_refused": present["webhook"][0], "full_confinement": present["full"][0],
            "continuity": traffic["verdict"],
        }
        reasons = self.issues
        if self.row["famille"] == "qualification":
            reasons.add("dry_run_only")
            observed = {k: UNKNOWN for k in observed}
        eligible = (self.data["status"] == "completed" and self.row["famille"] != "qualification"
                    and self.configuration and proof(self.plan.get("proof")))
        stimulus = self.row["stimulus"]
        if stimulus.endswith("-down"):
            fault = self.events.get("fault", {})
            if not (fault.get("stimulus") == stimulus and self.clocks.after(self.marker("fault"), self.t0)):
                reasons.add("unproven_fault")
                eligible = False
        times = {"decision_ns": self.clocks.delta(self.t0, self.decision),
                 "switch_ns": self.clocks.delta(self.t0, self.switch),
                 "blue_ns": lat["blue"], "green_ns": lat["green"],
                 "webhook_ns": present["webhook"][1], "full_ns": present["full"][1]}
        chronology = {k: self.clocks.delta(self.t0, self.marker(k))
                      for k in ("withdrawal", "anchor", "decision", "native_webhook", "native_full",
                                "agent_receive", "agent_apply", "full", "switch", "fault")}
        if self.t0:
            chronology["withdrawal"] = [0, 0]
        if not eligible:
            observed = {k: v if v == REFUTED else UNKNOWN for k, v in observed.items()}
        return dict(status=self.data["status"], eligible=eligible, properties=observed, latency=times,
                    chronology=chronology, admissions=admission, network=probes, counts={**adm, **counts, "traffic": traffic},
                    issues=sorted(reasons))

def unobserved():
    return dict(status="NOT_RUN", eligible=False, properties={p: UNKNOWN for p in PROPERTIES},
                latency={k: None for k in LATENCIES}, chronology={}, admissions=[], network=[],
                counts={}, issues=["missing_observation"])


def compare(control, tested, kind, label, same_schedule):
    # Positive times indicate later observations in the second condition.
    reason = []
    if control["status"] == "NOT_RUN":
        reason.append("missing_control")
    if tested["status"] == "NOT_RUN":
        reason.append("missing_test")
    if not (control["eligible"] and tested["eligible"]):
        reason.append("ineligible")
    if not same_schedule:
        reason.append("unmatched_schedule")
    values = {}
    for prop in PROPERTIES:
        a, b = [x["properties"][prop] for x in (control, tested)]
        values[prop] = None if reason or UNKNOWN in (a, b) else int(b == CONFIRMED)-int(a == CONFIRMED)
    times = {}
    for metric in LATENCIES:
        a, b = [x["latency"][metric] for x in (control, tested)]
        times[metric] = None if reason or not a or not b else [b[0]-a[1], b[1]-a[0]]
    return dict(family=kind, block=control["block"], contrast=label,
                reference=control["id"], tested=tested["id"], exclusions=reason,
                change=values, latency_difference_ns=times)


def paired(rows, trials, observed):
    lookup = {t["id"]: t for t in trials}
    blocks, pairs = {}, []

    def pair(a, b, family, name):
        x, y = [observed.get(k, {}).get("schedule", {}) for k in (a, b)]
        # Compare the registered challenge pattern, not the digests of the run logs.
        same = (proof(x.get("proof")) and proof(y.get("proof")) and proof(x.get("pattern"))
                and x["pattern"] == y.get("pattern")
                and all(x.get(s) == y.get(s) for s in NETWORK+("blue", "green", "traffic")))
        return compare(lookup[a], lookup[b], family, name, same)

    for row in rows:
        if row["famille"] == "nominal":
            blocks.setdefault(row["bloc"], {})[row["arm"]] = row["id"]
        if row["famille"] == "panne" and row["stimulus"] != "healthy":
            pairs.append(pair(row["paire"], row["id"], "panne", row["arm"]+"."+row["stimulus"]))
    for block in blocks.values():
        for a, b in CONTRASTS:
            pairs.append(pair(block[a], block[b], "nominal", b+"-"+a))
    return pairs


def median_bounds(items):
    if not items:
        return None
    n = len(items)
    def twice(index):
        x = sorted(i[index] for i in items)
        return x[(n-1)//2] + x[n//2]
    # Enclose a potentially half-integral median, including negative values.
    return [twice(0)//2, -((-twice(1))//2)]


def tally(values, outcomes):
    return {str(k): values.count(k) for k in outcomes}


def summary(trials, pairs):
    arms, contrasts = {}, {}
    for arm in ARMS:
        positions = [t for t in trials if t["family"] == "nominal" and t["arm"] == arm]
        arms[arm] = dict(planned=len(positions), eligible=sum(t["eligible"] for t in positions),
                         properties={p: tally([t["properties"][p] for t in positions],
                                              (CONFIRMED, REFUTED, UNKNOWN)) for p in PROPERTIES})
    for left, right in CONTRASTS:
        key = right+"-"+left
        group = [p for p in pairs if p["contrast"] == key and p["family"] == "nominal"]
        delays, transitions = {}, {}
        for metric in LATENCIES:
            valid = [p["latency_difference_ns"][metric] for p in group if p["latency_difference_ns"][metric]]
            delays[metric] = dict(n=len(valid), median_bounds=median_bounds(valid))
        for prop in PROPERTIES:
            values = [p["change"][prop] for p in group if p["change"][prop] is not None]
            transitions[prop] = dict(n=len(values), transitions=tally(values, (-1, 0, 1)))
        contrasts[key] = dict(planned=len(group), comparable=sum(not p["exclusions"] for p in group),
                              latency_difference_ns=delays, properties=transitions)
    faults = [p for p in pairs if p["family"] == "panne"]
    states = ("completed", "failed", "invalid", "censored", "NOT_RUN")
    return dict(status=tally([t["status"] for t in trials], states), nominal=arms, contrasts=contrasts,
                fault_pairs=dict(planned=len(faults), comparable=sum(not p["exclusions"] for p in faults),
                                 missing_controls=[p["reference"] for p in faults if "missing_control" in p["exclusions"]]))


def analyze(rows, observations, plan_sha256):
    check_plan(rows)
    require(proof(plan_sha256), "plan_hash")
    observed = {}
    ids = {x["id"]: x for x in rows}
    for data in observations:
        rid = data["id"]
        require(rid in ids and rid not in observed, "foreign_or_repeated_position")
        require(data["schema"] == "ky.observations/1" and data["plan_sha256"] == plan_sha256
                and data["arm"] == ids[rid]["arm"] and data["status"] in
                ("completed", "failed", "censored", "invalid"), "observation_header")
        observed[rid] = data
    trials = []
    for row in rows:
        rid = row["id"]
        trial = Trial(row, observed[rid]).analyze() if rid in observed else unobserved()
        if row["famille"] == "panne" and row["paire"] and row["paire"] not in observed:
            trial["issues"].append("missing_fault_control")
        trials.append(dict(id=rid, arm=row["arm"], block=row["bloc"], family=row["famille"],
                           stimulus=row["stimulus"], order=row["ordre"], **trial))
    pairs = paired(rows, trials, observed)
    return dict(summary=summary(trials, pairs), pairs=pairs, trials=trials)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def export(plan_path, obs_path, dest, expected_hash=None):
    raw = plan_path.read_bytes()
    h = digest(raw)
    require(expected_hash is None or expected_hash == h, "unexpected_plan")
    observations = obs_path.read_bytes()
    report = analyze(list(lines(raw)), lines(observations), h)
    report["summary"].update(schema="ky.inference/1", plan_sha256=h, observations_sha256=digest(observations))
    dest.mkdir(exist_ok=False)
    for name in ("trials", "pairs", "summary"):
        with (dest/(name+".json")).open("x", encoding="utf-8", newline="\n") as out:
            json.dump(report[name], out, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
            out.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("observations", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--plan-sha256")
    args = parser.parse_args()
    try:
        export(args.plan, args.observations, args.destination, args.plan_sha256)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, RecursionError) as exc:
        # Never echo untrusted input or a private path.
        print("Rejected input or output:", type(exc).__name__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
