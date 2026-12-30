# SPDX-License-Identifier: Apache-2.0
"""AP202. Validate every A-t0 marker before selecting the first of each group.

Journal order is authoritative within each stream. The reader thread can append
a marker late, so inter-stream bounds use the Go clocks and the GET itself.
The signed envelope, key and payload are bound here. Ed25519 verification by
the controller and the independent signature audit are still required.
"""
import base64
import hashlib
import json
import re

IMAGE = "mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
EXPECTED = ("TRUSTED", "REVOKED", "TRUSTED")


class Invalid(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise Invalid(code)


def number(n):
    return type(n) is int and 0 < n < 2**63


def stamp(v):
    need(type(v) in (tuple, list) and len(v) == 3 and all(number(t) for t in v)
         and v[0] <= v[2], "decision_stamp")
    return v


def ordered(left, right, reason):
    need(left[2] <= right[0] and left[1] <= right[1], reason)


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def unique(items):
    result = dict(items)
    need(len(result) == len(items), "duplicate_payload_key")
    return result


def blob(text):
    raw = base64.b64decode(text, validate=True)
    need(base64.b64encode(raw).decode("ascii") == text, "envelope_base64")
    return raw


def publication(p, state, previous):
    signed = p["statement"]
    raw = blob(signed["payload_b64"])
    claim = json.loads(raw, object_pairs_hook=unique)
    need(claim == signed["statement"] and hashlib.sha256(raw).hexdigest() == signed["payload_sha256"]
         and claim["subject"] == IMAGE and claim["status"].upper() == state
         and p["command"] == state.lower(), "publication_claim")
    need(number(claim["version"]) and claim["version"] > previous
         and number(signed["statement"]["version"]), "publication_version")
    need(signed["signing_key_b64"] == p["key"] and len(blob(p["key"])) == 32
         and len(blob(signed["signature_b64"])) == 64, "publication_envelope")
    need(all(re.fullmatch("[0-9a-f]{64}", p[k]) for k in ("config_uid_sha256", "config_rv_sha256")),
         "publication_config")
    ordered(stamp(p["before"]), stamp(p["after"]), "publication_clock")
    return claim["version"]


def read_end(snap):
    # The other five API calls can finish appreciably later than this GET.
    reads = [e for e in snap["events"] if e["resource"] == "ata"]
    need(len(reads) == 1, "ata_read_count")
    read = reads[0]
    need(read["verb"] == "GET" and read["status"] == 200 and
         read["rv_sha256"] == snap["rv_sha256"] and re.fullmatch("[0-9a-f]{64}", snap["rv_sha256"]),
         "ata_read")
    end = stamp(read["after"])
    ordered(stamp(read["before"]), end, "ata_read_clock")
    ordered(end, stamp(snap["ended"]), "ata_snapshot_clock")
    return end


def group(marks, initial=False):
    """Return original Go dictionaries, never retime, sort or renumber them."""
    try:
        return _group(marks, initial)
    except Invalid:
        raise
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError):
        raise Invalid("decision_malformed") from None


def _group(marks, initial):
    need(type(initial) is bool, "decision_mode")
    expected = EXPECTED[:1] if initial else EXPECTED
    pubs, traces, snaps, originals = [], [], [], []
    last = None
    for mark in marks:
        at = stamp(mark["at"])
        if last is not None:
            ordered(last, at, "journal_order")
        last = at
        item, label = mark["item"], mark["label"]
        if label == "publication":
            ordered(stamp(item["after"]), at, "publication_record")
            pubs.append(item)
        elif label == "transition":
            t = stamp([item["mono_before_ns"], item["utc_ns"], item["mono_after_ns"]])
            ordered(t, at, "decision_record")
            traces.append((item, t))
        elif label == "snapshot":
            ordered(stamp(item["ended"]), at, "snapshot_record")
            snaps.append(item)
        elif label == "initial":
            originals.append(item)
        else:
            need(label in ("not_ready", "binding", "start", "telemetry_only"), "foreign_mark")
    need(len(pubs) == len(expected) and traces and snaps, "decision_population")

    version = 0
    source = pubs[0]
    for i, pub in enumerate(pubs):
        version = publication(pub, expected[i], version)
        need(all(pub[k] == source[k] for k in ("key", "config_uid_sha256", "config_rv_sha256")),
             "publication_identity")
        if i:
            ordered(pubs[i-1]["after"], pub["before"], "publication_order")

    first = traces[0][0]
    need(len(originals) <= 1, "initial_duplicate")
    for snap in originals + snaps:
        need(snap["ok"] is True and snap["uid_sha256"] == sha(first["assessmentUID"])
             and snap["workload_uid_sha256"] == sha(first["workloadUID"])
             and snap["source_uid_sha256"] == source["config_uid_sha256"], "snapshot_identity")
    steps = []
    prev_end = None
    for snap in snaps:
        end = read_end(snap)
        if prev_end is not None:
            ordered(prev_end, end, "ata_read_order")
        prev_end = end
        need(snap["source_key_sha256"] == sha(source["key"])
             and snap["source_rv_sha256"] == source["config_rv_sha256"], "snapshot_source")
        state = snap["state"]
        if not steps and state == "Unknown":
            continue
        need(state in EXPECTED and number(snap["generation"])
             and number(snap["observed_generation"]) and snap["generation"] == snap["observed_generation"]
             and snap["action"] == ("quarantine" if state == "REVOKED" else ""), "snapshot_state")
        if not steps or state != steps[-1][0]:
            steps.append((state, end))
    need(tuple(state for state, _ in steps) == expected, "decision_readback")
    for i in range(len(steps)-1):
        ordered(steps[i][1], pubs[i+1]["before"], "publication_before_readback")

    result, rvs = [], set()
    prev = None
    for index, (item, t) in enumerate(traces, 1):
        need(type(item["generation"]) is int and item["generation"] == index, "raw_generation")
        need(item["event"] == "trg31_decision" and item["backend"] == "A" and item["image"] == IMAGE
             and all(type(item[k]) is str and item[k].strip() and item[k].strip() == item[k]
                     for k in ("workloadUID", "assessmentUID", "assessmentRV"))
             and all(item[k] == first[k] for k in ("workloadUID", "assessmentUID"))
             and item["assessmentUID"] != item["workloadUID"], "decision_identity")
        if prev is not None:
            ordered(prev, t, "decision_order")
        prev = t
        rv = item["assessmentRV"]
        if not result or item["state"] != result[-1]["state"]:
            need(len(result) < len(expected) and item["state"] == expected[len(result)], "decision_state")
            need(rv not in rvs, "decision_rv_reuse")
            result.append(item)
            rvs.add(rv)
        else:
            need(rv == result[-1]["assessmentRV"], "recalculation_rv")
        i = len(result) - 1
        ordered(pubs[i]["after"], t, "decision_before_publication")
        ordered(t, steps[i][1], "decision_after_ata_get")
    need(len(result) == len(expected), "decision_groups")
    return result
