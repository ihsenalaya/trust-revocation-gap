# SPDX-License-Identifier: Apache-2.0
"""ACR only: python3 -I -S -B ap202/test_decisions.py.

Synthetic envelopes exercise binding and journal consistency. They are never
used as signature verification fixtures or as acquisition evidence.
"""
import base64
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import decisions
import assess


def at(n):
    return [n, 1000000+n, n+1]


def b64(data):
    return base64.b64encode(data).decode()


def fingerprint(s):
    return sha256(s.encode()).hexdigest()


def journal(counts=(2, 2, 2)):
    marks = []
    key = b64(bytes(range(32)))
    gen = 0
    for i, count in enumerate(counts):
        start = 100 + 100*i
        state = ("TRUSTED", "REVOKED", "TRUSTED")[i]
        claim = dict(status=state.lower(), version=i+1, subject=decisions.IMAGE)
        raw = json.dumps(claim).encode()
        envelope = dict(statement=claim, payload_sha256=sha256(raw).hexdigest(),
                        payload_b64=b64(raw), signature_b64=b64(bytes(range(64))), signing_key_b64=key)
        pub = dict(command=state.lower(), statement=envelope, key=key, before=at(start+2),
                   after=at(start+6), config_uid_sha256=fingerprint("config"),
                   config_rv_sha256=fingerprint("source-rv"))
        marks.append(dict(label="publication", at=at(start+9), item=pub))
        for repeat in range(count):
            gen += 1
            lo, utc, hi = at(start+20+repeat*4)
            marker = dict(event="trg31_decision", backend="A", assessmentUID="synthetic-ata",
                          workloadUID="synthetic-workload", assessmentRV=str(100+i),
                          image=decisions.IMAGE, state=state, generation=gen, mono_before_ns=lo,
                          mono_after_ns=hi, utc_ns=utc)
            marks.append(dict(label="transition", item=marker, at=at(hi+1)))
        rv = fingerprint("persisted-"+str(i))
        read = dict(resource="ata", verb="GET", status=200, before=at(start+30),
                    after=at(start+36), rv_sha256=rv)
        snap = dict(state=state, action="quarantine" if i == 1 else "", generation=1,
                    observed_generation=1, ok=True, label=bool(i), policy=bool(i),
                    uid_sha256=fingerprint("synthetic-ata"), workload_uid_sha256=fingerprint("synthetic-workload"),
                    source_uid_sha256=fingerprint("config"), source_rv_sha256=fingerprint("source-rv"),
                    source_key_sha256=fingerprint(key), rv_sha256=rv, events=[read], ended=at(start+60),
                    pods={r: dict(uid_sha256=fingerprint(r)) for r in assess.ROLES},
                    pod_uid_sha256=fingerprint("target"))
        marks.append(dict(label="snapshot", item=snap, at=at(start+65)))
    return marks


class Decisions(unittest.TestCase):
    def test_initial_and_three_groups(self):
        for counts in ((1,1,1), (2,1,1), (2,2,2), (1,3,2)):
            with self.subTest(counts=counts):
                marks = journal(counts)
                raw = json.dumps(marks)
                first = decisions.group(marks[:counts[0]+2], initial=True)
                self.assertIs(first[0], marks[1]["item"])
                groups = decisions.group(marks)
                self.assertEqual([x["generation"] for x in groups], [1,1+counts[0],1+sum(counts[:2])])
                self.assertEqual(json.dumps(marks), raw)
                ids = {role:fingerprint(role) for role in assess.ROLES}
                t0, trusted, restored, _ = assess.chronology(marks, ids)
                self.assertEqual((t0, trusted, restored), (at(220), at(320), at(360)))

    def test_every_marker(self):
        for field, value in (("assessmentUID", ""), ("workloadUID", "other"),
                             ("backend", "C"), ("image", "other"), ("event", "other"),
                             ("assessmentRV", "101"), ("assessmentRV", ""), ("generation", 1),
                             ("state", "REVOKED"), ("mono_after_ns", 123), ("mono_before_ns", 119)):
            with self.subTest(field=field):
                marks = journal()
                marks[2]["item"][field] = value
                with self.assertRaises(decisions.Invalid):
                    decisions.group(marks)

    def test_readback_cutoff_is_ata_get(self):
        marks = journal()
        # The second Go marker follows the GET but precedes the end of the scan.
        marks[2]["item"].update(mono_before_ns=140, mono_after_ns=141, utc_ns=1000140)
        marks[2]["at"] = at(145)
        with self.assertRaisesRegex(decisions.Invalid, "decision_after_ata_get"):
            decisions.group(marks)
        with self.assertRaises(decisions.Invalid):
            decisions.group(marks[:4], initial=True)

    def test_late_journal_delivery_preserves_go_time(self):
        marks = journal()
        delayed = marks.pop(2)
        delayed["at"] = at(171)
        marks.insert(3, delayed)
        groups = decisions.group(marks)
        self.assertEqual([e["generation"] for e in groups], [1,3,5])

    def test_fail_closed(self):
        for mutate in (
            lambda m: m[1]["item"].update(generation=True),
            lambda m: m[1]["item"].update(generation=2),
            lambda m: m[2]["item"].update(generation=3),
            lambda m: m[5]["item"].update(assessmentRV="100"),
            lambda m: m[9]["item"].update(assessmentRV="100"),
            lambda m: m[9]["item"].update(assessmentUID="other"),
            lambda m: m[5]["item"].update(mono_before_ns=205),
            lambda m: m[4]["item"].update(command="trusted"),
            lambda m: m[4]["item"]["statement"].update(payload_sha256="wrong"),
            lambda m: m[4]["item"]["statement"].update(signature_b64=""),
            lambda m: m[4]["item"].update(key=b64(bytes(32))),
            lambda m: m[8]["item"]["statement"]["statement"].update(version=1),
            lambda m: m[3]["item"].update(source_key_sha256=fingerprint("substitution")),
            lambda m: m[3]["item"].update(events=[]),
            lambda m: m[7]["item"]["events"][0].update(status=403),
            lambda m: m[7]["item"].update(state="TRUSTED"),
            lambda m: m.pop(4),
            lambda m: m.pop(7),
            lambda m: m.pop(1),
            lambda m: m.reverse(),
        ):
            with self.subTest(mutation=mutate.__code__.co_firstlineno):
                marks = journal()
                mutate(marks)
                with self.assertRaises(decisions.Invalid):
                    decisions.group(marks)

    def test_initial_gate(self):
        marks = journal()
        for bad in (marks[1:4], marks[:3], marks[:5], marks):
            with self.assertRaises(decisions.Invalid):
                decisions.group(bad, initial=True)
        with self.assertRaises(decisions.Invalid):
            decisions.group(marks[:4])


if __name__ == "__main__":
    unittest.main()
