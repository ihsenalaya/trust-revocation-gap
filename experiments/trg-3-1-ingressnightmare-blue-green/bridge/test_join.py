# SPDX-License-Identifier: Apache-2.0
"""Negative replays from a separate object in memory, no acquisition."""
import json
from pathlib import Path
import runpy
import unittest

here = Path(__file__).resolve().parent
replay = runpy.run_path(str(here / "join.py"))["replay"]


def fixture():
    return json.loads((here / "control.json").read_bytes())


class Tampering(unittest.TestCase):
    def test_control(self):
        doc = fixture()
        self.assertEqual(replay(doc)["t0"], doc["t0"])

    def test_integrity(self):
        for match, changes in (
            (dict(event="anchor_commit", state="REVOKED", isolation="drain"), dict(ack=False)),
            (dict(event="anchor_commit", state="REVOKED", isolation="full"), dict(drainUntil="2030-01-01T00:00:00Z")),
            (dict(event="admission", allowed=False), dict(reason="lookup")),
            (dict(bridge="ack", seq=2), dict(pool="blue")),
            (dict(bridge="ack", seq=3), dict(at_ns=0)),
            (dict(bridge="guard", side="blue", s=30), dict(allowed=True)),
            (dict(bridge="confirmed", s=110), dict(green_expires=0)),
            (dict(bridge="drained"), dict(beats=47)),
        ):
            doc = fixture()
            ev = next(e for e in doc["events"] if all(e.get(k) == v for k, v in match.items()))
            ev.update(changes)
            with self.subTest(match=match), self.assertRaises(ValueError):
                replay(doc)


if __name__ == "__main__":
    unittest.main()
