# SPDX-License-Identifier: Apache-2.0
"""Exercise original role logic with no DNS, HTTP or other sockets."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import sys
sys.path.insert(0, "/opt/bg/traffic")
import serve
import spec


class Offline(unittest.TestCase):
    def test_application(self):
        for i in range(24):
            status, payload = spec.app(*spec.issue(i), "fixture")
            self.assertEqual(status, 200)
            self.assertEqual(spec.parse(payload)["id"], "fixture")
        self.assertEqual(spec.app("GET", "/other", b"", "fixture")[0], 400)

    def test_commands(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name in ("commands", "acks"):
                (root/name).mkdir()
            cfg = serve.Routing(root, "switch", "fixture", Mock())
            for i, pair in enumerate(spec.COMMANDS, 1):
                name = "%06d.json" % i
                spec.write(root/"commands"/name, {"run":"fixture", "seq":i, "action":pair[0]})
                cfg.poll()
                chosen = "blue" if i == 1 else "green"
                self.assertEqual(cfg.choose("probe"), chosen)
                self.assertEqual(spec.read(root/"acks"/name)["pool"], chosen)

    def test_wrong_command(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/"commands").mkdir()
            cfg = serve.Routing(root, "switch", "fixture", Mock())
            spec.write(root/"commands"/"000001.json", {"run":"other", "seq":1, "action":"revoke"})
            cfg.poll()
            self.assertRaises(ValueError, cfg.choose, "probe")

    def test_scope(self):
        with patch("spec.socket.getaddrinfo", side_effect=AssertionError):
            for bad in ("foreign", "proxy", "backend"):
                self.assertRaises(ValueError, spec.address, bad, spec.POD)


if __name__ == "__main__":
    unittest.main()
