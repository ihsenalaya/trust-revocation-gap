"""Software-only checks, run on Linux with python3 -I -B test_live.py."""
import base64
import os
from pathlib import Path
import sys
import time
import types
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
BASE = HERE.parents[1] / 'mixed16/app'
sys.path[:0] = [str(HERE), str(HERE.parents[2].parent / 'trg-3-1-ebpf-enforcement/lecture/verifier')]
import live
from evidence import clock, text_bytes, TIMEOUT

source = (BASE / 'operations.py').read_text()
ops = types.ModuleType('operations')
exec(compile(live.apply(source), 'Fresh16+LiveGen', 'exec'), ops.__dict__)


def b64(raw):
    return base64.b64encode(raw).decode('ascii')


class Trace(list):
    def write(self, kind, **data):
        self.append((kind, data))


class TestLive(unittest.TestCase):
    def setUp(self):
        self.signer = Ed25519PrivateKey.generate()
        raw = self.signer.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.plan = dict(run='test', image='digest', workload_uid='workload',
                         assessment_uid='assessment', peers={'target': dict(node='A', uid='uid')})
        self.read = patch.object(Path, 'read_bytes', lambda path: self.envelope)
        self.read.start()
        self.addCleanup(self.read.stop)
        self.tx, self.rx = Trace(), Trace()
        with patch.dict(os.environ, TRG32_AGENT_PUBLIC=b64(raw)):
            self.a, self.b = (ops.Operations(self.plan, log) for log in (self.tx, self.rx))
        self.permit(2, 20)

    def permit(self, g, seq, *, trusted=True, expired=False, forged=False, cgroup=1):
        boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        now = time.time_ns()
        a = dict(self.plan, schema='trg32-agent/v1', seq=seq, session='session', node='A',
                 cgroup_id=cgroup, app_cgroup_id=2, boot_id=self.a.boot, pod_uid='uid',
                 generation=g, record_sha256=str(g).zfill(64), applied=True, allow=trusted,
                 expired=False, pending=False, reason='trusted' if trusted else 'revoked',
                 boot_ns=boot-1, deadline_boot_ns=boot if expired else boot+10**10,
                 decided_at_ns=now-1, expires_at_ns=now+10**10)
        data = text_bytes(a)
        key = Ed25519PrivateKey.generate() if forged else self.signer
        self.envelope = text_bytes(dict(schema=a['schema'], payload=b64(data),
                                        signature=b64(key.sign(data))))

    def issue(self, seq, mode='persistent', src='client'):
        msg = dict(run='test', uid='a'*36, src=src, dst='client' if src=='target' else 'target',
                   mode=mode, seq=seq, nonce='b'*32, connection='c'*32)
        ticket = self.a.issue(msg, clock())
        self.assertNotIn('lg', self.tx[-1][1]['op'])
        self.assertLess(len(text_bytes(dict(msg, op=ticket))), 1024)
        return msg, ticket

    def before(self, src='client'):
        m, o = self.issue(0, src=src)
        self.assertNotIn('lg', o)
        self.permit(2, 21)
        self.assertEqual(self.b.consume(m, o), 'accepted')

    def test_signed_challenge_and_replay(self):
        self.before()
        self.permit(3, 30)
        m, o = self.issue(1)
        self.assertEqual(self.tx[-1][1]['livegen_issue']['old'], o['lg'])
        self.permit(3, 31)
        self.assertEqual(self.b.consume(m, o), 'accepted')
        row = self.rx[-1][1]
        self.assertEqual(row['op'], self.tx[-1][1]['op'])
        z = row['livegen_result']
        self.assertEqual((z['old']['s'], z['previous'], z['current']['s'], z['grant']), (20, 21, 30, 31))
        self.assertEqual((z['before'], z['after_old'], z['after']), (1, 1, 2))
        self.assertEqual((z['old_reason'], z['reason']), ('stale_generation', 'accepted'))
        self.assertEqual(z['old']['t'], z['current']['t'])
        self.assertLess(z['check']-z['old']['t'], TIMEOUT)
        self.assertFalse(z['old_duplicate'] or z['duplicate'])
        self.assertEqual(self.b.consume(m, o), 'duplicate')
        self.assertEqual(self.rx[-1][1]['livegen_result']['old_reason'], 'duplicate')
        self.assertEqual(self.b.count, 2)
        self.permit(4, 40)
        self.assertNotIn('lg', self.issue(2)[1])

    def test_reverse_direction_and_new_connections(self):
        self.before('target')
        self.permit(3, 30)
        self.assertNotIn('lg', self.issue(1, 'new', 'target')[1])
        m, o = self.issue(1, src='target')
        self.assertEqual(self.b.consume(m, o), 'accepted')
        self.assertEqual(self.rx[-1][1]['livegen_result']['old_reason'], 'stale_generation')

    def test_refuse_forged_current(self):
        self.before()
        self.permit(3, 30)
        m, o = self.issue(1)
        self.permit(3, 31, forged=True)
        self.assertEqual(self.b.consume(m, o), 'no_current_grant')
        self.assertEqual(self.rx[-1][1]['livegen_result']['old_reason'], 'no_current_grant')
        self.assertEqual(self.b.count, 1)

    def test_not_a_challenge_when_expired_revoked_or_replaced(self):
        self.before()
        self.permit(3, 30, expired=True)
        self.assertNotIn('lg', self.issue(1)[1])
        self.permit(4, 40)
        self.assertNotIn('lg', self.issue(2)[1])
        self.permit(5, 50, cgroup=5)
        self.assertNotIn('lg', self.issue(3)[1])
        self.permit(6, 60, trusted=False)
        self.assertNotIn('lg', self.issue(4)[1])
        self.permit(7, 70)
        self.assertNotIn('lg', self.issue(5)[1])

    def test_substituted_old_ticket_cannot_execute(self):
        self.before()
        self.permit(3, 30)
        m, o = self.issue(1)
        o['lg'] = self.tx[-1][1]['op']
        self.assertEqual(self.b.consume(m, o), 'accepted')
        self.assertEqual(self.rx[-1][1]['livegen_result']['old_reason'], 'no_current_grant')
        self.assertEqual(self.b.count, 2)

    def test_original_smoke(self):
        module = types.ModuleType('smoke')
        with patch.dict(sys.modules, operations=ops):
            exec((BASE / 'verify_operation.py').read_text(), module.__dict__)
            module.run()
        with self.assertRaises(ValueError):
            live.apply(source+' ')


if __name__ == '__main__':
    unittest.main()
