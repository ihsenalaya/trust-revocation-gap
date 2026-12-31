"""Replay each exported trial and reject corrupt in-memory copies.

Run with python3 -I -B tests39.py. A valid scientific failure is a valid
test input. Counts here concern software controls, never network outcomes.
"""
import base64
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import authority39
import traffic39


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate proof key')
    return obj


def row(tcp, role, kind, flow):
    return next(x for x in tcp[role] if x['k'] == kind and x['f'] == flow)


class Proof39(unittest.TestCase):
    def test_exports(self):
        files = sorted((HERE / 'proof').glob('*.json'))
        self.assertTrue(files, 'No exported resume39 proof to test')
        runs = set()
        for path in files:
            with self.subTest(export=path.name):
                proof = json.loads(path.read_bytes(), object_pairs_hook=unique)
                a, tcp = proof['authority'], proof['tcp']
                self.assertEqual(a['schema'], 'trg.resume39/authority-v1')
                self.assertEqual(a['run'], path.stem)
                self.assertNotIn(a['run'], runs)
                runs.add(a['run'])
                self.assertTrue(authority39.verify_public(a))
                result = traffic39.verify(tcp, a, a['hint_ns'])
                self.assertEqual(result['run'], a['run'])
                self.assertEqual([x['flow'] for x in result['routes']], ['ct_keep', 'ct_fast'])
                self.check_notice(a)
                self.check_traffic(tcp, a)
                self.assertEqual(traffic39.verify(tcp, a, a['hint_ns']), result)
                self.assertTrue(authority39.verify_public(a))

    def check_notice(self, a):
        changed = deepcopy(a)
        route = changed['route39']
        packet = route['packet']
        signature = bytearray(authority39.decode(packet['signature']))
        signature[0] ^= 1
        packet['signature'] = base64.b64encode(signature).decode()
        with self.assertRaisesRegex(ValueError, 'receipt hash'):
            authority39.verify_public(changed)
        # Recomputing the unkeyed receipt hash must not hide a changed signature.
        route['packet_sha'] = authority39.digest(authority39.compact(
            dict(data=packet['data'], signature=packet['signature'])))
        with self.assertRaises(InvalidSignature):
            authority39.verify_public(changed)
        with self.assertRaisesRegex(ValueError, 'signed route or generation'):
            authority39.verify_public(dict(a, decisions_verified=a['decisions_verified']+1))
        with self.assertRaisesRegex(ValueError, 'notice time order'):
            authority39.verify_public(dict(a, hint_ns=a['received_ns']-1))
        changed = deepcopy(a)
        changed['route39']['activation_boot_ns'] = changed['route39']['deadline_boot_ns']
        with self.assertRaisesRegex(ValueError, 'notice lease elapsed'):
            authority39.verify_public(changed)

    def check_traffic(self, tcp, a):
        def reject(changed, reason):
            with self.assertRaisesRegex(ValueError, reason):
                traffic39.verify(changed, a, a['hint_ns'])

        for flow in ('ct_keep', 'ct_fast'):
            with self.subTest(flow=flow):
                for column, reason in ((0, 'route chronology'), (2, 'route chronology'),
                                       (3, 'pending replies')):
                    changed = deepcopy(tcp)
                    row(changed, 'client', 'route39', flow)['v'][0][column] ^= 1
                    reject(changed, reason)
                changed = deepcopy(tcp)
                route = row(changed, 'client', 'route39', flow)
                changed['client'].remove(route)
                reject(changed, 'chunk order or size|missing lane data')
                changed = deepcopy(tcp)
                route = row(changed, 'client', 'route39', flow)
                changed['client'].insert(changed['client'].index(route), deepcopy(route))
                reject(changed, 'chunk order or size')

        changed = deepcopy(tcp)
        rx = row(changed, 'target', 'fast39', 'ct')
        rx['p'] = 1 if rx['p'] != 1 else 2
        reject(changed, 'changed fast socket|fast peer')
        changed = deepcopy(tcp)
        row(changed, 'target', 'fast39', 'ct')['v'][0][0] += 1
        reject(changed, 'fast echo order')
        changed = deepcopy(tcp)
        tx = row(changed, 'client', 'tx', 'ct_keep')
        changed['client'].insert(changed['client'].index(tx), deepcopy(tx))
        reject(changed, 'wrong endpoint or duplicate')
        changed = deepcopy(tcp)
        changed['witness'][-1]['errors'] = 1
        reject(changed, 'sensor errors')


if __name__ == '__main__':
    unittest.main(verbosity=2)
