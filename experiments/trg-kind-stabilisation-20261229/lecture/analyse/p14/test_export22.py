"""Vérification en mémoire de l'ascendance du registre P1/P4."""
import hashlib
import json
import unittest

import export22 as x
from test_export import ledger,fixture


def encode(rows):
    return b''.join(json.dumps(row,separators=(',',':')).encode()+b'\n' for row in rows)


class Lineage(unittest.TestCase):
    def setUp(self):
        self.old=ledger(status='invalid')[:2]
        self.new=ledger(suffix='bbbbbbbbbbbb',retry=self.old[0]['attempt'])
        for r in self.old:
            r['protocol']=x.PRIOR_SHA
        for r in self.new:
            r['protocol']=x.CURRENT_SHA
        self.prefix=encode(self.old)
        self.proof=dict(protocol=x.PRIOR_SHA,journal_sha256=hashlib.sha256(self.prefix).hexdigest(),
                        attempts={self.old[0]['attempt']:'invalid'})
        self.plans={(r['stage'],r['trial']):r['plan'] for r in self.old}

    def parse(self,suffix,proof=None):
        data,tail=x.verified_prefix(self.prefix+suffix,self.prefix,proof or self.proof,'private-test')
        rows=[json.loads(line) for line in data.splitlines()]
        retained,counts=x.select(rows,self.plans,x.CURRENT_SHA,'private-test',self.proof['attempts'])
        return retained,counts,tail

    def test_exact_prefix_with_retry(self):
        retained,counts,tail=self.parse(encode(self.new))
        self.assertEqual(len(retained),1)
        self.assertEqual(retained[0][1],self.old[0]['attempt'])
        self.assertFalse(tail)
        self.assertEqual(counts,{'invalid_prior':1,'retained':1})
        result=x.produce(retained,lambda r:(fixture(r),[8,12]),counts,False)
        x.checksafe(result)
        self.assertEqual(result['summary']['protocol'],'2.2-kind')
        self.assertEqual(result['summary']['trials'],0)
        self.assertEqual(result['summary']['qualifications'],1)
        self.assertNotIn(self.old[0]['attempt'],json.dumps(result))

    def test_prior_only(self):
        keep,counts,tail=self.parse(b'')
        self.assertEqual(counts,{'invalid_prior':1})
        self.assertFalse(keep or tail)

    def test_tail_unfinished(self):
        keep,counts,tail=self.parse(encode(self.new[:2])+b'{"tag":"replayed"')
        self.assertTrue(tail)
        self.assertEqual(counts['awaiting_replayed'],1)
        self.assertFalse(keep)

    def test_prefix_reordered_or_modified(self):
        for bad in (encode(self.old[::-1]),self.prefix.replace(b'invalid',b'failed'),self.prefix[:-1]):
            with self.assertRaises(ValueError):
                x.verified_prefix(bad+encode(self.new),self.prefix,self.proof,'private-test')

    def test_drift_in_proof(self):
        for altered in (dict(protocol=x.CURRENT_SHA),dict(journal_sha256='0'*64),
                        dict(attempts={self.old[0]['attempt']:'ok'}),dict(attempts={})):
            with self.assertRaises(ValueError):
                self.parse(encode(self.new),dict(self.proof,**altered))

    def test_reuse_identity_or_old_protocol(self):
        for change in (dict(protocol=x.PRIOR_SHA),dict(attempt=self.old[0]['attempt']),
                       dict(protocol='0'*64),dict(campaign='other')):
            with self.assertRaises(ValueError):
                self.parse(encode([dict(self.new[0],**change)]))
        with self.assertRaises(ValueError):
            self.parse(encode([dict(self.new[2],attempt=self.old[0]['attempt'])]))

    def test_retry_chain_missing(self):
        with self.assertRaises(ValueError):
            self.parse(encode([dict(self.new[0],retry_of=None),*self.new[1:]]))

    def test_mixed_record_phase(self):
        with self.assertRaises(ValueError):
            self.parse(encode([self.new[0],dict(self.new[1],protocol=x.PRIOR_SHA),self.new[2]]))


if __name__=='__main__':
    unittest.main()
