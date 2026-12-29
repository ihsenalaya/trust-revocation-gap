"""Le PUT du premier GET REVOKED doit être attribuable à la décision exacte."""
import copy
import unittest
from src import p14_trial as trial, status_join


def fixture():
    transition=dict(uid='ata',name=trial.NAME,reconcile_id='r',resource_version='18',action='evict',
                    state='REVOKED',failed=False)
    records=[dict(transition,phase='decision',mono_ns=100,utc_ns=1100),
             dict(transition,phase='request',mono_ns=200,utc_ns=1200),
             dict(transition,phase='response',mono_ns=300,utc_ns=1300,resource_version='24')]
    http=dict(sequence=3,failed=False,reconcile_id='r',method='PUT',code=200,
              path='/apis/trust.trustgap.io/v1alpha1/namespaces/trg-aa/artifacttrustassessments/p14-work/status',
              start_clock_mono_ns=210,headers_clock_mono_ns=260,start_ns=1210,headers_ns=1260)
    calls=dict(patch=[dict(sequence=1,reconcile_id='r')],evict=[dict(sequence=2,reconcile_id='r')],
               status=[http])
    target=dict(result=dict(uid='ata',rv='24',trust='REVOKED',action='evict'))
    return records,calls,target


class Status(unittest.TestCase):
    def test_exact_status_link(self):
        rows,calls,target=fixture()
        links=status_join.join(rows,calls['status'])
        link=trial.match_status(links,calls,target)
        self.assertEqual(link['write_utc_ns'],[1210,1260])
        self.assertEqual(link['write_mono_ns'],[210,260])
        self.assertEqual(link['action_sequences'],dict(patch=[1],evict=[2]))

    def test_ambiguous_or_foreign_put_uses_get(self):
        rows,calls,target=fixture()
        links=status_join.join(rows,calls['status'])
        self.assertIsNone(trial.match_status(links+links,calls,target))
        self.assertIsNone(trial.match_status([],calls,target))
        for field,bad in (('uid','other'),('rv','25'),('trust','TRUSTED'),('action','audit')):
            changed=copy.deepcopy(target)
            changed['result'][field]=bad
            self.assertIsNone(trial.match_status(links,calls,changed))
        self.assertIsNone(trial.match_status(status_join.join(rows[1:],calls['status']),calls,target))

    def test_conflict_retry_or_disjoint_reconcile(self):
        rows,calls,target=fixture()
        for field,bad in (('code',409),('reconcile_id','other'),('start_clock_mono_ns',120)):
            altered=copy.deepcopy(calls)
            altered['status'][0][field]=bad
            links=status_join.join(rows,altered['status'])
            self.assertIsNone(trial.match_status(links,altered,target))
        conflict=[dict(r,reconcile_id='conflict') for r in rows]
        first=dict(calls['status'][0],code=409,sequence=0,reconcile_id='conflict')
        calls['status'].insert(0,first)
        matched=trial.match_status(status_join.join(conflict+rows,calls['status']),calls,target)
        self.assertEqual(matched['retry_after_conflict'],'conflict')
        self.assertEqual(matched['transport_sequence'],3)


if __name__=='__main__':
    unittest.main()
