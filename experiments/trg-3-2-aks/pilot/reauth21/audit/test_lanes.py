"""Exercise the actual 3.1 reader on its in-memory fixture, with and without two lanes."""
from pathlib import Path
import sys
import types
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import lanes
sys.path.insert(0,str(lanes.SOURCE.parent))
import test_verifier as t


def fixture(dual=True):
    p,events,_,_=t.fixture()
    if dual:
        for role in t.ROLES:
            for _,kind,d in list(events[role]):
                m=d.get('message',{})
                if m.get('mode')!='persistent' or 'target' not in (m['src'],m['dst']):
                    continue
                i=m['seq']
                lane=int(i in (1,5,6))
                if kind=='attempt':
                    d['recovery']=dict(lane=lane)
                if lane:
                    n=int(m['src']=='target')
                    m['connection']=f'{400000+n:032x}'
                    for k in ('local_port','remote_port'):
                        if k in d:
                            d[k]=30000+n
                    if 'server_token' in d:
                        d['server_token']=f'{500000+n:032x}'
                    if i==1 and kind=='attempt':
                        for j,event in enumerate(('connect','connected'),1):
                            start=t.T+t.STEP+j*1000
                            events[role].append((start,event,dict(message=m,local_port=30000+n,
                                                                when=t.clock(start))))
    logs={role:t.v.journal(t.chain(p,role,events[role]),p,role,t.v.Clock()) for role in t.ROLES}
    return p,logs


def get(logs,role='client',kind='attempt',seq=5,other='target'):
    return next(e['data'] for e in logs[role] if e['kind']==kind and
                e['data']['message']['src']=='client' and e['data']['message']['dst']==other
                and e['data']['message']['mode']=='persistent' and e['data']['message']['seq']==seq)


class Lanes(unittest.TestCase):
    def setUp(self):
        reader=types.SimpleNamespace(v=t.v)
        lanes.install(reader)
        self.v=reader.v

    def test_two_confirmed_sockets_per_target_direction_only(self):
        p,logs=fixture()
        rows=self.v.probe_trace(p,logs,t.v.Clock())
        self.assertEqual(len(rows),p['duration_s']*4*8)
        for a,b in t.PAIRS:
            flow=[r for r in rows if r['src']==a and r['dst']==b and r['mode']=='persistent']
            count=2 if 'target' in (a,b) else 1
            self.assertEqual(sum(r['connected_ns'] is not None for r in flow),count)
            self.assertEqual(len({r['connection'] for r in flow}),count)
            self.assertEqual(len({r['local_port'] for r in flow}),count)
        with self.assertRaises(ValueError):
            t.v.probe_trace(p,logs,t.v.Clock())
        old,original=fixture(False)
        self.assertEqual(len(t.v.probe_trace(old,original,t.v.Clock())),len(rows))
        with self.assertRaises(ValueError):
            self.v.probe_trace(old,original,t.v.Clock())

    def test_no_reconnect_or_token_switch(self):
        for fault in ('port','reserved_port','server','handoff','lane','third','bool','reconnect','witness'):
            with self.subTest(fault=fault):
                p,logs=fixture()
                if fault=='port':
                    get(logs,kind='sent')['local_port']+=1
                if fault=='reserved_port':
                    port=get(logs,kind='result',seq=0)['local_port']
                    for rows in logs.values():
                        for row in rows:
                            d=row['data']
                            if d.get('message',{})==get(logs,seq=1)['message']:
                                for k in ('local_port','remote_port'):
                                    if k in d:d[k]=port
                if fault=='server':
                    get(logs,'target','received')['server_token']=get(logs,'target','received',0)['server_token']
                if fault=='handoff':
                    for rows in logs.values():
                        for row in rows:
                            d=row['data']
                            if d.get('message',{}).get('connection')==get(logs)['message']['connection'] and 'server_token' in d:
                                d['server_token']=get(logs,'target','received',0)['server_token']
                if fault=='lane':
                    get(logs)['recovery']['lane']=0
                if fault=='third':
                    get(logs)['recovery']['lane']=2
                if fault=='bool':
                    get(logs)['recovery']['lane']=True
                if fault=='reconnect':
                    get(logs,seq=1)['message']['connection']=get(logs,seq=0)['message']['connection']
                if fault=='witness':
                    get(logs,other='witness')['recovery']=dict(lane=1)
                with self.assertRaises(ValueError):
                    self.v.probe_trace(p,logs,t.v.Clock())

    def test_strict_cadence_unchanged(self):
        p,logs=fixture()
        get(logs)['due']-=50_000_001
        with self.assertRaisesRegex(ValueError,'cadence'):
            self.v.probe_trace(p,logs,t.v.Clock())


if __name__=='__main__':
    unittest.main()
