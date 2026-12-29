"""Collector regressions against the pinned source with a simulated HTTP transport."""
import ast,copy,concurrent.futures,hashlib,http.client,importlib.util,json,sys,tempfile,time,urllib.parse,unittest
from types import SimpleNamespace as NS
from pathlib import Path
src=Path(__file__).resolve().parents[1]/'phase/instrument/continuation/src'
if len(sys.argv)>1 and not sys.argv[1].startswith('-'):src=Path(sys.argv.pop(1)).resolve()
spec=importlib.util.spec_from_file_location('watch25',src/'watch25.py')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
[fn]=[f for f in ast.parse((src/'p2_live.py').read_text()).body if getattr(f,'name',None)=='resource_watch']
code=compile(ast.Module([fn],type_ignores=[]),'<actual watcher>','exec')
N=10**9
def ev(v,typ='MODIFIED'):return dict(type=typ,object=dict(metadata=dict(resourceVersion=v,uid='u')))
class Regression(unittest.TestCase):
 def collect(self,signal='write',fault=None):
    rows=[]; req=[]; clock=[N]
    stop=w.WatchStop()
    def halt():
        if not stop.is_set():
            stop.set();stop.signal=stop.boundary=clock[0]
    if signal=='before':halt()
    class HTTP:
        status=200
        def __init__(self,*a,**kw):pass
        def request(self,method,path):
            req.append(urllib.parse.parse_qs(path.split('?')[1])['resourceVersion'][0])
            if len(req)>2:raise RuntimeError('retry')
            if fault=='connection':raise OSError()
            if fault=='http':self.status=410
        def getresponse(self):return self
        def __enter__(self):return self
        def __exit__(self,*a):pass
        def __iter__(self):
            clock[0]+=N
            if signal=='during':halt()
            if fault=='interruption':raise http.client.IncompleteRead(b'x')
            if fault=='expired':yield b'{"type":"ERROR","object":{"code":410}}\n'
            if fault=='truncated':yield b'{"type":"BOOKMARK"}'
            if fault!='short':clock[0]+=3*N
            if len(req)==1:
                for e in (ev('a/b:?'),ev('rv+3','BOOKMARK')):yield json.dumps(e).encode()+b'\n'
        def close(self):pass
    def write(path,r):
        if signal=='write':halt()
        if fault=='storage':raise OSError('fsync')
        rows.append(copy.deepcopy(r))
        if signal=='after':halt()
    now=lambda:clock[0]
    env=dict(http=NS(client=NS(HTTPConnection=HTTP)),time=NS(monotonic_ns=now),lab=NS(write=write),require=w.need,NS=N,
             now=now,json=json,urllib=urllib,api_paths=lambda ns:{'pods':'/pods'})
    exec(code,env)
    env['resource_watch'](Path('no-such-fixture'), 'pods','ns','opaque/1',stop)
    return rows,req,stop
 def prove(self,signal):
    seq,req,s=self.collect(signal);w.verify_segments(seq,'opaque/1',s.boundary,s.signal)
    return seq,req,s
 def test_before(self):self.assertEqual(len(self.prove('before')[0]),1)
 def test_during(self):self.assertEqual(len(self.prove('during')[0]),2)
 def test_persist(self):self.assertEqual(len(self.prove('write')[0]),2)
 def test_after(self):self.assertEqual(len(self.prove('after')[0]),2)
 def test_next_resource_version(self):
    seq,req,_=self.prove('during')
    self.assertEqual(req,['opaque/1','rv+3']);self.assertEqual(seq[0]['events'],[ev('a/b:?'),ev('rv+3','BOOKMARK')])
 def test_exact_shortfalls(self):
    for delay in (9353215,3070573,1):
        parts=self.prove('before')[0]
        stop=parts[-1]['end_ns']+delay
        parts[-1]['signal_ns']=stop
        with self.assertRaises(ValueError):w.verify_segments(parts,'opaque/1',stop,stop)
 def test_broken_version(self):
    parts,req,s=self.prove('during');parts[-1]['rv']='other'
    with self.assertRaises(ValueError):w.verify_segments(parts,'opaque/1',s.boundary,s.signal)
 def test_missing_event(self):
    parts,req,s=self.prove('during');parts[0]['events'].pop()
    with self.assertRaises(ValueError):w.verify_segments(parts,'opaque/1',s.boundary,s.signal)
 def test_incomplete(self):
    rows,_,s=self.prove('during')
    with self.assertRaises(ValueError):w.verify_segments(rows[:1],'opaque/1',s.boundary,s.signal)
 def test_errors_terminal(self):
    for k in ('connection','http','expired','interruption','truncated','short'):
        with self.subTest(k=k):
            parts,req,s=self.collect(fault=k)
            self.assertEqual(len(req),1);self.assertEqual(parts[-1]['rc'],1)
            with self.assertRaises(ValueError):w.verify_segments(parts,'opaque/1',s.boundary,s.signal)
 def test_persistence_failure(self):
    with self.assertRaises(OSError):self.collect(fault='storage')
 def test_join_timeout(self):
    stop=w.WatchStop();stop.set();stop.monotonic-=30*N
    with self.assertRaises(ValueError):w.finish([concurrent.futures.Future()],stop)
 def test_thread_error(self):
    stop=w.WatchStop();stop.set();future=concurrent.futures.Future();future.set_exception(OSError())
    with self.assertRaises(OSError):w.finish([future],stop)
 def test_eight_and_archive(self):
    with tempfile.TemporaryDirectory() as d:
        path=Path(d);rows,_,s=self.prove('after')
        head=dict(metadata=dict(resourceVersion='opaque/1'));group={k:head for k in w.KEYS}
        data=dict(stop_ns=s.boundary,signal_ns=s.signal,watch_join_ns=rows[-1]['end_ns'],before=group,empty=group,cep_before=head)
        for k in w.KEYS:
            file=path/('watch-'+k+'.jsonl')
            file.write_text(''.join(json.dumps(r)+'\n' for r in rows))
        w.durable_directory(path)
        original=w.prove(path,data)
        self.assertEqual(len(original),8)
        altered=copy.deepcopy(rows);altered[0]['events'][0]['object']['metadata']['uid']='changed'
        file.write_text(''.join(json.dumps(r)+'\n' for r in altered))
        self.assertNotEqual(w.prove(path,data),original)
        file.write_bytes(file.read_bytes()[:-1])
        with self.assertRaises(ValueError):w.prove(path,data)
        file.unlink()
        with self.assertRaises(ValueError):w.prove(path,data)
if __name__=='__main__':unittest.main()
