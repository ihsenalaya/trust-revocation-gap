"""Exercise the actual frozen watcher and the proposed diff without network or cluster."""
import ast,json,shutil,tempfile,subprocess,threading,unittest,urllib.parse
from pathlib import Path
from types import SimpleNamespace as NS
HERE=Path(__file__).resolve().parent
SRC=HERE.parent/'phase/acquisition/continuation/src/p2_live.py'
def extract(text):
    [fn]=[f for f in ast.parse(text).body if getattr(f,'name',None)=='resource_watch']
    return compile(ast.Module([fn],type_ignores=[]),'<watch>','exec')
class Watch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory()as d:
            f=Path(d)/'continuation/src/p2_live.py';f.parent.mkdir(parents=True)
            shutil.copyfile(SRC,f)
            subprocess.run(['patch','--batch','--fuzz=0','-s','-p1','-i',str(HERE/'watch.patch')],cwd=d,check=True)
            cls.old=extract(SRC.read_text());cls.new=extract(f.read_text())
    def observe(self,code,error=0,when='write'):
        stop=threading.Event()
        if when=='initial':stop.set()
        parts=[];requests=[];tick=iter([10,20,30,40,50,60])
        class Response:
            def __init__(self,*args,**kwargs):pass
            def close(self):pass
            def request(self,verb,path):
                self.status=200
                requests.append(urllib.parse.parse_qs(path.split('?')[1]))
                if when=='request':stop.set()
                if len(requests)==error:self.status=403
            def getresponse(self):return self
            def __enter__(self):return self
            def __exit__(self,*a):pass
            def __iter__(self):
                return iter([json.dumps(dict(type='BOOKMARK',object=dict(metadata=dict(resourceVersion=str(20+len(requests))))))])
        def record(path,part):
            parts.append(part)
            if when=='write':stop.set()
        def require(x,msg):
            if not x:raise ValueError(msg)
        env=dict(http=NS(client=NS(HTTPConnection=Response)),lab=NS(write=record),json=json,urllib=urllib,
                 api_paths=lambda ns:{'pods':'/pods'},require=require,now=lambda:next(tick))
        exec(code,env)
        env['resource_watch'](Path('.'),'pods','example','20',stop)
        self.assertTrue(all(r['timeoutSeconds']==['4'] and r['watch']==['true'] for r in requests))
        return parts
    def test_original_short_at_stop_during_write(self):
        self.assertLess(self.observe(self.old)[-1]['end_ns'],25)
    def test_late_segment_covers_boundary(self):
        self.assertGreater(self.observe(self.new)[-1]['start_ns'],25)
    def test_no_skipped_bookmark(self):
        self.assertEqual([r['rv'] for r in self.observe(self.new)],['20','21'])
    def test_no_swallowed_error(self):
        self.assertEqual([r['rc'] for r in self.observe(self.new,1)],[1])
    def test_failure_after_requested_stop(self):
        self.assertEqual([r['rc'] for r in self.observe(self.new,2)],[0,1])
    def test_during_request(self):
        self.assertEqual(len(self.observe(self.new,when='request')),2)
    def test_already_signalled(self):
        self.assertEqual(len(self.observe(self.new,when='initial')),1)
if __name__=='__main__':unittest.main()
