"""Tests of identity/launch interoperability. No objects, credentials or trials are written."""
from pathlib import Path
from unittest.mock import patch
import json,sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build_idle as b
sys.path.insert(0,str(HERE.parent/'identity'))
import test_identity as t


def exercise(work):
    docs={}
    raw0=b.raw
    def raw(path):
        key=(path.parent.name,path.name)
        return docs[key] if key in docs else raw0(path)
    def read(path):
        return json.loads(raw(path))
    for n in (16,17):
        args=t.fixture(work,n)
        rendered=t.z.generate(*args)
        d=work/(b.tag(n)+'-run')
        for k,v in rendered.items():
            docs[d.name,k]=v
        pins={k:v.split(':')[-1] for k,v in args[5]['images'].items() if k in b.IMAGES}
        assert pins['probe']==b.PROBE
        if n==17:
            # The fixtures use the same placeholder UIDs for both runs. Make the prior distinct.
            q=(b.tag(16)+'-run','prefix.json')
            p=json.loads(docs[q])
            for k in ('assessment_uid','workload_uid','journal_uid'):
                p['inventory'][k]='other-'+k
            docs[q]=json.dumps(p).encode()
        with patch.object(b,'raw',raw),patch.object(b,'read',read),patch.object(b,'IMAGES',pins):
            bundle=b.bound(d)
            assert len(bundle)==8 and f'Steps{n}.ps1' in bundle
            for key,body in bundle.items():
                docs[d.name,key]=body
            assert b.preflight(d)==b.sha(docs[d.name,'prefix.json'])
            for k in ['agent','controller','observer','probe']:
                with patch.dict(b.IMAGES,{k:'1'*64}):
                    t.rejected(lambda:b.preflight(d))
            for k in ('scope.sh','stage.json','plan.py','attach.sh','drive.sh','capture.sh','read-part.sh'):
                item=(d.name,k)
                with patch.dict(docs,{item:docs[item]+b' '}):
                    t.rejected(lambda:b.preflight(d))
            print(f'C{n} interoperable templates and rejection of altered inputs')


if __name__=='__main__':
    exercise(Path(sys.argv[1]).resolve())
