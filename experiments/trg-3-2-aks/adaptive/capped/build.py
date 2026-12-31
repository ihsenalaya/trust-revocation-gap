"""Reproduce the 3.2D Go executable from the local pinned 3.1 checkout. No network."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
here=Path(__file__).resolve().parent
def sha(f):
    return hashlib.sha256(f.read_bytes()).hexdigest()
def one(text,a,b):
    if text.count(a)!=1: raise ValueError(a)
    return text.replace(a,b)
if __name__=="__main__":
    src=Path(sys.argv[1]).resolve()/"adaptive88"/"build.py"
    if sha(src)!="8e1d318b69bfef072bdb0916dfa77a0b9f7a2da070a91bf31a7d89dce2f33250":
        raise ValueError("parent")
    sys.path.insert(0,str(here))
    from context import collect
    collect(src.parent.parent)
    text=src.read_bytes().decode()
    text=one(text,"return remote(item)","raise ValueError('missing pinned git object '+path)")
    text=one(text,"    run('go','mod','edit',","""    w=here/'window'
    run('git','apply','--unidiff-zero','--check',str(w/'window.patch'))
    run('git','apply','--unidiff-zero',str(w/'window.patch'))
    for f in ('window.go','window_test.go'):
        shutil.copyfile(w/f,'internal/controller/'+f)
    run(sys.executable,'-I','-B',str(cap/'apply.py'))
    # Exercise the actual D worker with the same signed fixtures as the B control.
    src_test=here/'tests/controller_test.go'
    dcase=src_test.read_text().replace('TestAdaptive88CheckedInterval','TestAdaptive88DCheckedInterval')
    dcase=dcase.replace('x := p.Targets[i]', 'if ns=="trg31-hc-a" {p,e=p.Capped88(1); must31(t,e)}; x := p.Targets[i]')
    assert 'p.Capped88(1)' in dcase
    with Path('internal/controller/signed_d_test.go').open('x') as out:
        out.write(dcase)
    run('go','mod','edit',""")
    text=one(text,"'Adaptive88' if variant","'Adaptive88D' if variant")
    text=one(text,"'-run','^Test(HCRank","'-v','-run','^Test(HCRank")
    text=one(text,"if variant and digest!='9d7301d28c171b7e59e7a93b31eac335ea7c9a5110995f68a89fea1876760715':",
             "if digest!=cap.joinpath('binary.sha256').read_text().strip():")
    os.environ.pop('OUTPUT',None)
    scope=dict(__file__=str(src),__name__="local88D",cap=here)
    exec(compile(text,str(src),"exec"),scope)
    os.environ["GOPROXY"]="off"
    with tempfile.TemporaryDirectory(prefix=".build-",dir=here) as work:
        try: scope["build"](Path(work),True)
        finally: os.chdir(here)
