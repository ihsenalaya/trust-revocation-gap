"""Isolated build reusing pinned Adaptive88 inputs. No cluster or registry."""
import hashlib
from pathlib import Path
import tempfile

here = Path(__file__).resolve().parent
original = here.parent / "build.py"
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

if sha(original)!="8e1d318b69bfef072bdb0916dfa77a0b9f7a2da070a91bf31a7d89dce2f33250":
    raise ValueError("base builder")
if sha(here.parent / "adaptive88.patch")!="569d90a8ffb151ddc0b92dc310e93cc934fd9fe57d5abe41fed032f9775e6f8a":
    raise ValueError("base patch")
text=original.read_text()
needle="    run('go','mod','edit',"
assert text.count(needle)==1
text=text.replace(needle,"""    w=here/'window'
    run('git','apply','--unidiff-zero','--check',str(w/'window.patch'))
    run('git','apply','--unidiff-zero',str(w/'window.patch'))
    for f in ('window.go','window_test.go'):
        shutil.copyfile(w/f,'internal/controller/'+f)
    v=here/'saturation'
    run('git','apply','--unidiff-zero','--check',str(v/'saturation.patch'))
    run('git','apply','--unidiff-zero',str(v/'saturation.patch'))
    for f in ('saturation.go','saturation_test.go'):
        shutil.copyfile(v/f,'internal/controller/'+f)
"""+needle)
text=text.replace("'-run','^Test(HCRank","'-v','-run','^Test(HCRank")
text=text.replace("'Adaptive88' if variant", "'Adaptive88-S' if variant").replace("Adaptive88 binary differs", "Adaptive88-S binary differs")
text=text.replace("9d7301d28c171b7e59e7a93b31eac335ea7c9a5110995f68a89fea1876760715","2160795dc1788cee38cf21869fbd82cdcce884e897f92d72f1a9d976dcd1cf43")
ns={"__file__":str(original),"__name__":"builder88b"}
exec(compile(text,original,"exec"),ns)
with tempfile.TemporaryDirectory(dir=here,prefix='.build-') as tmp:
    try: ns["build"](Path(tmp),True)
    finally: ns["os"].chdir(here)
