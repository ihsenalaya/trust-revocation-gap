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
    d=here/'deadlines'
    run('git','apply','--unidiff-zero','--check',str(d/'deadlines.patch'))
    run('git','apply','--unidiff-zero',str(d/'deadlines.patch'))
    for f in ('deadlines.go','deadlines_test.go'):
        shutil.copyfile(d/f,'internal/fleet/'+f)
"""+needle)
text=text.replace("'-run','^Test(HCRank","'-v','-run','^Test(HCRank")
text=text.replace("'Adaptive88' if variant", "'Adaptive88-C' if variant").replace("Adaptive88 binary differs", "Adaptive88-C binary differs")
text=text.replace("9d7301d28c171b7e59e7a93b31eac335ea7c9a5110995f68a89fea1876760715","5e7b9b0f8fd0a6cae6f03a489592ecc89c4b14c5164f65a96e8252361ad7cd01")
ns={"__file__":str(original),"__name__":"builder88b"}
exec(compile(text,original,"exec"),ns)
with tempfile.TemporaryDirectory(dir=here,prefix='.build-') as tmp:
    try: ns["build"](Path(tmp),True)
    finally: ns["os"].chdir(here)
