"""Run original pinned P3 controller build and the retry tests offline on Linux."""
from pathlib import Path
import argparse
import os
import sys
sys.path.insert(0,str(Path(__file__).parent.resolve()))
import context_retry as retry


def check(root,operator):
    parent=retry.HERE.parent
    text=(parent/"test_build.py").read_text()
    edits=[

        ("context.materialize(root,ctx)","retry.materialize(root,ctx)"),
        ('run(["go","mod","edit"', '''shutil.copyfile(retry.HERE/"transport_local_test.go",module/"internal/controller/transport_local_test.go")
        run([sys.executable,"-I","-B","-c",
              "from pathlib import Path\\n"+base.split('base = Path("internal/controller")')[0]+
              "\\nmodule={'__name__':'layer'}\\nexec(Path("+repr(str(ctx/"patch_retry.py"))+").read_text(),module)\\n"+
              "module['apply_retry'](inject,Path("+repr(str(ctx))+"))"])
        run(["go","mod","edit"'''),
        ('"^Test(P3Fix|PC|PG)"','"^Test(P3Fix|PC|PG|PR)"'),
        ('run(["go","build"', '''run(["go","test","-count=1","-mod=readonly","-buildvcs=false","./internal/fleet"])
        run(["go","build"''')
    ]
    for old,new in edits:
        if text.count(old)!=1: raise ValueError("base test drift")
        text=text.replace(old,new)
    scope=dict(__file__=str(parent/"test_build.py"),__name__="base_checks",retry=retry)
    exec(compile(text,"base_checks","exec"),scope)
    scope["check"](root,operator)


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("operator",type=Path)
    opt=p.parse_args()
    os.environ.update(CGO_ENABLED="0",GOWORK="off",GOPROXY="off",GOTOOLCHAIN="local",GOSUMDB="off",GOTELEMETRY="off")
    check(opt.aks_root,opt.operator)
