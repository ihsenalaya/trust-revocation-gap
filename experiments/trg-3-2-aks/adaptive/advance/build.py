"""Offline Linux build of the exact Go source tested in ACR."""
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import context

def one(text,a,b):
    if text.count(a)!=1: raise ValueError(a)
    return text.replace(a,b)

if __name__=="__main__":
    text=context.checked("build.py")
    marker="    run(sys.executable,'-I','-B',str(cap/'apply.py'))"
    text=one(text,marker,marker+"\n    run(sys.executable,'-I','-B',str(cap/'overlay.py'))")
    text=one(text,"cap/'apply.py'","cap.parent/'capped'/'apply.py'")
    text=one(text,"'Adaptive88D' if variant","'Adaptive88E' if variant")
    env=dict(__file__=str(HERE/"build.py"),__name__="__main__")
    exec(compile(text,"build_D","exec"),env)
