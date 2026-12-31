"""Build the H candidate from locally pinned sources. No registry access."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import context

if __name__=="__main__":
    text=context.parent("context.py").parent("context.py").checked("build.py")
    marker="    run(sys.executable,'-I','-B',str(cap/'apply.py'))"
    patches=("cap.parents[1]/'capped'/'apply.py'", "cap.parents[1]/'advance'/'overlay.py'",
             "cap.parent/'overlay.py'", "cap/'overlay.py'")
    text=context.once(text,marker,"\n".join("    run(sys.executable,'-I','-B',str("+p+"))" for p in patches))
    text=context.once(text,"'Adaptive88D' if variant","'Adaptive88H' if variant")
    env=dict(__file__=str(HERE/"build.py"),__name__="__main__")
    exec(compile(text,"build_D","exec"),env)
