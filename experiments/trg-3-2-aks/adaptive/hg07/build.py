"""Build the isolated G scheduler. No cloud calls, no dependency downloads."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import context
if __name__=="__main__":
    text=context.parent("context.py").checked("build.py")
    marker="    run(sys.executable,'-I','-B',str(cap/'apply.py'))"
    text=context.once(text,marker,marker.replace("cap/","cap.parent/'capped'/")+
        "\n    run(sys.executable,'-I','-B',str(cap.parent/'advance'/'overlay.py'))"+
        "\n    run(sys.executable,'-I','-B',str(cap/'overlay.py'))")
    text=context.once(text,"'Adaptive88D' if variant","'Adaptive88G' if variant")
    env=dict(__file__=str(HERE/"build.py"),__name__="__main__")
    exec(compile(text,"build_D","exec"),env)
