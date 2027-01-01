"""Reproduce the I executable from the 3.1 checkout and trusted H chain."""
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
H=HERE.parent/'hg07'/'minimum'
sys.path.insert(0,str(H))
import context

if __name__=='__main__':
    text=context.parent('context.py').parent('context.py').checked('build.py')
    marker="    run(sys.executable,'-I','-B',str(cap/'apply.py'))"
    patches=("cap.parent/'capped'/'apply.py'", "cap.parent/'advance'/'overlay.py'",
             "cap.parent/'hg07'/'overlay.py'", "cap.parent/'hg07'/'minimum'/'overlay.py'", "cap/'overlay.py'")
    text=context.once(text,marker,"\n".join("    run(sys.executable,'-I','-B',str("+p+"))" for p in patches))
    text=context.once(text,"'Adaptive88D' if variant","'Adaptive88I' if variant")
    text=context.once(text,"    os.environ.pop('OUTPUT',None)",'    # Export only after local tests and binary hash verification.')
    env=dict(__file__=str(HERE/"build.py"),__name__="__main__")
    exec(compile(text,"build_D","exec"),env)
