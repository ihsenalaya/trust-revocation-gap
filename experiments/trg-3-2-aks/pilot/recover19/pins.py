"""Only C19 and C20. Reuse the release-18 controller and the signed parent scopes."""
from pathlib import Path
import sys
D=Path(__file__).resolve().parent
BASE=D.parent/'mixed16'
sys.path.insert(0,str(BASE/'resume18'))
import pins18 as prev
from pins18 import read,change
IMAGES=dict(probe='d6b8c659fea578c2cc87bffd9b1ca43561ff164f6f00b269dde957ccf299d51a',
            controller='c006c78bbaa630f79639c8cd8f75c00f58b797d6984198472df1d98457458021',
            agent='19a61fa7a8897333980e6e45595daf6b92b7fca86fe95abc107708ee042a893b',
            observer='157b7c948d8feca1ae97f34904f2f1b3bca6f594899040e4a9c1f4f7491afcac')
PLAN={19:'b0a2fd5c7f3b67a7d9dd69a38baf1c5fa1e33429eb8f5df608a6341b4ad3b71f',
      20:'21bebd1fdfb517fa25d355728af543de112495a1cb72b22ae6287539c2650e3c'}
HISTORY={**prev.HISTORY,18:('23bb59787a6d424d46963cfd6fa810e56f9b9f88f3eeacdfda209bc1e15839c3',
        'aedaadb8e21ed2f287043825f470a4c677baa54678963be53226d3d5e17cd994',
        'ee44d452c3fd2fd8363dc72be3500c936d4a9283cd57e5624870cef1f9bd3e76')}
def shell(name):
    return change(read('identity/'+name),
                  '.=="trg32-pilot-c-16" or .=="trg32-pilot-c-17"',
                  '.=="trg32-pilot-c-19" or .=="trg32-pilot-c-20"').encode()
