"""C19 and C20. Use immutable C16 source and verify the replacement launcher independently."""
from pathlib import Path
import hashlib,sys,types
HERE=Path(__file__).resolve().parent
MIXED=HERE.parents[1]/'mixed16'
PINS={
    'basis16.py':'17736fdbbea3edd8d190b0360953ba857daf8268d19ff0629e5c12fa60f971f6',
    'close_idle.py':'2bf3081267520dd3780b5b1df501c7765f0f5ceaa1d6131364597e8eafa20d04',
    'CloseMixed.ps1':'a15a2d03aa77bd93cd7248254963b8a6b02b9bb21d1f7140a1cb4d098354f828',
    'replay_idle.py':'ffab18dee89e550ca07f79adb2ae9db46294b30f13022c4ea26296520e722846',
    'restore.py':'9a942aa2561f18c6344aeaf5c2d2f4622042f63e153341e07e30bc349332f2e0',
    'restore.sh':'e51715aa05e5a6944d68955a6ce47e6bce5cfa3645a70fa86f490720d31ca91c',
    'test_audit.py':'31e634c64ecf083d5c13ca53e07e6648db816baeec9f63187f79c7627e95f566',
    'review_app.py':'e4766b62b5610ab0067f882c3933954ce64fafdd3aca82f9a4c4246119520087'}
BUILD='2ddd285f8c5c7d40f069d4a63b869f7ac04b7ca4bf9c0d3e0f64eb3f5a79c5af'
TRANSPORT='72ab6e6568cca6d501e8ad2b756bc71095d1593a06f2c5389b3975295a4a56d7'

PINS19="69afe91a73a7b87dd4b5276f2e057c353d94832236a29d3892493d4179d5a806"

def checked(name):
    p=MIXED/('app' if name=='review_app.py' else 'audit')/name
    data=p.read_bytes().replace(b'\r\n',b'\n')
    if p.is_symlink() or hashlib.sha256(data).hexdigest()!=PINS[name]:
        raise ValueError('parent drift '+name)
    return data.decode('utf-8')

def edit(s,a,b):
    if s.count(a)!=1: raise ValueError('source shape: '+a[:30])
    return s.replace(a,b)

def adapted(name):
    return checked(name).replace('basis16','basis19').replace('renewal3-mixed16','renewal3-recover19')

def load():
    p=HERE.parent/'pins.py'
    if p.is_symlink() or hashlib.sha256(p.read_bytes().replace(b'\r\n',b'\n')).hexdigest()!=PINS19:
        raise ValueError('pinned C19 inputs changed')
    s=adapted('basis16.py')
    for before,after in (
        ('168aea61abbc8fe13c7d9e0f3c48ecffdfbe6c07c6807d5c2a741870377200a8','d6b8c659fea578c2cc87bffd9b1ca43561ff164f6f00b269dde957ccf299d51a'),
        ('(16,17)','(19,20)'),
        ('mixed16/v1','recover19/v1'),
        ('67c55b63d84dfe6afefee781ada462e8abb89a20073a759b489053b3b15bab74',BUILD),
        ('19c45b7402e2740d4b7ec705b05474df66579b27a7885cc004c9f44de6f6223e',TRANSPORT),
    ): s=edit(s,before,after)
    obj=types.ModuleType('c19')
    obj.__file__=str(HERE/'basis19.py')
    exec(compile(s,obj.__file__,'exec'),vars(obj))
    return obj

c19=load()
def __getattr__(name):
    return getattr(c19,name)

def invoke(name,body,scope):
    exec(compile(body,str(HERE/name),'exec'),scope)
