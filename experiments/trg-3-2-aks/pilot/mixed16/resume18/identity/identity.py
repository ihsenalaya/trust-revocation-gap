"""Create-only C18 on worker B. Separate reservation and receipts, no native retry."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pins18 as pins
from pins18 import change


def script():
    s=change(pins.read('identity/identity.py'),'C16/A or C17/B','C18/B')
    s=change(s,'P=HERE.parents[1]','P=HERE.parents[2]')
    s=change(s,"def source(name):return (HERE/name).read_bytes().replace(b'\\r\\n',b'\\n')",
             "def source(name):return pins.shell(name)")
    s=change(s,"def prior(w,n,extra):","HISTORY.update(pins.HISTORY)\n\ndef prior(w,n,extra):")
    a=s.index('    if n==16:\n')
    b=s.index('    files=parts.unpack(raw)',a)
    s=s[:a]+"""    archive,pref,req=HISTORY[n]
    need(sha(raw)==archive,'pinned capture')
    if n in (16,17):
        need(extra and extra[n]==[archive,archive],'dual prior copies')
    prefix=checked(d/'prefix.json',pref)
    retry=checked(d/'retry.json',req)
    if n in (16,17):
        need(retry['prefix_sha256']==pref and prefix['kind']=='mixed16/v1' and
             retry['revision']=='renewal3-mixed16' and retry['retry_of'] is None,'prior trial')
"""+s[b:]
    s=change(s,"16:'-i16'}","16:'-i16',17:'-i17'}")
    s=change(s,"16:tag(16)}","16:tag(16),17:tag(17)}")
    s=change(s,"(16,17),'new scope'","(18,),'new scope'")
    s=change(s,"([11,13,14,15] if n==16 else [11,13,14,15,16])","(11,13,14,15,16,17)")
    s=change(s,'n in (16,17) and len(spec','n==18 and len(spec')
    s=change(s,'::1 if n==16 else -1','::-1')
    s=change(s,'    if n==17:',"    need(n==18,'worker B only')\n    if n==18:")
    s=change(s,"kind='mixed16/v1'","kind='mixed18/v1'")
    s=change(s,"revision='renewal3-mixed16'","revision='renewal3-mixed18'")
    s=change(s,"choices=(16,17)","choices=(18,)")
    s=change(s,"    ap.add_argument('--copies16',nargs=2)",
             "    for k in ('--copies16','--copies17'):ap.add_argument(k,nargs=2,required=True)")
    s=change(s,"basis(a.root,a.n,a.copies16)","basis(a.root,a.n,{16:a.copies16,17:a.copies17})")
    s=change(s,"    im=dict(c['images'],probe=", """    need(n==18 and all(re.fullmatch('[0-9a-f]{64}',v) for v in pins.IMAGES.values())
         and all(images[role].endswith('@sha256:'+pins.IMAGES['controller' if role=='control' else role])
                 for role in ('control','agent','observer')),'C18 pinned images')
    im=dict(c['images'],probe=""")
    return s


exec(compile(script(),'C18/identity','exec'),globals())
