"""Create-only C19 and C20. Separate reservation and receipts, no native retry."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pins as pins
from pins import change


def script():
    s=change(pins.read('identity/identity.py'),'C16/A or C17/B','C19/A or C20/B')
    s=change(s,pins.prev.IMAGES['probe'],pins.IMAGES['probe'])
    s=change(s,"def source(name):return (HERE/name).read_bytes().replace(b'\\r\\n',b'\\n')",
             "def source(name):return pins.shell(name)")
    s=change(s,"def prior(w,n,extra):","HISTORY.update(pins.HISTORY)\n\ndef prior(w,n,extra):")
    a=s.index('    if n==16:\n')
    b=s.index('    files=parts.unpack(raw)',a)
    s=s[:a]+"""    if n>=16:
        need(extra and extra[n]==[sha(raw),sha(raw)],'dual prior copies')
    if n==19:
        prefix=read(d/'prefix.json')
        retry=read(d/'retry.json')
        need(retry['prefix_sha256']==sha((d/'prefix.json').read_bytes()) and
             prefix['kind']=='recover19/v1' and retry['revision']=='renewal3-recover19' and
             retry['retry_of'] is None,'prior C19')
    else:
        archive,pref,req=HISTORY[n]
        need(sha(raw)==archive,'pinned capture')
        prefix=checked(d/'prefix.json',pref)
        retry=checked(d/'retry.json',req)
        if n>=16:
            rev='mixed18' if n==18 else 'mixed16'
            need(retry['prefix_sha256']==pref and prefix['kind']==rev+'/v1' and
                 retry['revision']=='renewal3-'+rev and retry['retry_of'] is None,'prior trial')
"""+s[b:]
    s=change(s,"16:'-i16'}","16:'-i16',17:'-i17',18:'-i18',19:'-i19'}")
    s=change(s,"16:tag(16)}","16:tag(16),17:tag(17),18:tag(18),19:tag(19)}")
    s=change(s,"([11,13,14,15] if n==16 else [11,13,14,15,16])","(11,13,*range(14,n))")
    s=s.replace('n in (16,17)','n in (19,20)').replace('n==17','n==20').replace('n==16','n==19')
    s=change(s,"kind='mixed16/v1'","kind='recover19/v1'")
    s=change(s,"revision='renewal3-mixed16'","revision='renewal3-recover19'")
    s=change(s,"choices=(16,17)","choices=(19,20)")
    s=change(s,"    ap.add_argument('--copies16',nargs=2)",
             "    for k in range(16,20):ap.add_argument('--copies'+str(k),nargs=2,required=k<19)")
    s=change(s,"basis(a.root,a.n,a.copies16)","basis(a.root,a.n,{k:getattr(a,'copies'+str(k)) for k in range(16,a.n)})")
    s=change(s,"    im=dict(c['images'],probe=", """    need(n in (19,20) and all(re.fullmatch('[0-9a-f]{64}',v) for v in pins.IMAGES.values())
         and all(images[role].endswith('@sha256:'+pins.IMAGES['controller' if role=='control' else role])
                 for role in ('control','agent','observer')),'C18 pinned images')
    im=dict(c['images'],probe=""")
    return s


exec(compile(script(),'C19-20/identity','exec'),globals())
