"""Fresh, independently signed C21/A and C22/B scopes. No replay of C19 or C20."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pins
from pins import change

def script():
    s=change(pins.read('identity/identity.py'),'C16/A or C17/B','C21/A or C22/B')
    s=change(s,pins.prev.IMAGES['probe'],pins.IMAGES['probe'])
    s=change(s,"def source(name):return (HERE/name).read_bytes().replace(b'\\r\\n',b'\\n')",
             "def source(name):return pins.shell(name)")
    s=change(s,"def prior(w,n,extra):","HISTORY.update(pins.HISTORY)\n\ndef prior(w,n,extra):")
    a=s.index('    if n==16:\n')
    b=s.index('    files=parts.unpack(raw)',a)
    s=s[:a]+"""    if n>=16:
        need(extra and extra[n]==[sha(raw),sha(raw)],'dual prior copies')
    if n==21:
        prefix=read(d/'prefix.json')
        retry=read(d/'retry.json')
        need(retry['prefix_sha256']==sha((d/'prefix.json').read_bytes()) and
             prefix['kind']=='reauth21/v1' and retry['revision']=='renewal3-reauth21' and
             retry['retry_of'] is None,'prior C21')
    else:
        archive,pref,req=HISTORY[n]
        need(sha(raw)==archive,'pinned capture')
        prefix=checked(d/'prefix.json',pref)
        retry=checked(d/'retry.json',req)
        if n>=16:
            rev='recover19' if n>=19 else ('mixed18' if n==18 else 'mixed16')
            need(retry['prefix_sha256']==pref and prefix['kind']==rev+'/v1' and
                 retry['revision']=='renewal3-'+rev and retry['retry_of'] is None,'prior trial')
"""+s[b:]
    s=change(s,"16:'-i16'}","16:'-i16',17:'-i17',18:'-i18',19:'-i19',20:'-i20',21:'-i21'}")
    s=change(s,"16:tag(16)}","16:tag(16),17:tag(17),18:tag(18),19:tag(19),20:tag(20),21:tag(21)}")
    s=change(s,"([11,13,14,15] if n==16 else [11,13,14,15,16])","(11,13,*range(14,n))")
    s=s.replace('n in (16,17)','n in (21,22)').replace('n==17','n==22').replace('n==16','n==21')
    s=change(s,"kind='mixed16/v1'","kind='reauth21/v1'")
    s=change(s,"revision='renewal3-mixed16'","revision='renewal3-reauth21'")
    s=change(s,"choices=(16,17)","choices=(21,22)")
    s=change(s,"    ap.add_argument('--copies16',nargs=2)",
             "    for k in range(16,22):ap.add_argument('--copies'+str(k),nargs=2,required=k<21)")
    s=change(s,"basis(a.root,a.n,a.copies16)","basis(a.root,a.n,{k:getattr(a,'copies'+str(k)) for k in range(16,a.n)})")
    s=change(s,"def config(n,c,images,keys,public=None):",
             "def config(n,c,images,keys,public=None,*,workers):\n"
             "    need(c['nodes']==workers['old']['nodes'] and workers['amendment']==pins.AMENDMENT,'worker origin')")
    s=change(s,"nodes=c['nodes'][::1 if n==21 else -1]","nodes=workers['current']['nodes'][::1 if n==21 else -1]")
    s=change(s,"config(a.n,prior,read(a.images),keys,public)",
             "config(a.n,prior,read(a.images),keys,public,workers=b['worker_transition'])")
    s=change(s,"    im=dict(c['images'],probe=", """    need(n in (21,22) and all(re.fullmatch('[0-9a-f]{64}',v) for v in pins.IMAGES.values())
         and all(images[role].endswith('@sha256:'+pins.IMAGES['controller' if role=='control' else role])
                 for role in ('control','agent','observer')),'C21/C22 pinned images')
    im=dict(c['images'],probe=""")
    s=change(s,"    return c,i,ids,acl,b,keys","""    t=pins.transition(w)
    need(all(t['old'][k]==i[k] for k in pins.FIELDS),'historical assignment')
    if n==22:
        p21=read(folder(w,21)/'prefix.json')
        need(p21['prior_state_sha256']==sha((folder(w,21)/'basis.json').read_bytes()) and
             read(folder(w,21)/'basis.json')['worker_transition']==t,'C21 boot transition')
        pins.assignment(t,21,i,p21['inventory'])
    b['worker_transition']=t
    return c,i,ids,acl,b,keys""")
    s=change(s,"    inv=dict(i,run=run,**ids)\n    if n==22:\n        for key in ('nodes','node_uids','boots'):inv[key]=i[key][::-1]",
             """    inv=dict(i,run=run,**ids)
    for key in pins.FIELDS:inv[key]=b['worker_transition']['current'][key][::1 if n==21 else -1]
    pins.assignment(b['worker_transition'],n,i,inv)""")
    return s

exec(compile(script(),'C21-22/identity','exec'),globals())
