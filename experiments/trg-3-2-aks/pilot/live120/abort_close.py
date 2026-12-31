"""C12 start failure only. No synthetic plan or valid traffic claims."""
from pathlib import Path
import sys,json,types
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import close_live as c
from close_live import l,one,read,sha,need,tag
import recovery_verify as rv

def adapt():
    f=l.parts(12)
    f.FILES.remove('plan.json')
    f.FILES.update('hold-trg31-'+ns+'.json' for ns in ('system','protected','controls'))
    f.FILES.update(r+'.previous.log' for r in ('observer','witness','client','target'))
    src=(l.P/'direct/parts.py').read_text()
    body=src[src.index('def identify('):src.index('def save(')]
    body=one(body,"dr['stage']=='issued' and dr['exit']==0","dr['stage']=='prepare' and dr['exit']==1")
    exec(compile(body,'aborted identity','exec'),f.__dict__)
    return f

def proof(d,files):
    cfg,i,p,rt=l.validate(d)
    need(l.number(d)==12 and rt['prior_generation']==65 and rt['attempt']==tag(12) and
         all((d/k).read_bytes()==v for k,v in l.bound(d).items()),'interrupted scope')
    f=adapt()
    f.identify(files)
    get=lambda k:f.load(files[k+'.json'])
    for a in ('settings.json','inventory.json'):need(files[a]==(d/a).read_bytes(),'ticket')
    for a in ('guard.json','agent-created.jsonl','status.json'):
        need(files[a]==(d/'log-start'/a).read_bytes(),'initial')
    for ns in ('system','protected','controls'):
        name='hold-trg31-'+ns+'.json'
        need(files[name]==(d/'log-start'/name).read_bytes(),'projections')
    need(files['driver.json']==(d/'log-drive/driver.json').read_bytes() and
         (d/'log-drive/plan.json').read_bytes()==b'' and
         read(d/'log-drive-b/driver.json')==dict(stage='peers',run=l.B,exit=4) and
         not (d/'log-drive-b/plan.json').exists(),'failure records')
    signed=l.m.signed
    prior=signed.verify(p['journal'],cfg,i)
    old=prior['Generation']
    previous=p['journal']['rv']
    seen={previous}
    history=[]
    for raw in files['controller.jsonl'].splitlines():
        if b'trg32_journal_commit' not in raw:continue
        row=f.load(raw)
        rec=signed.verify(row,cfg,i)
        need(row['previous_rv']==previous and row['rv'] not in seen and rec['Generation']==old+1==row['generation']
             and rec['Binding']==prior['Binding'] and rec['Version']>=prior['Version'] and
             sha(row['data']['record'].encode())==row['record_sha256'] and row['scope_sha256']==signed.scope(cfg,i),'continuity')
        history.append(rec['State'])
        previous=row['rv'];old+=1;prior=rec;seen.add(previous)
    j=get('journal');a=get('trg31-anchor');ch=get('trg31-decision')
    need(old==192 and history[-1]=='REVOKED' and history.count('REVOKED')==1 and 'TRUSTED' in history and
         j['data']==row['data'] and j['metadata']['uid']==i['journal_uid'] and j['metadata']['resourceVersion']==previous and
         a['data']['record']==row['data']['record'] and ch['data']['state']=='REVOKED' and
         ch['data']['generation']=='192' and ch['data']['operational']=='applied' and
         get('assessment')['metadata']['uid']==i['assessment_uid'] and get('assessment')['status']['trustState']=='REVOKED','final denial')
    for obj,v in zip((a,ch),p['local'],strict=True):
        need(obj['metadata']['name']==v['name'] and obj['metadata']['uid']==v['uid'],'local UID')
    for k in ('np','cnp'):
        pol=get(k)
        need(pol['metadata']['uid']==a['metadata']['annotations']['trg31.io/'+k+'-uid'] and
             pol['metadata']['ownerReferences'][0]['uid']==i['assessment_uid'],'ownership')
    for role in ('observer','client','target','witness'):
        obj=get(role)
        need(obj['metadata']['uid']==read(d/'log-drive'/(role+'.json'))['metadata']['uid']
             and obj['spec']['nodeName']==i['nodes'][0] and obj['status']['containerStatuses'][0]['restartCount']>0,'probe restart')
    target=get('target')['metadata']['uid']
    need(target==read(d/'log-start/target.json')['uid'] and target not in rt['prior_pods'],'target')
    m=c.helper(12,65,rt['agent'])
    m.signed_session(files,cfg,i,tag(12),target)
    return rt

def helper(n,generation,agent):
    need(n==12 and generation==65,'scope')
    m=c.helper(n,generation,agent)
    f=adapt()
    m.c.FILES=f.FILES
    m.c.identify=f.identify
    m.c.unpack=f.unpack
    src=(l.P/'pending/withdraw.py').read_text()
    src=src[src.index('def private('):src.index('def native(')]
    src=one(src,'attempt in (C06,C07)','attempt==C08')
    src=one(src,'(C05 if attempt==C06 else C06)','C06')
    src=src.replace('pending-once-v1','live120')
    src=one(src,"tr=scoped(PILOT/'transport_pending.py','transport_pending')","tr=loader10")
    src=one(src,"load(files['plan.json'])['run']==attempt","proof(d,files)['attempt']==attempt")
    m.proof=proof
    exec(compile(src,'interrupted private','exec'),m.__dict__)
    base=m.native
    def native(d,k,a):
        s=base(d,k,a)
        if k=='close-snapshot.sh':
            s=one(s,b'.stage=="issued" and .exit==0',b'.stage=="prepare" and .exit==1')
        return s
    m.native=native
    original=m.retained
    def retained(a):
        files=original(a)
        for k in ('inspect.sh','access.sh'):
            s=files[k].decode()
            s=one(s,'.stage=="issued" and .exit==0','.stage=="prepare" and .exit==1')
            s=one(s,'.statuses[0].restartCount==0)\' trg31-protected.json',
                   '.statuses[0].restartCount>=1 and .statuses[0].lastState.terminated.exitCode==3)\' trg31-protected.json')
            files[k]=s.encode()
        return files
    m.retained=retained
    return m

if __name__=='__main__':
    if sys.argv[1]=='assemble':
        d=Path(sys.argv[2])
        f=adapt()
        info=f.process(d/'parts',d/'reassembled')
        proof(d,f.unpack((d/'reassembled/capture.tgz').read_bytes()))
        print(json.dumps(info))
    else:
        body=(HERE/'close_live.py').read_text()
        exec(compile(body[body.rindex("if __name__=='__main__':"):],'interrupted cli','exec'),dict(c.__dict__,__name__='__main__',helper=helper))
