"""C13 only. Reconstruct the verified continuation from the withdrawn C12 branch."""
from pathlib import Path
import argparse,copy,hashlib,io,json,re,sys,tarfile,types
HERE=Path(__file__).resolve().parent
P=HERE.parent
LIVE=P/'live120'
sys.path.insert(0,str(HERE))
import transport13
sys.path.insert(0,str(LIVE))
from build_live import tag,need,one,read,sha,packed,write
import build_live as old
import recovery_verify as rv

TRIAL=tag(13)
RETRY=tag(12)
B=tag(9)
PLAN='de4cc3923a9723be230f7af9b0eb7d0584383ab2d167f44c0b45ba7901a9f3b2'
PINS={
'prefix.json':'8299b9031bc022b552fe49d46c7dd8681837ce8eb3a2e6f0936868a5cacb7236',
'retry.json':'4588c64d0ccb05b3714c1075fa76c9d2c5a893fc0307da8a23d82a2f4d05283c',
'log-start/capture.tar':'4dfef5d26a7ba4f38937821494931fa1e47e4524234a124888db5c7a7b4bb5a5',
'log-drive/capture.tar':'27da5d4e20cb775a1dedccd23cdd5e627b4e589535013d52a6041690cec9a6ef',
'log-drive-b/capture.tar':'a50305b3a8a7a7a7aa9d9e4f2bf89f2474068323ece756836b889340bd9cc572',
'Steps12b.ps1':'8b57c509c6ed42c66af332e1cf5e6c6bfc97383d5af618d20aaa84c309594014'}
CLOSED={'withdraw':'2e6b0e03f6239be11826ee1125f96866ed22e3157e8676d497b9b7dd7d3a3e84',
        'snapshot':'730581c80bb312717b26a370b9ac71251a5425451ad68c955c2af78e49a69608',
        'inventory':'10e6c3897275e15ed0579ef5c80c11297173514fde9be50e1959fbe729337ed0'}
SCOPE='live120'
parts=transport13.parts
scope=old.scope
m=old.m
image=old.image

def number(d):
    need(d.name==TRIAL+'-run' and not d.is_symlink(),'C13 directory')
    return 13

def pin(path,expected):
    need(path.is_file() and not path.is_symlink(),'missing piece')
    data=path.read_bytes()
    need(sha(data)==expected,'wrong digest '+path.name)
    return data

def double(path,pair):
    need(pair and len(pair)==2 and re.fullmatch('[a-f0-9]{64}',pair[0]) and pair[0]==pair[1],'double reading')
    return pin(path,pair[0])

def origin(d):
    need(d.name==RETRY+'-run' and not d.is_symlink(),'predecessor')
    pin(LIVE/'build_live.py','b2287a33e47b2fa8015824fbf05b15baa86fe18e9114ecf140ac67655cb58d35')
    pin(d.parent/(B+'-run')/'plan.py',PLAN)
    for k,h in PINS.items():pin(d/k,h)
    c,i,p,t=old.validate(d)
    need(t['prior_generation']==65 and t['attempt']==RETRY and t['continuation_of']==B and t['retry_of'] is None
         and t['prefix_sha256']==PINS['prefix.json'] and len(t['prior_pods'])==7
         and all((d/k).read_bytes()==v for k,v in old.bound(d).items()),'startup evidence')
    for folder in ('log-start','log-drive','log-drive-b'):
        with tarfile.open(d/folder/'capture.tar',mode='r:') as tar:
            seen=set()
            for item in tar:
                if item.isdir() and item.name in ('.','./'):continue
                k=item.name.removeprefix('./')
                need(item.isfile() and re.fullmatch('[a-z0-9.-]+',k) and '..' not in k and k not in seen and
                     (d/folder/k).read_bytes()==tar.extractfile(item).read(),'changed transport')
                seen.add(k)
    need(read(d/'log-start/status.json')==dict(run=B,stage='activated',exit=0)
         and read(d/'log-start/retry.json')==t and read(d/'log-start/precheck.json')==p
         and read(d/'log-drive/driver.json')==dict(run=B,stage='prepare',exit=1)
         and read(d/'log-drive-b/driver.json')==dict(run=B,stage='peers',exit=4)
         and (d/'log-drive/plan.json').read_bytes()==b'' and not (d/'log-drive-b/plan.json').exists()
         and all(not (d/f/(v['ns']+'.json')).exists() for f in ('log-drive','log-drive-b') for v in p['probes']),
         'not a pre-distribution failure')
    return c,i,p,t

def scripts(d,g):
    need(type(g)==int and g>65,'withdrawn generation')
    result={'check.sh':(d/'check.sh').read_bytes()}
    for k in ('attach.sh','drive.sh','start.sh','capture.sh','read-part.sh'):
        x=(d/k).read_bytes().decode()
        if k!='start.sh':need(RETRY in x,'prior run absent')
        x=x.replace(RETRY,TRIAL)
        # Force fresh hold RV while preserving the original read_plan() empty marker.
        # JSON string "{}\n" is empty after strip(); the actual plan is never reused.
        if k=='start.sh':
            need(x.count('"{}"')==2,'held marker')
            x=x.replace('"{}"',r'"{}\n"')
            x=one(x,'--arg prior_target "$(jq -er .prior_pod retry.json)"',
                     '--arg prior_target "$(jq -er .prior_pod retry.json)" --slurpfile hist retry.json')
            x=one(x,'select(.metadata.uid!=$prior_target and',
                  'select(.metadata.uid as $id | ($hist[0].prior_pods|index($id))==null)|select(.metadata.uid!=$prior_target and')
        if k=='drive.sh':
            need(x.count('"{}"')==3 and x.count(PLAN)==1,'held guard')
            x=x.replace('"{}"',r'"{}\n"')
        result[k]=x.encode()
    ps=pin(d/'Steps12b.ps1',PINS['Steps12b.ps1']).decode()
    ps=ps.replace(RETRY,TRIAL).replace('C12','C13').replace('Trg12','Trg13').replace('TRG12','TRG13')
    need(ps.count(' -ne 65')==2 and ps.count(PLAN)==1,'driver guard')
    ps=ps.replace(' -ne 65',' -ne '+str(g))
    ps=one(ps,"'log-drive-b'","'log-drive'")
    ps=one(ps,"/'pilot'/'live120'","/'pilot'/'retry12'")
    ps=one(ps,'import transport\n    m=transport.parts(12)','import transport13\n    m=transport13.parts(13)')
    ps=one(ps,'$pre.attempt -cne $trial',"$pre.attempt -cne $trial -or $pre.retry_of -cne '"+RETRY+"' -or $pre.continuation_of -cne '"+RETRY+"'")
    ps=one(ps,"$baseFiles=@('settings.json','inventory.json')",r"""$pilotPlan=Join-Path (Split-Path -Parent $d) 'trg32-pilot-c-09-run/plan.py'
    if ((Get-FileHash -LiteralPath $pilotPlan -Algorithm SHA256).Hash -ne '"""+PLAN+"""') { throw 'B observer plan changed' }
    $baseFiles=@('settings.json','inventory.json')""")
    # Also authenticate every static script transported after Start.
    ps=one(ps,'    $leafs=@{}',"""    $leafs=@{}
    $fixed=@(Get-Content -LiteralPath (Join-Path $d 'TRANSPORT_SHA256SUMS'))
    foreach ($k in @('drive.sh','capture.sh','read-part.sh','check.sh','basis.json','settings.json','inventory.json','Steps13.ps1')) {
        $fp=(Get-FileHash -LiteralPath (Join-Path $d $k) -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($fixed -cnotcontains ($fp+'  '+$k)) { throw 'C13 static inputs changed' }
    }""")
    result['Steps13.ps1']=ps.encode()
    return result

def closure(d,proof,c,i,p,t):
    f=d/'reassembled/capture'
    ev=d/'reassembled/close-c12'
    need(proof=={k:[v,v] for k,v in CLOSED.items()},'incorrect predecessor proof')
    for k,file in [('withdraw',f.parent/'capture.tgz'),('snapshot',ev/'snapshot.tar'),('inventory',ev/'inventory12.json')]:
        double(file,proof[k])
    need((ev/'access-kept12.txt').read_bytes().strip().endswith(
         b'verified withdrawal of named permissions; no namespace, journal, state or Secret removed'),'no permission closure')
    after=read(d/'restored-live.json')
    need(after['prefix_sha256']==PINS['prefix.json'] and len(after['restored'])==6 and
         {v['name']:v['uid'] for v in after['restored']}=={k:p['deployed'][k]['uid'] for k in old.TECH},'restore')
    pin(LIVE/'abort_close.py','f1007d5968128313a7efdbb87c3124233ea10686ae7620240b89a2abaf1b1837')
    import abort_close as z
    reader=z.adapt()
    raw,lines,members=reader.assemble(d/'parts')
    need(sha(raw)==proof['withdraw'][0] and (f.parent/'parts.jsonl').read_bytes()==lines,'predecessor parts')
    tarfiles=reader.unpack(raw)
    need(z.proof(d,tarfiles)==t and all((f/k).read_bytes()==v for k,v in tarfiles.items()),'C12 incomplete')
    def entry(k):
        need((f/k).read_bytes()==tarfiles[k],'withdrawal bytes')
        return read(f/k)
    j=entry('journal.json')
    need(tarfiles['controller.jsonl']==(f/'controller.jsonl').read_bytes(),'controller bytes')
    chain=types.FunctionType(rv.chain.__code__,dict(rv.chain.__globals__,r=old.m.signed))
    summary=chain(c,i,p,list(rv.read_commits(f/'controller.jsonl')),j)
    need(summary['initial_generation']==65 and summary['state']=='REVOKED' and summary['revoked']==1 and summary['final_generation']==192
         and j['metadata']['name']==B,'signed C12 withdrawal')
    end=dict(uid=i['journal_uid'],rv=j['metadata']['resourceVersion'],data=j['data'])
    need(read(d/'end.json')==end,'final journal')
    target=read(d/'log-start/target.json')['uid']
    need(target==entry('target.json')['metadata']['uid'] and target not in t['prior_pods'],'C12 Pod')
    kept=read(ev/'inventory12.json')
    need(kept['retry']==RETRY and kept['pod']==target and kept['probe']['retained_inventory_verified'] is True
         and kept['archives_sha256']==proof['withdraw'][0]
         and kept['retry_sha256']==PINS['retry.json'] and kept['probe']['boot_verified'] is True
         and all(kept['probe'][k]['gates']['count']==2 and kept['probe'][k]['pins']['trg32']['count']==2 for k in ('first','second'))
         and kept['probe']['pins_removed'] is False,'C12 inventory')
    basis=read(d/'basis.json')
    host=basis['own']
    host.update(archive=proof['withdraw'][0],journal=end,policies=[])
    basis.update(journal=end,plan='{}')
    anchor=entry('trg31-anchor.json')
    channel=entry('trg31-decision.json')
    for k,raw in zip(host['local'],(anchor,channel),strict=True):
        need(raw['metadata']['uid']==k['uid'] and k['name']==raw['metadata']['name'],'authority identity')
        k.update(data=raw['data'],rv=raw['metadata']['resourceVersion'])
    ata=entry('assessment.json')
    need(anchor['data']['record']==j['data']['record'] and channel['data']['state']=='REVOKED' and
         channel['data']['operational']=='applied' and channel['data']['generation']==str(summary['final_generation'])
         and ata['spec']==host['ata']['spec'] and ata['metadata']['uid']==host['ata']['uid'] and
         ata['status']['trustState']=='REVOKED' and ata['status']['observedGeneration']==host['ata']['generation'],
         'withdrawn identities')
    for k in ('np','cnp'):
        v=entry(k+'.json')
        md=v['metadata']
        need(md['uid']==anchor['metadata']['annotations']['trg31.io/'+k+'-uid'] and
             md['ownerReferences'][0]['uid']==i['assessment_uid'],'policy owner')
        host['policies'].append(dict(name=md['name'],uid=md['uid'],owners=md['ownerReferences'],labels=md['labels'],spec=v['spec']))
    for ns,ref in basis['probes'].items():
        hold=read(d/'log-start'/('hold-'+ns+'.json'))
        need(hold['ns']==ns and ref['uid']==hold['uid'] and ref['rv']!=hold['rv'],'prior projection')
        ref.update(rv=hold['rv'])
    return basis,target,summary

def state(work,proof):
    d=work/(RETRY+'-run')
    c,i,p,t=origin(d)
    b,target,summary=closure(d,proof,c,i,p,t)
    g=summary['final_generation']
    lineage=dict(t)
    del lineage['prefix_sha256']
    lineage.update(attempt=TRIAL,continuation_of=RETRY,retry_of=RETRY,prior_agent=t['agent'],prior_controller=t['controller'],
        prior_record_sha256=sha(b['journal']['data']['record'].encode()),prior_generation=g,prior_pod=target,
        previous_rv=b['journal']['rv'],prior_pods=t['prior_pods']+[target],prior_capture_sha256=proof['withdraw'][0],
        prior_retry_sha256=PINS['retry.json'],incident12=PINS,copies12=proof)
    template=read(d/'agent-template.json')
    for obj in template['items']:
        binary,=obj['spec']['containers']
        e,=[z for z in binary['env'] if z['name']=='TRG32_RUN']
        need(binary['image']==t['agent'] and e['value']==RETRY,'image or attempt')
        e['value']=TRIAL
    docs={k:(d/k).read_bytes() for k in ('settings.json','inventory.json','10-rights.json','30-guard.json','50-control.json','60-witness.json')}
    docs.update({'basis.json':packed(b),'predecessor.json':packed(lineage),'agent-template.json':packed(template)},**scripts(d,g))
    docs['TRANSPORT_SHA256SUMS']=''.join(sha(v)+'  '+k+'\n' for k,v in sorted(docs.items())).encode()
    return docs

def validate(d):
    number(d)
    t=read(d/'predecessor.json')
    docs=state(d.parent,t['copies12'])
    # Keep every prefix check from the B branch. Only the retry lineage is specialized.
    f=types.FunctionType(old.validate.__code__,dict(old.validate.__globals__,number=number,state=lambda *args:docs))
    return f(d)

bound=types.FunctionType(old.bound.__code__,dict(old.bound.__globals__,validate=validate))

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('stage',choices=('seed','bind','assemble','check'))
    parser.add_argument('directory',type=Path)
    for k in ('withdraw','snapshot','inventory'):parser.add_argument('--'+k,nargs=2,type=str.lower)
    a=parser.parse_args()
    d=a.directory.resolve()
    number(d)
    if a.stage=='seed':
        need(not d.exists(),'existing trial')
        docs=state(d.parent,{k:getattr(a,k) for k in ('withdraw','snapshot','inventory')})
        d.mkdir(mode=0o700,parents=False,exist_ok=False)
        write(d,docs)
        print('C13 seed verified',sha(docs['TRANSPORT_SHA256SUMS']))
    elif a.stage=='bind':
        write(d,bound(d))
        print(sha((d/'prefix.json').read_bytes()))
    elif a.stage=='check':
        need(all((d/k).read_bytes()==v for k,v in bound(d).items()),'activation mismatch')
        print('C13 bound')
    else:
        print(parts(13).process(d/'parts',d/'reassembled'))
if __name__=='__main__':main()
