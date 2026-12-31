"""Fresh-3 only. Audit the source handoff using private sealed logs, without publishing IDs."""
import argparse,datetime,json,re,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import pinned as p
M=p.C.d.parent('replay.py').module(True)
need=p.need
COMMIT=re.compile(r'committed (trusted|revoked) v(\d+) sha=([0-9a-f]{64}) utc_ns=(\d+)')
READ=re.compile(r'read utc_ns=(\d+) elapsed_ns=(\d+) ok=(true|false) object_sha=([0-9a-f]{64})')

def decode(msg,scope):
    status,n,digest,utc=msg.groups()
    version=int(n)
    t=datetime.datetime.fromtimestamp(version//10**9,datetime.timezone.utc)
    frac=f'{version%10**9:09}'.rstrip('0')
    stamp=t.strftime('%Y-%m-%dT%H:%M:%S')+('.'+frac if frac else '')+'Z'
    prefix='TRG32/v1:'+M.scope_hash(scope)+':'+scope['TRG32_ASSESSMENT_UID']+':'+scope['TRG32_WORKLOAD_UID']+':'
    choices=[]
    for intent in ('grant','renew') if status=='trusted' else ('revoke',):
        obj=dict(subject=scope['TRG31_IMAGE'],status=status,version=version,issued_at=stamp,reason=prefix+intent)
        if M.digest(M.canonical(obj))==digest:choices.append(intent)
    need(len(choices)==1 and version<=int(utc),'intent reconstruction')
    return version,int(utc),choices[0]

def check(path,expected,driver,driver_sha):
    files=p.C.d.read(path)
    M.manifest(files,expected)
    k=M.parse(files['scope.json'])
    need(k['TRG32_JOURNAL_NAME']=='trg32-fresh-u-03' and M.parse(files['status.json'])['stage']=='restoration'
         and M.parse(files['status.json'])['exit']!=0,'wrong attempt')
    ctrl=files['control.log']
    commits=[M.parse(l) for l in ctrl.splitlines() if b'trg32_journal_commit' in l]
    prior=None
    for i,doc in enumerate(commits,1):
        need(doc['generation']==i and (not prior or doc['previous_rv']==prior['rv']),'sequence')
        rec,intent=M.signed(k,doc)
        prior=doc
    need(prior and intent=='revoke' and rec['State']=='REVOKED' and
         prior['data']==M.parse(files['step1.json'])['Data'] and 'step2.json' not in files,'withdrawal')
    data=driver.read_bytes()
    need(M.digest(data)==driver_sha,'command receipt changed')
    stdout=data.decode('utf-16' if data.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig')
    manual=[decode(m,k) for m in COMMIT.finditer(stdout)]
    grant,=[x for x in manual if x[0]>rec['Version'] and x[2]=='grant']
    need(any(x[0]==rec['Version'] and x[2]=='revoke' for x in manual),'revocation command')
    lines=files['source.log'].decode().splitlines()
    ticks=[];reads=[]
    for line in lines:
        cm=COMMIT.search(line)
        if cm:
            ticks.append(decode(cm,k))
            continue
        read=READ.search(line)
        need(read and read[3]=='true','partial signer log')
        reads.append((int(read[1]),int(read[1])+int(read[2]),read[4]))
    need(ticks and all(x[2]=='renew' for x in ticks),'non-renewal')
    next_tick=next(x for x in ticks if x[0]>grant[0])
    need(grant[1]<next_tick[0] and all(x[1]<grant[0] or x[0]>next_tick[1] for x in reads),'interleaved read')
    left=max(x for x in reads if x[1]<grant[0])
    right=min(x for x in reads if x[0]>next_tick[1])
    need(left[0]>prior['post'][1] and right[0]<ticks[ticks.index(next_tick)+1][0] and left[2]!=right[2],'observation gap')
    need(min(grant[0]-left[1],right[0]-next_tick[1])>5_000_000,'ordering uncertainty')
    n=ctrl.count(b'stale or absent proof, denial retained')
    need(n>0,'no controller alert')
    return dict(scope='fresh-3-signer-publication-only',commits_verified=len(commits),
                intent_hash_grant=True,intent_hash_renew=True,publication_log_gap_ns=next_tick[1]-grant[1],
                intervening_logged_GET=0,controller_retries=n,final_trust=rec['State'],
                signature_of_unread_source_payload_verified=False)

if __name__=='__main__':
    a=argparse.ArgumentParser(allow_abbrev=False)
    a.add_argument('folder',type=Path)
    a.add_argument('--driver',type=Path,required=True)
    for k in ('driver-sha','manifest-sha'):a.add_argument('--'+k,required=True)
    args=a.parse_args()
    try:out=check(args.folder,args.manifest_sha,args.driver,args.driver_sha)
    except Exception as e:print(json.dumps({'status':'INCONCLUSIVE','reason':type(e).__name__}));raise SystemExit(3)
    print(json.dumps(out,sort_keys=True))
