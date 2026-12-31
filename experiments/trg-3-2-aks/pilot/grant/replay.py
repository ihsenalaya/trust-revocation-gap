"""Replay sealed Fresh-4 controls. Never count them as a complete AKS campaign."""
import argparse,json,re,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import pinned as p
import render

def reader(signer):
    p.need(re.fullmatch('sha256:[a-f0-9]{64}',signer) and signer!='sha256:'+'0'*64,'source pin')
    body=p.one(p.text('replay.py'),'trg32-fresh-[au]-03','trg32-fresh-[au]-04')
    body=p.one(body,'version="fresh-3"','version="fresh-4"')
    # Change only the runtime pin for role=source in the historical verifier.
    clause='pin=CONTROL if role in ("control","source") else PIN'
    updated='pin=CONTROL if role=="control" else ('+repr(signer)+' if role=="source" else PIN)'
    body=p.one(body,'    old=p.pinned','    src=one(src,'+repr(clause)+','+repr(updated)+')\n    old=p.pinned')
    return p.parent('replay.py',body)

def check(files,trusted,digest,signer):
    m=reader(signer)
    M=m.M
    M.manifest(files,trusted)
    cfg=M.parse(files['render.json'])
    registry=cfg['controlImage'].split('/',1)[0]
    expected=render.emit(cfg['run'],cfg['node'],registry,digest,signer)
    p.need(cfg==M.parse(expected['pilot.json']),'render drift')
    result=m.check(files,trusted,digest)
    k=M.parse(files['scope.json'])
    docs=[M.parse(x) for x in files['control.log'].splitlines() if b'trg32_journal_commit' in x]
    grants=[]
    for name in ('open','step2'):
        snapshot=M.parse(files[name+'.json'])
        match,=[x for x in docs if x['rv']==snapshot['RV']]
        rec,intent=M.signed(k,match)
        channel=snapshot['channel']
        p.need(intent=='grant' and match['data']==snapshot['Data'] and snapshot['UID']==match['uid']
               and snapshot['RV']==snapshot['Again'] and snapshot['Anchor']==snapshot['Data']['record']
               and channel['state']=='TRUSTED' and channel['operational']=='applied'
               and channel['generation']==str(rec['Generation']) and channel['image']==rec['Binding']['Image']
               and channel['assessmentUID']==rec['Binding']['AssessmentUID']
               and channel['workloadUID']==rec['Binding']['WorkloadUID']
               and channel['backend']=='C' and channel['decidedAt']==rec['Decided']
               and channel['expiresAt']==rec['Expires'],'grant binding')
        grants.append(rec['Generation'])
    p.need(grants[0]==1 and grants[1]>2,'grant chronology')
    result.update(explicit_grants_verified=2,source_digest=signer)
    return result

if __name__=='__main__':
    a=argparse.ArgumentParser(allow_abbrev=False)
    a.add_argument('folder',type=Path)
    for k in ('manifest-sha','digest','signer'):a.add_argument('--'+k,required=True)
    args=a.parse_args()
    try:out=check(p.C.d.read(args.folder),args.manifest_sha,args.digest,args.signer)
    except Exception as e:
        reason=str(e) if type(e) is ValueError and re.fullmatch('[a-zA-Z _]{1,60}',str(e)) else type(e).__name__
        print(json.dumps({'status':'INCONCLUSIVE','reason':reason}));raise SystemExit(3)
    print(json.dumps(out,sort_keys=True,allow_nan=False))
