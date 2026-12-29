"""Independent list/cursor/watch verifier. Cursors are opaque aliases, never numbers to increment."""
import csv,json,hashlib,sys,re
from pathlib import Path
KEYS='policies cnp ccnp pods deployments replicasets ata ceps'.split()
N=10**9
def need(test,why):
    if not test:raise ValueError(why)
def project(a,data,snap,archive,base):
    streams={}
    for k in KEYS:
        first=data['cep_before'] if k=='ceps' else data['empty'if k in KEYS[:3] else 'before'][k]
        name='watch-'+k+'.jsonl'
        digest=archive.index[base+name]
        proof=data['watch_proof'][k]
        need(digest==proof['sha256'],'empreinte privée')
        initial=a('R',first['metadata']['resourceVersion'])
        parts=[]
        for r in snap(name):
            updates=[]
            for e in r['events']:
                m=e['object']['metadata']
                updates.append([e['type'],a('R',m['resourceVersion']),a('U',m.get('uid'))])
            parts.append([r['seq'],a('R',r['rv']),a.rel(r['start_ns']),a.rel(r['end_ns']),r['duration_ns'],r['rc'],
                r['final'],a.rel(r['signal_ns']),updates])
        streams[k]=dict(initial=initial,parts=parts,receipt={k:v for k,v in proof.items()if k!="sha256"})
    return dict(signal=a.rel(data['signal_ns']),join=a.rel(data['watch_join_ns']),streams=streams)
def inspect(a,decl):
    sub=a['segments25'];d=sub['streams'];stop=a['stop_ns'];s=sub['signal'];join=sub['join']
    need(set(d)==set(KEYS) and stop<=s<=join<=s+30*N,'jointure')
    proof={Path(f['path']).name:f['sha256']for f in decl['proofs']}
    out=[]
    for k in KEYS:
        obj=d[k];receipt=dict(obj['receipt'],sha256=proof['watch-'+k+'.jsonl'])
        cursor=obj['initial'];seen=set();changes=[]
        prev=None;seq=obj['parts']
        need(seq and re.fullmatch('R[0-9]+',cursor),'version de départ')
        for i,(idx,rv,start,end,duration,rc,last,announced,updates) in enumerate(seq):
            need(i==idx and cursor==rv and rc==0 and (prev is None or prev<=start) and start<end<=join,'ordre ou reprise')
            need(4*N<=duration<=12*N and abs(end-start-duration)<=5000000,'durée de segment')
            need(last is (i==len(seq)-1) and (announced==s and start>=s if last else announced is None),'signal final')
            for typ,v,uid in updates:
                need(re.fullmatch('R[0-9]+',v) and typ in ['ADDED','MODIFIED','DELETED','BOOKMARK'],'événement')
                if typ!='BOOKMARK':
                    need(uid and re.fullmatch('U[0-9]+',uid) and (uid,v) not in seen,'événement répété')
                    seen.add((uid,v));changes.append((typ,uid,v,end))
                cursor=v
            prev=end
        if k in a['watches']:
            w=a['watches'][k]
            need(w['contiguous'] and end==w['through_ns'] and changes==[(e['type'],e['uid'],e['rv'],e['through_ns'])for e in w['changes']],'chronologie divergente')
        need(receipt==dict(segments=len(seq),events=len(seen),margin_ns=end-stop,last_start_ns=start-s,
             sha256=proof['watch-'+k+'.jsonl']),'reçu durable')
        out.append(dict(id=a['id'],stage=a['stage'],trial=a['trial'],stream=k,stop_ns=stop,signal_ns=s,join_ns=join,**receipt))
    return out
def replay(d,out):
    journal=json.loads((d/'journal.json').read_bytes());rows=[]
    with (d/'observations/attempts.jsonl').open()as f:
        for record,line in zip(journal['attempts'],f,strict=True):
            a=json.loads(line)
            need(record['id']==a['id'] and a['version']=='2.5-kind' and record['status']==a['private']['status'],'tentative')
            if record['status']=='invalid':continue
            rows.extend(inspect(a,record))
    need(rows,'aucune série')
    with out.open('x')as f:
        writer=csv.DictWriter(f,fieldnames=rows[0].keys(),lineterminator='\n');writer.writeheader();writer.writerows(rows)
    print(len(rows),'surveillances vérifiées, marge minimale',min(r['margin_ns']for r in rows),'ns')
if __name__=='__main__':replay(Path(sys.argv[1]),Path(sys.argv[2]))
