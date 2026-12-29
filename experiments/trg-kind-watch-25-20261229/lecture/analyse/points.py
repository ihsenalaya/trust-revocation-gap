"""Relecture privée des préfixes immuables et contrôle public des reçus."""
import json,sys,hashlib,subprocess
from pathlib import Path
def sha(f):
    with f.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def need(x,msg):
    if not x:raise ValueError(msg)
def read(path):return json.loads(path.read_bytes())
def receipts(private,out):
    journal=private/'continuation/logs/attempts.jsonl'
    final=journal.read_bytes()
    folders=sorted((private.parent/'points').iterdir(),key=lambda d:(d/'logs/attempts.jsonl').stat().st_size)
    last=final[:897866]
    need(hashlib.sha256(last).hexdigest()=='be621b10357f3901bd963425cfa86f8230da7503e2187687dcc33fb257211226','origine')
    seen={}
    data=[]
    for p in folders:
        receipt=read(p/'receipt.json')
        manifest=p/'SHA256SUMS'
        need(p.resolve()==p and sha(manifest)==receipt['manifest'] and receipt['verified'] and
             sha(private/'protocol.yaml')==receipt['protocol'],'empreinte')
        subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],check=True,cwd=p)
        f=p/'logs/attempts.jsonl';raw=f.read_bytes()
        need(raw.startswith(last) and len(raw)>len(last) and final.startswith(raw) and sha(f)==receipt['journal']==p.name,'préfixe')
        for line in manifest.read_text().splitlines():
            h,k=line.split('  ',1)
            if k.startswith(('pilots/','raw/')) or k.startswith(('logs/pilot-','logs/main-')):
                need(seen.setdefault(k,h)==h==sha(private/'continuation'/k),'pièce antérieure modifiée')
        logs=list(map(json.loads,raw[897866:].splitlines()))
        ends=[e for e in logs if e['tag']=='end'and e['status'] in ('ok','failed','censored')]
        need(len(ends)==receipt['terminal']==sum(e['tag']=='replayed'for e in logs) and
             sum(e['stage']=='main'for e in ends)==receipt['main'],'effectif')
        data.append(dict(receipt,previous=hashlib.sha256(last).hexdigest(),lines=len(raw.splitlines()),
                         added_lines=len(raw[len(last):].splitlines()),proof_files=len(seen)))
        last=raw
    need(last==final==journal.read_bytes(),'suffixe non archivé')
    with out.open('x')as file:json.dump(data,file,indent=2)
def verify(export):
    rows=read(export/'points.json');journal=read(export/'journal.json')
    backup=read(export/'backup.json')
    prev=journal['prior'];count=1304;pop=-1;observed={prev}
    terms=journal['attempts']
    need(rows and prev=='be621b10357f3901bd963425cfa86f8230da7503e2187687dcc33fb257211226','origine de la sauvegarde')
    for r in rows:
        stop,extra=divmod(r['lines']-1304,5)
        need(extra==0 and 0<stop<=len(terms),'coupure de tentative')
        prefix=[x for x in terms[:stop] if x['status'] in ('ok','failed','censored')]
        need(r['verified'] is True and r['previous']==prev and r['protocol']==journal['protocol'] and
             r['lines']==count+r['added_lines'] and r['added_lines']>0 and 0<r['proof_files']<=r['files'] and
             r['bytes']>0 and r['journal'] not in observed and
             all(len(r[k])==64 and bytes.fromhex(r[k]).hex()==r[k] for k in ('manifest','journal')) and
             r['main']>=pop and r['main']<=40 and r['terminal']==len(prefix) and
             r['main']==sum(x['stage']=='main' for x in prefix) and r['terminal']<=r['main']+2,'chaîne de reçus')
        prev=r['journal'];observed.add(prev);count=r['lines'];pop=r['main']
    need(prev==journal['digest'] and count==journal['lines'] and
         all(rows[-1][k]==backup[k] for k in ('protocol','terminal','main','journal','manifest','files','bytes','verified')),
         'dernier reçu')
    if pop==40:
        counts={x['main'] for x in rows}
        need(set(range(0,41,4))<=counts,'bloc sans sauvegarde')
    return len(rows)
if __name__=='__main__':receipts(Path(sys.argv[1]),Path(sys.argv[2]))
