"""Only after a complete private audit. Never place the original archives in Git."""
import gzip
import json
from pathlib import Path
import re
import sys
import hashlib
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import audit,measure,replay
from check_tcp import need

def public(p):
    r,original=audit.audit(p)
    raw=audit.compact(r)+'\n'
    receipt=p/'check.json'
    if receipt.exists():
        need(receipt.read_text()==raw,'receipt changed')
    else:
        receipt.write_bytes(raw.encode())
    # Pseudonymise runtime-local integer IDs consistently within a single run.
    v=r['links']
    for fld,group in [('parent',v['attached']+v['observer']),('child',v['attached']+v['observer'])]:
        for obj in group:
            obj[fld]=1 if fld=='parent' else 2
    for fld in ['program','link']:
        group=v['attached']+[q for z in v['observer'] for q in z['hooks']]
        if fld=='link':
            group=group+v['close']
        aliases={0:0}
        for obj in group:
            obj[fld]=aliases.setdefault(obj[fld],len(aliases))
    replay.attachments(r)
    need(measure.verify(r)==original,'redaction')
    blob=(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n').encode()
    need(not re.search(rb'([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|azurecr\.io|Bearer |private.key|BEGIN [A-Z]|"challenge"|\.svc|\.azure\.)',blob,re.I),'identifier')
    out=HERE/'proof'/(p.name+'.json.gz')
    out.parent.mkdir(exist_ok=True)
    if out.exists():
        need(gzip.decompress(out.read_bytes())==blob,'existing public receipt changed')
    else:
        with out.open('xb') as f:
            with gzip.GzipFile(filename='',fileobj=f,mode='wb',mtime=0) as g:
                g.write(blob)
    need(replay.read(out)==r,'export mismatch')
    print(p.name,original['verdict'],original['T2_hi_ms'],original['fast_stable_start_ms'],original['anomalies'])

if __name__=='__main__':
    for name in sys.argv[1:]:
        public(Path(name))
    replay.replay(generate=True)
