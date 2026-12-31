"""Cross-check all sixteen arm CSVs against both private copies, without the verdict reader."""
import argparse, csv, hashlib, io, json, tarfile
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument('captures',type=Path)
d=p.parse_args().captures
base=Path(__file__).resolve().parent
def check(ok,reason):
    if not ok: raise ValueError(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
used=set()
counts=0
for n in range(1,9):
    edition='h5r' if n in [1,8] else 'h5m' if n==2 else 'h5'
    name=f'{edition}-{n:02}.csv'
    csvfile=base.parent/('nominal05'+edition[2:])/name
    data=csvfile.read_bytes()
    check(csvfile.with_suffix('.csv.sha256').read_text().split()==[sha(data),name],'csv')
    rows=list(csv.DictReader(data.decode().splitlines()))
    check(len(rows)==2 and {r['arm'] for r in rows}=={'TRG32','NeuVector'},'arms')
    for j,r in enumerate(rows,1):
        run=f'nv32h-{n:02}-{j}-{edition}'
        q=d/('comparison-'+run+'-np15')
        folder=q/'retrieved'
        raw=(folder/'capture.tar').read_bytes()
        check(sha(raw)==r['raw_sha256'] and r['run']==run and sha(raw) not in used,'capture')
        used.add(sha(raw))
        check(all((folder/('account%d.tar'%i)).read_bytes()==raw for i in [0,1]),'copies')
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            items={m.name.split('/',1)[1]:archive.extractfile(m).read() for m in archive if m.isfile()}
        case=json.loads(items['render.json'])
        check(case==json.loads((q/'case.json').read_bytes()) and case['position']['arm']==r['arm']
              and case['position']['id']==run and case['phase']=='comparison','arm order')
        check(json.loads(items['status.json'])['exit']==0,'completion')
        watch=[json.loads(line) for line in items['nv-watch.jsonl'].splitlines()]
        check([x['seq'] for x in watch]==list(range(161)),'monitor')
        streams={'target':[],'target_health':[],'witness':[],'witness_health':[]}
        for role in ['client','target','witness']:
            for line in items[role+'.log'].splitlines():
                x=json.loads(line)
                if x['event']=='http':
                    t=x['row']
                    check(t['attempt']==run,'foreign request')
                    streams[t['flow']].append(t)
        for key,stream in streams.items():
            stream.sort(key=lambda t:t['seq'])
            check([t['seq'] for t in stream]==list(range(320)),'sequence')
            counts+=len(stream)
            for phase,block in [('before',stream[:20]),('during',stream[20:260]),('after',stream[260:])]:
                stem=key+'_'+phase+'_'
                check(len(block)==int(r[stem+'n']) and sum(t['status']=='OK' for t in block)==int(r[stem+'ok']),'counts')
print(json.dumps(dict(arms=len(used),http_slots=counts)))
