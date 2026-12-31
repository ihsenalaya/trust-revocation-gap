"""Write a public, replayable view without Azure identifiers, ports or addresses."""
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import audit
from check_tcp import need

def export(p, directory):
    proof,report=audit.audit(p)
    raw=(p/'closed.txt').read_text().split()
    need(raw[:2]==[p.name,'clean'] and len(raw)==3,'cleanup')
    proof['clean_utc']=raw[2]
    proof['tcp']={}
    ports={}
    for role in ('target','client','witness'):
        rows=[]
        for raw in (p/(role+'.log')).read_bytes().splitlines():
            row=audit.load(raw)
            if 'p' in row:
                row['p']=ports.setdefault(row['p'],len(ports)+1)
            rows.append(row)
        proof['tcp'][role]=rows
    f=directory/(p.name+'.json')
    data=json.dumps(proof,sort_keys=True,separators=(',',':'))+'\n'
    if f.exists():
        need(f.read_text()==data,'existing export changed')
    else:
        f.write_bytes(data.encode())
    import replay
    again=replay.verify(f)[1]
    need(again==report,'divergent export')

if __name__=='__main__':
    dest=Path(__file__).resolve().parent/'evidence'
    dest.mkdir(exist_ok=True)
    for name in sys.argv[1:]:
        export(Path(name),dest)
