"""Verify raw archives with the parent verifier, then replay each public trace."""
from pathlib import Path
import csv
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay34 as analysis
from check_tcp import need
import audit, export, check_scope, replay

def export_one(p, slots):
    # The digest is selected by the preassigned position, never by the live Pod.
    source = p.name[:-1]+'a'
    row = slots[source]
    audit.IMAGE = row['image']
    export.HERE = HERE
    if source != p.name:
        raise ValueError('review incident before exporting a retry')
    export.public(p)
    proof = replay.read(HERE/'proof'/(p.name+'.json.gz'))
    analysis.slot(proof,slots)
    timing,_ = analysis.timing(proof,row['variant'])
    replay.attachments(proof)
    print(row['variant'],timing)

if __name__ == '__main__':
    with (HERE/'order.csv').open() as f:
        slots = analysis.plan(list(csv.DictReader(f)))
    if sys.argv[1]=='--cleanup':
        check_scope.HERE = HERE
        rows=check_scope.check(Path(sys.argv[2]),Path(sys.argv[3]))
        need(len(rows)>0 and all(r['absence_confirmed_utc'] for r in rows),'missing cleanup')
        (HERE/'scope.csv').write_bytes(replay.table(rows).encode())
        print('runs',len(rows),'unique pods',6*len(rows),'objects',sum(r['temporary_objects'] for r in rows))
    else:
        for folder in sys.argv[1:]:
            export_one(Path(folder),slots)
