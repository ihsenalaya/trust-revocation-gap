"""Projection des vérifications de bail, entrée exclusive du lecteur privé v2."""
import csv
import io
import sys
import json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from audit import ORDER, HEX
dest = Path(__file__).with_name('baux.csv')
fields = ('unit','size','workers','pre_snapshot_applied_unexpired_at_barrier','valid_at_barrier',
          'min_margin_ns','min_commit_margin_ns','refresh_ns','pause_ns','preparation_api_calls',
          'preparation_cpu_seconds','preparation_io_limit','raw_sha256','result_sha256')
def require(test):
    if not test: raise ValueError('incohérence de bail ou de filiation')
def main():
    report,=json.load(sys.stdin)
    require(report['scientific_replay'] is True and report['cleanup_reported'] is True and report['verified_backup'] is True)
    rank=report['rank']
    require(3<=rank<=32 and report['unit']==f'p3-{1+(rank-1)//16:02d}-{ORDER[rank-1]}')
    require(report['size']==report['valid_at_barrier']==report['pre_snapshot_applied_unexpired_at_barrier'])
    require(report['min_margin_ns']>505000000 and report['min_commit_margin_ns']>0)
    require(all(HEX.fullmatch(report[f]) for f in fields[-2:]))
    with dest.open() if dest.exists() else io.StringIO('') as f:
        rows=list(csv.DictReader(f))
    require(len(rows)==len(set(r['unit'] for r in rows)))
    row={k:str(report[k]) for k in fields}
    pred=rows[rank-4] if rank>3 else None
    if pred:require(report['previous_sha256']==pred['result_sha256'])
    else:require(report['transition']['previous_sha256']==report['previous_sha256'])
    if len(rows)>=rank-2:
        require(rows[rank-3]==row)
        return
    require(rank==3+len(rows))
    out=io.StringIO()
    w=csv.DictWriter(out,fieldnames=fields,lineterminator='\n')
    w.writeheader()
    w.writerows(rows+[row])
    dest.write_bytes(out.getvalue().encode('utf-8'))
if __name__=='__main__':
    main()
