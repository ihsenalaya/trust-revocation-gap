"""Descriptive cross-series counts. No pooling frames as independent trials."""
import csv
from pathlib import Path
from statistics import median
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay35 as series35
import replay34 as series34
from check_tcp import need

def read(path):
    with path.open() as f:
        return list(csv.DictReader(f))

def describe():
    groups = []
    for mode in ('serial','parallel','guard'):
        folder=HERE if mode=='guard' else HERE.parent/'revoke34'
        rows=[r for r in read(folder/'integrated.csv') if r.get('variant','guard')==mode]
        need(len(rows)==(2 if mode=='guard' else 4),'denominator')
        flows=[]
        for row in rows:
            proof=series35.replay.read(folder/'proof'/(row['run']+'.json.gz'))
            # Only guard runs provide a guard timestamp. Aggregate departures
            # after T0 and the actual cut separately for every version.
            if mode!='guard':
                proof=dict(proof,guard=proof['activation'])
            flows.extend(series35.flow_counts(proof))
        def med(key):
            return round(median(float(r[key]) for r in rows),6)
        result=dict(variant=mode,runs=len(rows),T2_final_median_ms=med('T2_hi_ms'),
                    guard_median_ms=med('guard_hi_ms') if mode=='guard' else None,
                    cut='guard' if mode=='guard' else 'T2')
        for aux,label in ((False,'primary'),(True,'aux')):
            selected=[x for x in flows if x['auxiliary']==aux and x['target']]
            for field in ('T0','T0_strict','guard','guard_strict'):
                for measure in ('n','rx','ok'):
                    name=field.replace('guard','cut')
                    result[f'{label}_{name}_{measure}']=sum(x[f'{field}_{measure}'] for x in selected)
            prefix='fast_' if aux else ''
            for k in ('witness_n','witness_ok'):
                result[label+'_'+k]=sum(int(row[prefix+k]) for row in rows)
        groups.append(result)
    return groups

if __name__=='__main__':
    series34.main(False)
    series35.main(False)
    path=HERE/'comparison.csv'
    raw=series35.replay.table(describe()).encode()
    if sys.argv[1:]==['--generate']:
        path.write_bytes(raw)
    need(path.read_bytes()==raw,'comparison')
    print('comparison.csv 3')
