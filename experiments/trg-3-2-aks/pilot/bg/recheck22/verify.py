"""Relecture publique des cinq flux. BG31 pointe vers la livraison 07da02f."""
import csv
import hashlib
import io
import json
from pathlib import Path
import sys

home = Path(__file__).resolve().parent
sys.path.insert(0, str(home.parent / 'netguard'))
from guard import warm, audit, p

def read(name):
    return json.loads((home / name).read_bytes(), object_pairs_hook=audit.objpairs)

def csv_data(d):
    buf = io.StringIO(newline='')
    out = csv.writer(buf, lineterminator='\n')
    out.writerow(['role','cycle','seq','destination','port','expected','observed','elapsed_ns'])
    for role in warm.CLIENTS:
        log = d[role]
        p.need(log[0]['wait_ns'] == warm.WAIT_NS and
               log[1]['start'] - log[0]['mono'] >= warm.WAIT_NS, 'warmup')
        p.need(log[-1]['violations'] == log[-1]['unknown'] == 0, 'summary')
        for previous, v in zip(log, log[1:-1]):
            p.need(v['start'] >= previous['mono'], 'overlap')
            out.writerow([role,v['cycle'],v['seq'],v['dest'],v['port'],
                          'echo' if v['allow'] else 'timeout',v['observed'],v['end']-v['start']])
    return buf.getvalue()

def replay():
    raw, receipt = read('streams.json'), read('control.json')
    p.need(set(raw)==set(audit.ROLES), 'roles')
    public = audit.verify(warm.BASE, raw)
    for k in ('control','counts','log_sha256','failures','errors','historical_approved'):
        p.need(public[k] == receipt[k], 'divergence '+k)
    p.need(public['control']=='PASS' and not public['historical_approved'], 'scope')
    p.need((home/'samples.csv').read_bytes().replace(b'\r\n',b'\n') == csv_data(raw).encode(), 'csv')
    for line in (home/'SHA256SUMS').read_text().splitlines():
        digest, filename = line.split('  ')
        p.need(Path(filename).name == filename, 'path')
        p.need(hashlib.sha256((home/filename).read_bytes().replace(b'\r\n',b'\n')).hexdigest()==digest, filename)
    print(json.dumps({'control':public['control'], 'samples':public['counts'],
                      'pilots':'NOT_RUN','scope':'TCP only'},sort_keys=True))

if __name__ == '__main__':
    replay()
