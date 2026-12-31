"""Check private scope and negative link lookups, without exporting raw identities."""
from pathlib import Path
import sys
import hashlib
import json
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay
from check_tcp import need,unique

def read(p):
    return json.loads(p.read_bytes(),object_pairs_hook=unique)

def check(root,inventory):
    proof_dir=HERE/'proof'
    inv=read(inventory)
    used=set()
    out=[]
    need(len(set(inv['nodes']))==len(set(inv['boots']))==2,'node identity')
    for f in sorted(proof_dir.glob('*.json.gz')):
        proof=replay.read(f)
        run=proof['run']
        p=root/run
        i='ab'.index(run.split('-')[-1][0])
        ctx=read(p/'context.json')
        need(ctx['cluster']==inv['cluster_uid'] and ctx['boot']==inv['boots'][i] and ctx['node']==inv['nodes'][i],
             'boot changed')
        need(hashlib.sha256((p/'log.tar').read_bytes()).hexdigest()==proof['raw_sha256'],'tar hash')
        for k in ('target','client','witness','agent','inspect','controller'):
            rec=read(p/(k+'.json'))
            uid=rec['uid']
            cid=rec['containers'][0]['containerID']
            need(uid not in used and cid not in used and rec['node']==ctx['node'],'reused or misplaced Pod')
            used.update([uid,cid])
        need(ctx['journal'] not in used and ctx['run']==run,'journal reuse')
        used.add(ctx['journal'])
        events=[json.loads(line) for line in (p/'agent.log').read_bytes().splitlines() if line.startswith(b'{')]
        observations=[]
        for j,o in enumerate(events):
            if o.get('k')!='close':
                continue
            if o['absent']:
                observations.append('ENOENT')
            elif events[j-1].get('k')=='lookup_error' and events[j-1].get('error')==f"get link fd from ID {o['link']}: operation not permitted":
                observations.append('EPERM')
            else:
                observations.append('UNDETERMINED')
        need(len(observations)==2,'close count')
        clean=p/'closed.txt'
        fields=clean.read_text().split() if clean.exists() else None
        need(not fields or fields[:2]==[run,'clean'],'scope receipt')
        objects=[x for fn in ('trg31-controls.json','trg31-system.json','channel.json')
                 if (p/fn).exists() for x in read(p/fn)]
        need(len({x['uid'] for x in objects})==len(objects),'resource inventory')
        out.append(dict(run=run,worker='AB'[i],same_boot=True,unique_pods=6,
                   ingress_by_id=observations[0],egress_by_id=observations[1],
                   temporary_objects=len(objects),absence_confirmed_utc=fields[2] if fields else None,
                   archive_sha256=proof['raw_sha256']))
    return out

if __name__=='__main__':
    rows=check(Path(sys.argv[1]),Path(sys.argv[2]))
    need(all(r['absence_confirmed_utc'] for r in rows) or '--audit-only' in sys.argv,'unconfirmed cleanup')
    if '--audit-only' not in sys.argv:
        (HERE/'scope.csv').write_bytes(replay.table(rows).encode())
    print('runs',len(rows),'distinct pods',6*len(rows),'objects in scope',sum(r['temporary_objects'] for r in rows),
          'confirmed clean',sum(r['absence_confirmed_utc'] is not None for r in rows),
          'direct lookup refused',sum(r[k]=='EPERM' for r in rows for k in ('ingress_by_id','egress_by_id')))
