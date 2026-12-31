"""Private validation of the signed temporary denial and two regular reports."""
from pathlib import Path
import sys
import types
import csv
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay36
import audit, replay, export, check_scope
from audit import only, b64, need, load

def extra(p):
    r, row = audit.audit(p)
    need(p.name[:-1]+'a' in slots and r['family']=='integrated','scope')
    logs = [load(x) for x in (p/'agent.log').read_bytes().splitlines() if x.startswith(b'{')]
    event = only(logs,'guard35')
    key = Ed25519PublicKey.from_public_bytes(b64(only(logs,'report_key')['public']))
    payload = b64(event['body'])
    key.verify(b64(event['sig']),b'TRG32/guard35/v1|'+payload)
    g = load(payload)
    auth, final = [x for x in logs if x.get('k')=='activation']
    link = next(x for x in logs if x.get('k')=='attach')
    need(g['run']==event['run']==r['run'] and g['scope']==only(logs,'plan')['scope']
         and g['old_g']==auth['g'] and g['g']==final['g'] and g['record_sha256']==final['record_sha256']
         and g['grant']==g['pending']==0 and g['lo']<=g['hi']<=g['ns']<=event['ns']<=final['lo']
         and g['pod']==load((p/'target.json').read_bytes())['uid']
         and g['parent']==link['parent'] and g['child']==link['child']
         and auth['boot_ns']<g['boot_ns']<final['boot_ns']<auth['deadline']==g['deadline'],
         'signed guard scope, time, grant or generation')
    fields=['run','lo','hi','ns','old_g','g','record_sha256','grant','pending','before','after']
    r['guard']={k:g[k] for k in fields}
    r['guard']['signed_verified']=True
    if p.name.endswith('b'):
        r['retry_of']=p.name[:-1]+'a'
    pos=replay36.slot(r,slots)
    if 'lookups' in g or 'journal' in g:
        r['guard'].update(lookups=g['lookups'],journal=g['journal'])
    elif r['closed_early']:
        failed=next(x for x in logs if x.get('k')=='unavailable')
        need(failed['hi']==g['hi'] and failed['gets'][0]['step']=='journal','retry guard')
        r['guard']['journal']=failed['gets'][0]
    replay36.guard_fields(r)
    replay36.lookups(r,pos['variant'])
    return r,row

if __name__=='__main__':
    with (HERE/'order.csv').open() as f:
        slots=replay36.plan(list(csv.DictReader(f)))
    if sys.argv[1]=='--cleanup':
        check_scope.HERE=HERE
        rows=check_scope.check(Path(sys.argv[2]),Path(sys.argv[3]))
        need(len(rows)>0 and all(r['absence_confirmed_utc'] for r in rows),'missing cleanup')
        (HERE/'scope.csv').write_bytes(replay.table(rows).encode())
        print('runs',len(rows),'unique pods',6*len(rows),'objects',sum(r['temporary_objects'] for r in rows))
    else:
        export.HERE=HERE
        export.audit=types.SimpleNamespace(audit=extra,compact=audit.compact)
        for folder in sys.argv[1:]:
            p=Path(folder)
            audit.IMAGE=slots[p.name[:-1]+'a']['image']
            export.public(p)
            r=replay.read(HERE/'proof'/(p.name+'.json.gz'))
            print('guard_ms',replay36.guard_fields(r)['guard_hi_ms'])
            effects=replay36.guard_effects(r)[0]
            print('early_error',r['closed_early'],'signed_gets',len(r['guard'].get('lookups',[])))
            print({k:effects[k] for k in ('post_T0_ok','fast_post_T0_strict_ok','post_guard_strict_rx','fast_post_guard_strict_rx','guard_fast_stable_start_ms')})
