"""Read the three identities, signature receipts, case chronology and the sealed local diagnostic.
Deliberately no operation on a cluster. No remote signatures are recomputed offline.
"""
import base64,hashlib,json,sys
from pathlib import Path
src=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(src/'deploy'))
from preflight import need,clock
def read(name):return json.loads((src/name).read_bytes())
def sha(b):return hashlib.sha256(b).hexdigest()
def audit():
    before=read('checks/build-inputs.json')
    registry=read('checks/acr.json')
    images=registry['images']
    need(not registry['admin']and not registry['anonymous']and set(images)==set(before)=={'control','agent','bench'},'registry')
    for role,img in images.items():
        need(img['role']==role and img['run']['status']=='Succeeded' and img['inputs']==before[role]['files']and img['manifest_verified']and img['arch']=='amd64','assembly')
        need(len(img['layers'])>=1 and img['digest'].startswith('sha256:')and len(img['digest'])==71,'descriptor')
    need(len({x['digest']for x in images.values()})==3 and len({x['run']['runId']for x in images.values()})==3,'duplicate')
    need(all(sha((src/Path(*Path(k).parts[2:])).read_bytes())==v for k,v in images['bench']['inputs'].items()),'bench byte drift')
    after=read('checks/post-signature.json')
    t0=read('control/envtest.json')['result']['withdrawal_utc_ns']
    for v in ('v1.12.0','v1.12.1'):
        a=read(f'provenance/{v}.json')
        b=after[v]
        need(all(a[k]==b[k]for k in ('cosign','index','manifest'))and b['reverified_utc_ns']>t0[1],'signature receipt')
        need(a['cosign']['code']==0 and a['cosign']['rekor_bundle']and a['all_layers_checked']and not a['runtimeID'],'trust boundary')
    coupled=read('bridge/control.json')
    for v,z in read('checks/after-bridge.json').items():
        a=read(f'provenance/{v}.json')
        need(all(z[k]==a[k]for k in ('cosign','index','manifest','config')),'signature')
        need(z['before_utc_ns']<coupled['t0']['utc_lo']<coupled['full']['utc_hi']<z['after_utc_ns'],'order')
    span=clock(list(map(json.loads,(src/'checks/local/clock.jsonl').read_text().splitlines())))
    need(span==read('checks/local/time.json')['span_ns'],'offset')
    need(read('checks/azure-cleanup.json')['group_exists']is False,'group')
    clean=read('checks/protection.json')
    need(clean['equal']and clean['pre']['total']==clean['post']['total']==8206 and
         all(not x['changed']and not x['unavailable']and x['git_matches']for x in [clean['pre'],clean['post']]),'protected')
    print('Receipts consistent. Signed indices 2, ACR builds 3, local diagnostic offset span',span,'ns.')
if __name__=='__main__':audit()
