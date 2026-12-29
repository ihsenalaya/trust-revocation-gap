"""Exporter les contrôles du point de terminaison sans diffuser les données d’accès.
Lecture de la sauvegarde privée vérifiée de D6 uniquement. Aucun appel réseau.
"""
import csv,hashlib,json,sys
from pathlib import Path
def require(x):
    if not x:raise ValueError("Instantané, horodatage ou association incohérente")
def run(root,archive,export,out):
    sys.path.insert(0,str(root/'continuation'))
    from src import p2_evidence as ev, p2_replay as offline
    man=archive/'SHA256SUMS'
    table={k[66:]:k[:64] for k in man.read_text().splitlines()}
    def proof(rel):
        p=archive/rel
        require(p.resolve()==p and hashlib.sha256(p.read_bytes()).hexdigest()==table[str(rel)])
        return p
    st,own,end,clean,ack=offline.records(proof('logs/attempts.jsonl'))[-5:]
    require(st['stage']=='pilot' and st['trial']=='p2-plan-01' and st['attempt']==ack['attempt']==end['attempt']
            and clean['uid']==own['uid'] and ack['tag']=='replayed' and st['retry_of'] is not None)
    a=offline.records(export/'attempts.jsonl')[-1]
    require(a['stage']=='pilot' and a['trial']==1 and a['private']['status']==end['status'])
    f=Path('pilots')/st['attempt']
    raw=json.loads(proof(f/'p2.json').read_bytes())
    meta=raw['meta']
    require(st['attempt']==meta['attempt'])
    target=offline.inspect(meta,raw['before'])['identities']['target']
    policy,=raw['after']['policies']['items']
    rows=[]
    for i,(s,pub) in enumerate(zip(offline.records(proof(f/'cilium.jsonl')),a['samples'],strict=True)):
        start,stop=(s[k]-meta['epoch']['utc_ns'] for k in ('start_ns','end_ns'))
        require((start,stop)==(pub['start_ns'],pub['end_ns']))
        rules=s['repository']['policy']
        if isinstance(rules,str):rules=json.loads(rules)
        ep=s['endpoint']
        if isinstance(ep,list):ep,=ep
        state=ep['status']
        ids=state['external-identifiers']
        require(set(ids)=={'cni-attachment-id'})
        cep=s['cep']['status']
        try:ev.independent(s,policy,target)
        except (ValueError,TypeError,KeyError,AttributeError,IndexError):verified=False
        else:verified=True
        rows.append(dict(index=i,rules=len(rules),matching_rules=sum(ev.same_rule(r,policy['metadata'])for r in rules),
            endpoint_pod_field=int(bool(ids.get('k8s-pod-name') or ids.get('pod-name'))),
            endpoint_ready=int(state['state']=='ready'),cep_id_matches=int(int(cep['id'])==int(ep['id'])),
            ip_matches=int(any(a['ipv4']==target['ip']for a in state['networking']['addressing'])),
            identity_matches=int(int(state['identity']['id'])==int(cep['identity']['id'])),
            both_enabled=int(state['policy']['realized']['policy-enabled']=='both'),verified=int(verified),
            id=a['id'],start_ns=start,end_ns=stop))
    require(rows and sum(r['verified']for r in rows)==len(a['realizations']))
    with out.open('x')as file:
        w=csv.DictWriter(file,fieldnames=rows[0],lineterminator='\n');w.writeheader();w.writerows(rows)
if __name__=='__main__':run(*[Path(x).resolve() for x in sys.argv[1:]])
