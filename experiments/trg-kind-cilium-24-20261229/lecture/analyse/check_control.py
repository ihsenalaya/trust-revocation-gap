from pathlib import Path
import copy,sys,json,hashlib,os
from src import lab,runner,p2_replay as offline,binding24 as bind,p2_evidence as ev
def must(x):
    if not x:raise ValueError('control failed')
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def checks(directory):
    data=json.loads((directory/'p2.json').read_bytes())
    meta=data['meta'];initial=offline.inspect(meta,data['before']);ids=initial['identities'];ns=meta['namespace']
    [policy]=data['after']['policies']['items']
    samples=offline.records(directory/'cilium.jsonl')
    rows=offline.records(directory/'client.jsonl')
    parsed=[];evs=[];records=[]
    def real(s):return bind.realization(s,policy,ids,ns)
    for i,s in enumerate(samples):
        try:
            k=real(s)
            parsed.append((s['start_ns'],s['end_ns'],k,ev.hashed(s)))
            valid=True
        except (ValueError,TypeError,KeyError,AttributeError,IndexError):
            parsed.append(None);valid=False
        evs.extend(s.get('flows',[]))
        records.append(dict(index=i,valid=valid,entries=len(json.loads(s['repository']['policy']) or []),state=s['endpoint'][0]['status']['state']))
    def result(label,passed,kind):
        must(passed);actions.append(dict(case=label,pass_check=True,source=kind))
    actions=[]
    a=next(i for i,t in enumerate(parsed) if t and i+1<len(parsed) and parsed[i+1] and t[2]==parsed[i+1][2])
    s=samples[a]
    result('liaison_sans_nom',not set(s['endpoint'][0]['status']['external-identifiers'])&{'k8s-pod-name','pod-name'},'live')
    result('deux_sens_uniques',records[a]['entries']==2,'live')
    result('avant_creation_refus',any(not ok and o['end_ns']<data['t0'][0] and not rec['entries']for ok,o,rec in zip(parsed,samples,records)),'live')
    result('apres_retrait_refus',any(not ok and o['start_ns']>data['deletion']['end_ns'] and not rec['entries']for ok,o,rec in zip(parsed,samples,records)),'live')
    def blocked(label,func,kind='mutation_offline'):
        try:func()
        except (ValueError,IndexError,TypeError,KeyError,AttributeError):
            result(label,True,kind);return
        raise ValueError('accepted '+label)
    blocked('client_comme_cible',lambda:real(dict(s,cep=s['client_cep'])),'cross_real_observations')
    blocked('pod_hors_cohorte',lambda:real(dict(s,pod=s['client_pod'])),'cross_real_observations')
    alt=copy.deepcopy(s)
    for label,route,val in (
       ('owner_absent',['cep','metadata','ownerReferences'],[]),
       ('meme_nom_uid_remplace',['pod','metadata','uid'],'wrong'),
       ('ip_reutilisee',['cep','metadata','ownerReferences',0,'uid'],'wrong'),
       ('identite_partagee_id_local',['endpoint',0,'id'],987654),
       ('attachement_reutilise',['endpoint',0,'status','external-identifiers','cni-attachment-id'],'new'),
       ('revision_non_realisee',['repository','revision'],99999),
       ('hote_different',['pod','spec','nodeName'],'new'),
       ('endpoint_en_transition',['endpoint',0,'status','state'],'waiting-for-identity'),
       ('politique_recreee',['policy_list','items',0,'metadata','uid'],'new'),
       ('origine_concurrente',['policy_list','items'],[policy,dict(policy,metadata=dict(policy['metadata'],uid='other'))])):
        q=copy.deepcopy(s);obj=q
        for k in route[:-1]:obj=obj[k]
        obj[route[-1]]=val
        blocked(label,lambda:real(q))
    rules=json.loads(alt['repository']['policy'])
    for item in rules[1]['Labels']:
        if item['key'].endswith('.uid'):item['value']='new'
    alt['repository']['policy']=json.dumps(rules)
    blocked('uid_distinct_regle_interne',lambda:real(alt))
    flow=next(f['flow']for f in evs if f['flow']['verdict']=='DROPPED' and
        parsed[a][1]+bind.SLACK<ev.utc(f['flow']['time'])<parsed[a+1][0]-bind.SLACK)
    t=ev.utc(flow['time'])
    result('paquet_attribue',bool(bind.bracket(t,flow,parsed)),'live')
    blocked('hors_intervalle',lambda:bind.bracket(t,flow,parsed[a+1:]),'cross_real_observations')
    altered=copy.deepcopy(rows)
    altered[0]['start_utc_ns']+=10**9
    blocked('horloge_invalide',lambda:offline.clocks(altered,meta))
    parts=offline.records(directory/'watch-ceps.jsonl')
    parts[0]['rc']=1
    blocked('watch_interrompu',lambda:bind.continuity(directory,data,initial,parts))
    return dict(observations=records,checks=actions)
if __name__=='__main__':
    lease=lab.activate();lab.verify_inputs()
    start=sha(lab.J)
    done,pending=runner.validate(runner.journal())
    must(len(done)==1 and not pending)
    rec=done['pilot','p2-plan-01']
    obj=runner.replay(rec)
    must(obj['status']=='ok' and obj['p2']=='POLICY_BLOCK_OBSERVED')
    must(len(set(obj['report']['attribution']['verdicts']))==5)
    results=checks(lab.ROOT/'pilots'/rec['attempt'])
    must(not any(obj['report']['control_errors'].values()) and len(obj['report']['recovery'])==4 and all(obj['report']['recovery'].values()))
    results.update(journal=start,protocol=sha(lab.ROOT/'protocol.yaml'),flow_controls=3,recovered=4,distinct_verdicts=5)
    must(sha(lab.J)==start)
    with Path(sys.argv[1]).open('x')as f:json.dump(results,f,indent=2)
    print(len(results['checks']),'observer controls')

