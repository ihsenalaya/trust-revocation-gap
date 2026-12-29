"""Vérification privée, en lecture seule, du pilote arrêté avant t0. Exécuter depuis continuation."""
import base64,csv,hashlib,sys,json,os
from pathlib import Path
from contextlib import ExitStack
import fcntl
def must(value):
    if not value:raise ValueError('Preuve du pilote antérieur incohérente')
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run():
    labroot=Path.cwd()
    sys.path.insert(0,str(labroot))
    from src import lab,p2_replay as offline,p5_source
    with ExitStack()as stack:
        for name in ['session.lock','lock']:
            f=stack.enter_context((labroot/'tmp'/name).open('rb'))
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        lab.verify_inputs()
        h=digest(lab.J)
        registry=offline.records(lab.J)
        picked=[e for e in registry if e.get('lane')=='p2' and e.get('stage')=='pilot' and e.get('trial')=='p2-plan-01']
        [s]=[e for e in picked if e['tag']=='start'and e['retry_of'] is None]
        [end]=[e for e in picked if e['tag']=='end'and e['attempt']==s['attempt']]
        must(end['status']=='invalid')
        folder=labroot/'pilots'/s['attempt']
        must(folder.resolve()==folder and folder.parent==labroot/'pilots')
        [cp]=offline.records(folder/'checkpoints.jsonl')
        must(cp['stage']=='initial')
        meta=cp['data']['meta']
        must(meta['pilot'] is True and meta['attempt']==s['attempt'] and meta['trial']==s['plan'])
        before=cp['data']['before']
        scope=offline.inspect(meta,before)
        must(scope['policy_uid'] is None and set(scope['identities'])==set(offline.ROLES)|{'deployment_uid','rs_uid','ata_uid'})
        key=base64.b64encode((folder/'source/public.raw').read_bytes()).decode()
        must(key==meta['key'])
        [issued]=offline.records(folder/'source/evidence_log.jsonl')
        must(p5_source.source.verify_statement(issued) and issued['signing_key_b64']==key)
        journal=offline.records(folder/'source/access.jsonl')
        must(len(journal)>0)
        ref=offline.prepare(meta)['target_ref']
        for row in journal:
            must(row['route']=='get' and row['subject']==ref and row['status']=='OK' and row['campaign']==lab.C and row['attempt']==s['attempt'])
            must(row['record']['signing_key_b64']==key and p5_source.source.verify_statement(row['record']))
            link=offline.link(before['ata']['items'][0],[row],key,'before')
            must(link['payload_sha256']==issued['payload_sha256'] and link['version']==1)
        probes=[x for role in offline.ROLES for x in offline.records(folder/(role+'.jsonl'))]
        times=[e['start_utc_ns']-e['start_mono_ns'] for e in probes]+[meta['epoch']['utc_ns']-meta['epoch']['mono_ns']]
        try: offline.clocks(probes,meta)
        except ValueError as exc:
            must(str(exc)=='unverified clock continuity' and max(times)-min(times)>5000000)
        else: raise ValueError('Arrêt privé non reproduit')
        must(h==digest(lab.J))
        return dict(journal=h,attempt=s['attempt'],stage=s['stage'],trial=s['trial'],outcome=end['status'],
                    emission_verified=True,verified_gets=len(journal),triggered=False,identities_oci=3,preexisting_rule=False,clock_span_ns=max(times)-min(times),rejected_by_clocks=True)
if __name__=='__main__':print(json.dumps(run(),ensure_ascii=False,indent=2))
