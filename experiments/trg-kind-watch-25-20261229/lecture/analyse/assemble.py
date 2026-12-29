"""Reconcile immutable non-network observations with the initially empty P2 slots."""
from pathlib import Path
import csv,collections,json,statistics,random,html
from gate import expect,sha,read,rows,PINS,TERMINAL,valid,SHA24
from collections import Counter
def table(path,items,header=None):
    with path.open('x')as file:
        w=csv.DictWriter(file,fieldnames=header or list(items[0]),lineterminator='\n')
        w.writeheader();w.writerows(items)
def ms(n):return f'{float(n)/1e6:.6f}'.replace('.',',')
def sec(n):return f'{float(n)/1e9:.3f}'.replace('.',',')
def write(f,d):f.write_text(json.dumps(d,ensure_ascii=False,indent=2)+'\n')
def reconcile(root,ref,out):
    out.mkdir()
    d=root/'export/acquisition';s=d/'synthese';q=read(s/'summary.json')
    old=read(ref/'bilan/completion.json')
    expect((old['historical'],old['added_p2'],old['extras'],old['qualifications'],old['pending'])==(380,0,39,14,0),'référence')
    history=rows(ref/'bilan/coverage.csv')
    plan=read(root/'phase/acquisition/protocol.yaml')['p2']
    expect(len(history)==420 and len(set(t['id']for t in history))==420 and
           Counter(r['serie']for r in history if r['issue'] in TERMINAL)==Counter(p1=10,p3=160,p4=90,p5=120),'unités antérieures')
    attempts=rows(s/'attempts.csv');j=read(d/'journal.json')
    terminal=[r for r in attempts if r['status'] in TERMINAL]
    main={int(r['trial']):r for r in terminal if r['stage']=='main'}
    pilots={int(r['trial']):r for r in terminal if r['stage']=='pilot'}
    qualified=sum(1 for i,r in pilots.items() if r['status']=='ok' and r['p2']==('CONTROL_OK'if i==4 else 'POLICY_BLOCK_OBSERVED'))
    expect(len(main)+len(pilots)==len(terminal) and (qualified==2)==q['available'] and len(main)==q['main']['completed']
           and (not main or q['available']) and list(main)==list(range(1,1+len(main))),'ordre')
    p2=[r for r in history if r['serie']=='p2']
    for slot,r in zip(plan,p2,strict=True):
        n=slot['trial'];u=main.get(n,{})
        expect(r['issue']=='unrun' and not r['tentative'] and r['protocole']==SHA24 and slot['id']==r['id'] and
            slot['arm']==r['bras'] and slot['placement']==r['placement'] and slot['block']==int(r['bloc']),'créneau')
        if u:expect(u['arm']==slot['arm'] and u['placement']==slot['placement'] and u['version']=='2.5-kind','bras')
        r.update(phase='acquisition',version='2.5-kind',protocole=PINS['acquisition'],issue=u.get('status','unrun'),
                tentative=u.get('id',''))
    missing=[r for r in history if r['issue']=='unrun']
    expect(len(missing)==40-len(main),'lacunes')
    table(out/'coverage.csv',history)
    table(out/'missing.csv',missing,list(history[0]))
    reg={r['id']:r for r in j['attempts']}
    headers=list((attempts or rows(root/'export/instrument/synthese/attempts.csv'))[0])+['attempt_sha256','protocol']
    table(out/'attempts.csv',[dict(r,attempt_sha256=reg[r['id']]['attempt_sha256'],protocol=reg[r['id']]['protocol'])for r in attempts],headers)
    watch=rows(d/'veilles.csv')
    expect(len(watch)==8*len(terminal) and Counter(r['id']for r in watch)==Counter({r['id']:8 for r in terminal}),'couverture des huit')
    strata=[r for r in rows(s/'strata.csv') if r['stage']=='main']
    expect({(r['placement'],r['arm']):int(r['planned'])for r in strata}==
           { (p,a):(15 if a=='quarantine'else 5)for a in ('quarantine','control')for p in ('intra','inter')},'effectifs par bras')
    table(out/'bras.csv',strata)
    acquired=len(main)==40 and qualified==2 and j['pending']==0 and not missing
    closure=(root/'checks/closure-p2.json').is_file()
    if closure:
        c=read(root/'checks/closure-p2.json')
        expect(acquired and all(c[k] is True for k in ('control_uid_match','kind_removed','backup_verified','credential_file_remaining_is_false')) and
            c['remaining_assessments']==c['campaign_namespaces']==0 and c['volumes_remaining']==[]
            and c['journal']==j['digest'] and c['protocol']==PINS['acquisition'] and c['backup_files']>0 and valid(c['backup_manifest_sha256']),'fermeture')
    summary=dict(historical=380,added_p2=len(main),global_documented=380+len(main),expected=420,extras=39,qualifications=14+qualified,
        pilots_qualified=qualified,pending=j['pending'],missing=[i['id']for i in missing],
        main_statuses=dict(Counter(r['status']for r in main.values())),main_outcomes=dict(Counter(r['p2']for r in main.values())),
        invalid=sum(r['status']=='invalid'for r in attempts),retry=sum(bool(r['retry_of'])for r in attempts),
        streams=len(watch),min_margin_ns=min(int(r['margin_ns'])for r in watch),acquisition_complete=acquired,
        closure_verified=closure,complete=acquired and closure)
    write(out/'completion.json',summary)
    return summary
