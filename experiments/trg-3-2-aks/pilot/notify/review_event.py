"""Offline H05-event only. No cluster client. Emits no identity or raw evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import types

HERE=Path(__file__).resolve().parent
LOCK='479ca2d95ef39045176db5e56fa523f9eb563215155e1e5127e6fdb5a9dbc561'
HTTP05='852b1557f175791cad162e9bdae027ac087b522593999ea3a1e5d439f12e7c62'
CAMPAIGN='contrast-h05-event'
CASES=(('nv32h-01-1','ebpf'),('nv32h-01-2','no-filter'),('nv32h-01-1','ebpf-networkpolicy'))
S=10**9
EPS=5_000_000
sha=lambda b:hashlib.sha256(b).hexdigest()

def need(value,key):
    if not value:
        raise ValueError(key)

def locked(path,expected):
    need(path.is_file() and not path.is_symlink() and path.resolve()==path.absolute(),'file')
    raw=path.read_bytes()
    need(sha(raw)==expected,'pin')
    return raw

def edition(root):
    # No edition module is imported until the complete local tree has been checked.
    old=json.loads(locked(HERE.parent/'selective/HTTP05.lock.json',HTTP05))
    now=json.loads(locked(root/'notify.lock.json',LOCK))
    need(now['base']==HTTP05 and now['study']=='HTTP05-notify' and len(set(now['images']))==3,'edition')
    pinned=now['files']
    actual={x.relative_to(root).as_posix() for t in ('edition','trg-3-1-ebpf-enforcement') for x in
            (root/t).rglob('*') if x.is_file() or x.is_symlink()}
    need(actual==set(pinned),'inventory')
    for name,pin in pinned.items():
        locked(root/name,pin)
    need({k for k in pinned if old['files'].get(k)!=pinned[k]}==
         {'edition/neuvector/live/arm.py','edition/neuvector/live/read_live.py',
          'edition/pilot/contribution/render.py','edition/pilot/contribution/combined/build.py',
          'edition/pilot/contribution/handoff.py','edition/pilot/contribution/relay.py'}
         and set(old['files'])<=actual,'edition_scope')
    return now['images'],old['pins']

def bind(root):
    """Resolve the opt-in renderer explicitly; live/relay.py is an unrelated Unix service."""
    images,pins=edition(root)
    path=root/'edition/pilot/contribution/relay.py'
    if 'relay' not in sys.modules:
        module=types.ModuleType('relay')
        module.__file__=str(path)
        exec(compile(path.read_bytes(),str(path),'exec'),module.__dict__)
        sys.modules['relay']=module
    need(Path(sys.modules['relay'].__file__).resolve()==path,'shadowed_handoff')
    return images,pins

def load(root,aks,observer):
    images,pins=bind(root)
    sys.path[:0]=[str(root/'edition/pilot/contribution/combined'),str(HERE)]
    import review_combined as K
    import timing
    for m in (K,K.C,K.V,K.B,K.L,K.A,K.R):
        need(root/'edition' in Path(m.__file__).resolve().parents,'shadowed_reader')
    need(Path(timing.__file__).resolve()==HERE/'timing.py' and K.EPS==EPS==timing.EPS,'timing')
    need(images==[K.L.SIGNER,K.L.CONTROL,K.C.IMAGE] and pins['elf']==K.V.ELF and
         pins['http']==K.L.IMAGE==K.B.HTTP,'image')
    if aks is not None:K.R.reader(aks)
    scripts=[]
    for run,treatment in CASES:
        combo=treatment==K.C.TREATMENT
        files=(K.C if combo else K.B).render(run,['aks-test-a','aks-test-b'],'test.azurecr.io',
                                             CAMPAIGN+('-c' if combo else ''),observer)
        s=files['run.sh']
        doc=K.decode(files['case.json'])
        check_case(doc,(run,treatment),observer)
        need(doc['contrast']['script_sha256']==sha(s) and
             all(s.count(k)==1 for k in (b'deliver REVOKED direct',b'deliver TRUSTED direct',
                                         b'else ["trg31-anchor","trg31-decision"] end')) and
             doc['reader']['spec']['serviceAccountName']==run+'-reader' and
             doc['reader']['spec']['automountServiceAccountToken'] is True and
             doc['controlImage'].endswith('@'+images[2 if combo else 1]) and
             doc['source']['spec']['containers'][0]['image'].endswith('@'+images[0]),'handoff')
        scripts.append(sha(s))
    need(scripts[0]==scripts[1]!=scripts[2],'script')
    return K,timing,scripts

def check_case(doc,case,observer):
    run,treatment=case
    c=doc['contrast']
    need(doc['run']==run and doc['phase']=='qualification' and doc['campaign']==CAMPAIGN+
         ('-c' if treatment=='ebpf-networkpolicy' else '') and c['counted'] is False
         and c['observer']==observer and c['treatment']==treatment and
         c['handoff']=='reader-in-pod-v1','wrong_arm')

def delta(a,b):
    # Distinct UTC clocks, with the original 5 ms allowance at each endpoint.
    return [a-b-2*EPS,a-b+2*EPS]

def phase(files,ev,logs,K,release=False):
    """Use only the selected journal generation and its verified source digest."""
    start=K.decode(files['start.json'])
    reference=start+(65 if release else 5)*S
    sent=K.decode(files['trusted.json' if release else 'revoked.json'])
    need(reference<=sent<=reference+50_000_000 and sent<=ev['utc_ns'] and
         ev['state']==('TRUSTED' if release else 'REVOKED'),'trigger')
    g=ev['generation']
    rows=[K.decode(line) for line in files['control.log'].splitlines() if line.startswith(b'{')]
    i,=[i for i,x in enumerate(rows) if x==ev]
    j,=[i for i,x in enumerate(rows) if x.get('event')=='trg32_journal_commit' and x['generation']==g]
    commit=rows[j]
    record=K.decode(commit['data']['record'])
    need(i<j and record['Generation']==g and record['State']==ev['state'],'commit')
    issued=K.A.nanos(record['Issued'])
    view,=[x for x in K.lines(files['proof.log']) if x['digest']==record['Digest']]
    need(type(view['pre']) is type(view['post']) is int and
         issued-EPS<=view['post'] and 0<view['pre']<=view['post'],'source_view')
    t=ev['utc_ns']
    a,b=ev['mono_before_ns'],ev['mono_after_ns']
    x,y=commit['pre'][0],commit['post'][2]
    need(0<a<=b<=x<=y,'controller_order')
    result=dict(generation=g,send_lag_ns=sent-reference,issued_from_command_ns=delta(issued,sent),
                independent_get_end_from_issue_ns=delta(view['post'],issued),
                detection_from_signal_ns=None,detection_from_issue_ns=None,decision_from_detection_ns=None,
                decision_from_signal_ns=delta(t,reference),decision_from_send_ns=delta(t,sent),
                journal_from_decision_ns=[x-b,y-a],propagation_ns=None,activation_local_ns=None,
                activation_from_decision_ns=None,under_one_second=None)
    matches=[(k,d) for k,d in enumerate(rows) if d.get('event')=='trg32_verified' and d['digest']==record['Digest']]
    if matches:
        (k,d),=matches
        lo,wall,hi=d['sample']
        need(k<i and all(type(z) is int for z in (lo,wall,hi)) and
             0<lo<=hi<=a and hi-lo<=EPS and issued-EPS<=wall<=t and
             max(wall-lo,t-a)-min(wall-hi,t-b)<=EPS,'detection')
        result.update(detection_from_signal_ns=delta(wall,reference),detection_from_issue_ns=delta(wall,issued),
                      decision_from_detection_ns=[a-hi,b-lo])
    applied=[x for x in logs['target'] if x.get('event')=='apply' and x['generation']==g]
    if applied:
        grant,=applied
        r,l,h=grant['received_ns'],grant['active_lo_ns'],grant['active_hi_ns']
        m,n=grant['lo_ns'],grant['hi_ns']
        need(grant['state']==ev['state'] and 0<r<=l<=h<=m<=n and n-m<=EPS,'actuation')
        translate=lambda l,h:[grant['utc_ns']-n+l-t-2*EPS,grant['utc_ns']-m+h-t+2*EPS]
        act=translate(l,h)
        need(act[1]>=0,'actuation_clock')
        result.update(propagation_ns=translate(r,r),activation_local_ns=[l-r,h-r],
                      activation_from_decision_ns=act,
                      under_one_second=True if act[1]<S else False if act[0]>=S else None)
    return result

def summarize(path,entry,K,timing):
    files,digest=K.load(path)
    doc=K.decode(files['render.json'])
    row=entry['row']
    need(row['raw_sha256']==digest and row['counted'] is False,'changed')
    combined=row['arm']==K.C.TREATMENT
    cfg=K.config(files,doc) if combined else K.L.clock_config(files)[1]
    clocks,_=K.L.clock_logs(files,doc['run'])
    beams,_,logs,_=K.L.derive_http(files,doc,clocks)
    raw,proofs=K.L.controllers(files,cfg)
    root=dict(cluster_uid=cfg['ClusterUID'],namespace_uid=cfg['NamespaceUID'],image=cfg['Image'],
              source_key=cfg['SourceKeyB64'],decision_key=cfg['PublicKeyB64'],backend=cfg['Backend'])
    _,events=K.R.decisions(raw,proofs,dict(config=cfg),root,doc['position'],K.decode(files['start.json']))
    reference=timing.intervals(files,events,beams,logs,row)
    revoked,restored=[phase(files,v,logs,K,bool(k)) for k,v in enumerate(events)]
    for key in set(revoked)&set(reference):
        need(reference[key]==revoked[key],'timing_mismatch')
    revoked.update(reference)
    need(row['arm']!='no-filter' or all(x['activation_from_decision_ns'] is None for x in
                                      (revoked,restored)),'unfiltered_activation')
    # Signs of receipt are not unique causal attribution to either packet filter.
    return dict(arm=row['arm'],raw_sha256=digest,verdict=row['verdict'],network_contract=row['network_contract'],
                withdrawal=revoked,restoration=restored,
                detection_complete=all(x['detection_from_issue_ns'] is not None for x in (revoked,restored)),
                packet_attribution='INCONCLUSIVE')

def examine(root,aks,paths,observer):
    K,timing,scripts=load(root,aks,observer)
    base=dict(study='HTTP05-notify',counted=False,edition_sha256=LOCK,observer=observer,
              script_sha256=scripts,reader_31_checked=aks is not None)
    if not paths:
        return dict(base,mode='offline_render_only')
    need(aks is not None and len(paths)==len(CASES) and len({p.resolve() for p in paths})==3,'three_archives_required')
    entries=[]
    for path,case,script in zip(paths,CASES,scripts):
        need(path.is_file() and not path.is_symlink(),'archive_path')
        files,h=K.load(path)
        doc=K.decode(files['render.json'])
        check_case(doc,case,observer)
        need(doc['contrast']['script_sha256']==script,'arm_build')
        entry=(K.read_combined if case[1]==K.C.TREATMENT else K.reference)(path,aks)
        need(entry['row']['raw_sha256']==h and entry['row']['arm']==case[1],'arm_identity')
        entries.append(entry)
    comparison=K.compare(*entries)
    phases=[summarize(path,e,K,timing) for path,e in zip(paths,entries)]
    need(edition(root) and all(K.load(f)[1]==e['row']['raw_sha256'] for f,e in zip(paths,entries)),'changed')
    return dict(base,mode='verified_three_arms',comparison=comparison,phases=phases)

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--root',required=True,type=Path,help='private directory containing notify.lock.json')
    parser.add_argument('--aks',type=Path,help='3.1 AKS root, mandatory for real evidence')
    parser.add_argument('--observer',choices=['absent','passive'],default='absent')
    parser.add_argument('dual',nargs='*',type=Path,help='eBPF, no filter, combined')
    args=parser.parse_args()
    try:
        out=examine(args.root.resolve(),args.aks,args.dual,args.observer)
        print(json.dumps(out,sort_keys=True,allow_nan=False,indent=2))
    except Exception as exc:
        key=str(exc) if type(exc) is ValueError and re.fullmatch('[a-z_]{2,56}',str(exc)) else type(exc).__name__
        print(json.dumps(dict(verified=False,cause=key,counted=False)))
        return 3
    return 0

if __name__=='__main__':sys.exit(main())
