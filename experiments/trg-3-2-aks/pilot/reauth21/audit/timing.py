"""Projection from the privately replayed capture. No per-request clock mixing."""
import argparse, csv, io, json, sys, tarfile, base64, hashlib
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/'renewal3/compare'))
import detail
sys.path.insert(0,str(HERE))
import reauthorization

def require(test,why):
    if not test: raise ValueError(why)

def timing(d,n):
    r=json.loads((d/'replayed-mixed.json').read_bytes())
    name='C'+str(n)
    require(d.name=='trg32-pilot-c-'+str(n)+'-run' and r['attempt']==name and
            r['verified_archive'] and r['selected_worker']==n-21,'trial')
    raw=(d/'reassembled/capture.tgz').read_bytes()
    require(hashlib.sha256(raw).hexdigest()==r['archive_sha256'],'archive')
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as arc:
        def file(k):
            m,=[z for z in arc if z.name.removeprefix('./')==k]
            require(m.isfile() and m.size<=128*1024**2,'file')
            return arc.extractfile(m).read()
        origin=json.loads(file('plan.json'))['start_ns']
        agent=[json.loads(base64.b64decode(json.loads(z)['payload'],validate=True))
               for z in file('agent.jsonl').splitlines()]
        commits=[json.loads(z) for z in file('controller.jsonl').splitlines() if z.startswith(b'{')]
    journal={z['generation']:z for z in commits if z['event']=='trg32_journal_commit'}
    require(len(journal)==r['journal']['commits'] and len(agent)==r['agent']['signed_records'],'signed totals')
    t,a,v=r['transport'],r['agent'],r['live120']
    context=dict(variant='R3',matched=False,start_window_ns=v['intervals_ns_from_plan']['restored'],
                 decision_ns=r['timing']['T0_since_origin_ns'],final_generation=r['timing']['revocation_generation'],run=name)
    renew=detail.generations(context,r,agent,journal,origin)
    visible=[x for x in renew if x['under_traffic']]
    ev=v['signed_transitions']
    rows=dict(trial=name,archive=r['archive_sha256'],prefix=r['prefix_sha256'],
              renewal_generations=len(visible),confirmed=sum(z['confirmed'] for z in visible),
              horizon=v['at_least_120s_by_stream'],duration_s=v['duration_s'],
              unavailable=v['renewal']['unavailable'],pending=len(v['renewal']['pending_generations']),
              expired_leases=v['renewal']['expired'],delayed_allow=len(v['renewal']['delayed_allow_samples']),
              witness=v['witness']['all'],under_denial=v['target']['received_during_denial'],
              final=v['target']['from_final_activation'],continuity=v['continuity'],overall=r['verdict'],
              transitions=ev,first_failure_ns=t['T3_after_T2_from_T0_ns'],
              common_start_ns=t['T4_common_start_from_T0_ns'],common_confirmation_ns=t['T4_common_confirmation_from_T0_ns'],
              agent_records=a['signed_records'],index_gaps=a['index_gaps'],duplicates=a['duplicates'])
    out=io.StringIO()
    w=csv.DictWriter(out,fieldnames=tuple(renew[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(renew)
    return {'continuity.csv':reauthorization.availability(n,d),
            'reauthorization.csv':reauthorization.pair(n,d,rows),'renewals.csv':out.getvalue().encode(),'timing.json':(json.dumps(rows,sort_keys=True,indent=2)+'\n').encode()}

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('n',type=int,choices=(21,22))
    cli.add_argument('--run',type=Path,required=True)
    opt=cli.parse_args()
    for name,value in timing(opt.run,opt.n).items():
        dest=HERE/('C'+str(opt.n))/name
        if not dest.exists():
            with dest.open('xb') as f:f.write(value)
        require(not dest.is_symlink() and dest.read_bytes()==value,'projection drift')
        print(hashlib.sha256(value).hexdigest(),name)
