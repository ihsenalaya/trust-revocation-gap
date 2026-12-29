"""Figer ou vérifier la distribution de l'ordre. Jamais de lancement."""
import csv,hashlib,io,itertools,json,random,sys
from pathlib import Path
base=Path(__file__).resolve().parent
def need(test):
    if not test:raise ValueError('protocol mismatch')
def fmt(rows):
    a=io.StringIO()
    w=csv.DictWriter(a,fieldnames=list(rows[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
    return a.getvalue()
def plan():
    rows=[]
    rng=random.Random(310129)
    for endpoint,places in [('P2',['intra','inter']),('P14',['same','other'])]:
        labels=[]
        for placement,node in itertools.product(places,[1,2]):
            labels += [(placement,node,''.join(p)) for p in itertools.permutations('ABC')]
        rng.shuffle(labels)
        for block,(placement,node,order) in enumerate(labels,1):
            for slot,conf in enumerate(order,1):
                rows.append(dict(run=f'trg31-{endpoint}-{block:02d}-{conf}',endpoint=endpoint,block=block,slot=slot,
                    backend=conf,order=order,placement=placement,initial_worker=node,
                    peer_or_replacement=node if placement in ('intra','same')else 3-node,
                    action='quarantine'if endpoint=='P2'else'evict',state='not_run'))
    return fmt(rows)
def make():
    faults=['503x2','429-409','503-sustained','delete-owned','collision','controller-restart','source-offline','stale-recreate']
    return dict(id='trg31.kind/1',seed=310129,source='124b336251f14b3e25f34b710d4a5b9691485df7',
        history='76c01618f5ec49505b9accba4ce3d8e60745bc19',operator='adf00586b5ac594ca779f1dba1b24a26ca570bd6',
        clock=dict(sample_count=481,step_ms=250,min_duration_s=120,max_amplitude_ns=5000000),
        guards_MiB=dict(memory=2000,host_stop=1200,results=4096,kindnet_create=4096,p2_create=12288,p2_install=8192),
        decisions=dict(poll_ms=1000,lease_max_s=12,renewal_s=4,retry_ms=[250,500,1000,2000,4000]),
        traffic=dict(protocol='TCP4',modes=['new','persistent'],step_ms=250,timeout_ms=180,pre_success=5,
            minimum_denials=5,stable_ms=1000,period_tolerance_ms=50,nominal_start_revoke_s=10,duration_s=80,min_after_T0_s=60),
        runtime=dict(step_ms=250,max_gap_ms=750,stable_ms=1000,horizon_s=120,cap_s=180),
        objectives=dict(C_stable_start_ms=1000,leaks=0,replacements=0,isolation_losses=0,silent_failures=0,cpu_relative_max=.1),
        pilots=[dict(run='trg31-pilot-'+mode+'-'+endpoint,backend=mode,endpoint=endpoint,state='not_run')
                 for mode in 'ABC' for endpoint in ['P2','P14']],
        faults=dict(common=faults,only_C=['agent-crash','controller-agent-partition','partition-then-agent-stop'],
                    independent_repeats=3,paired_control=True),
        performance=dict(eligible=False,reason='singleton backend, no matched multi-ATA scheduler',
                    treatments=['base','monitor','full'],repeats=3),
        main=dict(p2=72,p14=72,experimental_unit='ordered block of three',auto_extend=False),
        stats=dict(resamples=5000,unit='block',alpha=.05,seed=310129,extremes='descriptive'),
        attempted=0,admitted=False)
def main():
    files={'order.csv':plan(),'protocol.json':json.dumps(make(),indent=2)+'\n'}
    for n,b in files.items():
        path=base/n
        if sys.argv[1:]==['--init']:path.open('x').write(b)
        need(path.read_bytes()==b.encode())
    print('Protocol and order match. No admission.')
if __name__=='__main__':main()
