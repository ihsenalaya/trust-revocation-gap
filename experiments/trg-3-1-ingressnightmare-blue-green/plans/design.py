"""Plan antérieur aux mesures. Le programme écrit une seule fois ou compare."""
import csv,hashlib,io,json,random,sys
from pathlib import Path
src=Path(__file__).parent
def config():
    return dict(protocol='TRG-3.1-bg.1',base='43d634712d43c98496d2c5de936039fbc6f59028',
       seed=311974,cve='CVE-2025-1974',identity='per linux/amd64 manifest, UID, containerd ID, cgroup and generation',
       versions=dict(blue='v1.12.0',green='v1.12.1'),duration_s=110,pre_s=30,post_min_s=60,
       traffic=dict(open_rps=4,new_rps=2,keepalive_rps=2,keepalive_pool=4,threads=16,
         witness_rps=1,timeout_ms=1000,start_jitter_max_ms=50,stream_start_s=26,stream_duration_s=12,heartbeat_ms=250,pause_max_ms=1000,retries=0),
       local=dict(scope='loopback-relays-no-kubernetes',modes=['blue','green','switch','fault'],switch_s=33,retire_s=45,
           fault_s=4,fault_duration_s=10,not_in_main=True),
       timing=dict(probe_ms=250,stable_ms=1000,rejects=5,max_gap_ms=500,secondary_goal_ms=1000,
        exception_max_s=15,protection_limit_s=3,preparation_limit_s=8,drain_max_s=12,
        final_probe_end_s=19,removal_limit_s=30,reference_end_s=15),
       health=dict(free_host_floor_mib=1200,new_cilium_mib=12288,before_cni_mib=8192,results_mib=4096,
         memory_mib=2000,clock_samples=481,clock_period_ms=250,clock_duration_s=120,clock_bound_ns=5000000),
       analysis=dict(paired_blocks=10,bootstrap_blocks=5000,alpha=.05,percentiles=[.50,.95,.99,1],adaptive_extension=False),
       eligible=False,scope='dedicated disposable private cluster only',controls=['green-unavailable','long-drain','agent-restart','controller-restart','stale','recreate','evidence-loss','client-error','shared-label','common-selector'])
def emit():
    r=random.Random(311974)
    orders=['RE','ER']*5
    r.shuffle(orders)
    b=io.StringIO()
    w=csv.writer(b,lineterminator='\n')
    w.writerow(['id','stratum','block','arm','position','initial','status'])
    for k in ('targeting','switch'):
        w.writerow(['pilot-'+k,'pilot',k,'E',1,'hot','NOT_RUN'])
    for n,o in enumerate(orders,1):
        for i,k in enumerate(o,1):w.writerow([f'bg-{n:02d}-{k}','nominal',n,k,i,'hot','NOT_RUN'])
    for n in (1,2):w.writerow([f'cold-{n}','cold',n,'E',1,'cold','NOT_RUN'])
    for name in config()['controls']:w.writerow(['fault-'+name,'control',name,'E',1,'hot','NOT_RUN'])
    return {'protocol.json':json.dumps(config(),indent=2)+'\n','order.csv':b.getvalue()}
if __name__=='__main__':
    for name,data in emit().items():
        p=src/name
        if sys.argv[1:]==['--init']:p.open('x').write(data)
        if p.read_bytes()!=data.encode():raise ValueError(name)
    print('Design reproduced. No cluster admission.')
