"""Fixtures fabriquées en mémoire, jamais réutilisées comme données du lab."""
import copy
import datetime
import os
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import verify as v
from evidence import NS,ROLES,PAIRS,MODES,STEP,TIMEOUT,text_bytes,sha,parse,need
from runtime import paths,proc_stat

T=1_800_000_000*NS
ORIGIN=T-100*NS
def clock(x):
    return dict(lo=x-ORIGIN,hi=x-ORIGIN+10,utc=x)
def date(x):
    return datetime.datetime.fromtimestamp(x//NS,datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')+('.500000000'if x%NS else'')+'Z'
def serial(seq):
    return b''.join(text_bytes(r)+b'\n'for r in seq)
def chain(p,role,events):
    prev=v.ZERO
    out=[]
    def line(kind,data,when):
        nonlocal prev
        x=dict(v=1,seq=len(out),plan=sha(text_bytes(p)),role=role,kind=kind,
               stamp=clock(when),data=data,prev=prev)
        prev=sha(text_bytes(x))
        out.append(dict(x,hash=prev))
    line('open',dict(base=clock(T-NS),start_ticks=1,pid=1,boot='test',cpu_ns=1),T-NS+100)
    last=T-NS+100
    for when,kind,d in sorted(events,key=lambda e:e[0]):
        last=max(when+100,last+100)
        line(kind,d,last)
    line('close',dict(errors=0,previous_rows=len(out),cpu_ns=2),T+(p['duration_s']+1)*NS)
    return serial(out)

def fixture(duration=6):
    p=dict(run='fixture',namespace='trg31-protected',assessment_uid='assessment',workload_uid='workload',
           image='test@sha256:'+'1'*64,backend='C',generation=2,start_ns=T,duration_s=duration,
           peers={r:dict(uid='fixture-'+r,name=r,node='node',ip='10.244.0.'+str(i+2))for i,r in enumerate(ROLES)})
    logs={role:[]for role in (*ROLES,'observer')}
    for role,peer in p['peers'].items():
        logs[role].append((T-NS//2,'ready',dict(uid=peer['uid'],node=peer['node'],ip=peer['ip'],port=8080)))
    for f,(a,b)in enumerate(PAIRS):
        for m,mode in enumerate(MODES):
            for i in range(duration*4):
                t=T+STEP*i
                denied='target'in (a,b)and i>=9
                stream=10000+200*f+100*m
                port=stream+(0 if m else i)
                msg=dict(run=p['run'],src=a,dst=b,mode=mode,seq=i,nonce=f'{stream+i:032x}',uid=p['peers'][a]['uid'],
                         connection=f'{port+40000:032x}')
                logs[a].append((t,'attempt',dict(message=msg,begin=clock(t),due=t-ORIGIN)))
                def log(role,name,dt,**kw):
                    logs[role].append((t+dt,name,dict(message=msg,when=clock(t+dt),**kw)))
                conn=dict(local_port=port)
                server=f'{port+80000:032x}'
                if not m or i==0:
                    log(a,'connect',1000,**conn)
                    if not denied:
                        log(a,'connected',2000,**conn)
                if m or not denied:
                    log(a,'sent',3000,after=clock(t+3050),**conn)
                if not denied:
                    log(b,'received',4000,remote_port=port,server_token=server)
                    log(b,'responded',5000,remote_port=port,server_token=server)
                    log(a,'reply',6000,responder=p['peers'][b]['uid'],server_token=server,**conn)
                log(a,'result',TIMEOUT if denied else 7000,outcome='timeout'if denied else'ok',
                    stage='response'if m or not denied else'connect',**conn)
    runtime=[]
    kernel=[]
    cid={r:str(i+1)*64 for i,r in enumerate(ROLES)}
    for seq in range(duration*2+1):
        t=T+seq*NS//2
        old=seq<4
        for role in (*ROLES,'decision'):
            ns,k,name=v.resource(p,role)
            if role=='decision':
                decided=T-NS if old else T+2*NS
                item=dict(uid='cm',rv=str(seq+1),deleting=False,
                    decision=dict(state='TRUSTED'if old else'REVOKED',operational='applied',backend='C',
                                  generation='1'if old else'2',decidedAt=date(decided),expiresAt=date(decided+10*NS),
                                  image=p['image'],assessmentUID=p['assessment_uid'],workloadUID=p['workload_uid']))
            else:
                h=p['peers'][role]
                item=dict(node=h['node'],uid=h['uid'],ip=h['ip'],rv='1',deleting=False,running=True,
                          restarts=0,phase='Running',ready=True,image=p['image'],image_id=p['image'],
                          container_id='containerd://'+cid[role])
            data=dict(resource=role,namespace=ns,name=name,seq=seq,start=clock(t),end=clock(t+10000),
                      due=t-ORIGIN,code=200,error=None,object=item)
            logs['observer'].append((t+10000,'sample',data))
        sample=dict(seq=seq+1,session='test',boot_id='test',node='node',pod_uid='fixture-target',mono_lo_ns=t-ORIGIN,
                    mono_hi_ns=t-ORIGIN+10,utc_ns=t,cgroup_id=1,app_cgroup_id=2)
        runtime.append(dict(sample,container_id=cid['target'],plan=sha(text_bytes(p)),observed=True,running=True,
                            pid=1,procs=[1],start_ticks=12,exe_inode=9,end=clock(t+10000)))
        allow=seq<5
        row=dict(sample,generation=1 if allow else 2,applied=True,allow=allow,assessment_uid=p['assessment_uid'],
                 workload_uid=p['workload_uid'],backend='C',image=p['image'],updated=(seq==5),expired=False,
                 reason='granted'if allow else'denied',expires_at_ns=T+(9 if allow else 12)*NS,deadline_boot_ns=(109 if allow else 112)*NS,boot_ns=t-ORIGIN,mono_ns=t-ORIGIN+10,decided_at_ns=T-NS if allow else T+2*NS,
                 active_lo_ns=102*NS+40_000_000,active_hi_ns=102*NS+50_000_000,
                 received_mono_ns=102*NS+30_000_000,requested_mono_ns=102*NS+10_000_000,
                 runtime_sha256=sha(text_bytes('containerd://'+cid['target'])))
        for d in ('ingress','egress'):
            row[d+'_pass']=min(seq,4)
            row[d+'_drops']=2*max(0,seq-4)
            row[d+'_unclassified_drops']=0
            row[d+'_syn_drops']=row[d+'_payload_drops']=max(0,seq-4)
        if seq>=24:
            row.update(expired=True,reason='decision_rejected')
        kernel.append(row)
    return p,logs,kernel,runtime

def render(p,logs,kernel,runtime):
    files={r+'.jsonl':chain(p,r,q)for r,q in logs.items()}
    files.update({'plan.json':text_bytes(p),'kernel.jsonl':serial(kernel),'runtime.jsonl':serial(runtime)})
    events=[]
    seen=set()
    for _,_,d in logs.get('observer',[]):
        if d['resource']!='decision'or not d.get('object'):continue
        dr=d['object']['decision']
        g=int(dr['generation'])
        if g in seen:continue
        seen.add(g)
        stamp=v.date_ns(dr['decidedAt'])
        while len(events)+1<g:
            events.append((len(events)+1,'TRUSTED',stamp-(g-len(events))*1000000))
        events.append((g,dr['state'],stamp))
    if p['backend']=='A':
        events=[(1,'TRUSTED',T-NS),(2,'REVOKED',T+2*NS)]
    files['controller.jsonl']=serial([dict(event='trg31_decision',backend=p['backend'],assessmentUID=p['assessment_uid'],assessmentRV=str(g),
          workloadUID=p['workload_uid'],image=p['image'],generation=g,state=s,utc_ns=stamp,mono_before_ns=stamp-ORIGIN,mono_after_ns=stamp-ORIGIN+10)
          for g,s,stamp in events])
    try:files['decision.json']=text_bytes(v.trace(p,files['controller.jsonl'],v.Clock(),None))+b'\n'
    except ValueError:pass
    return files

def evaluate(p,files,trusted=True):
    with tempfile.TemporaryDirectory()as d:
        path=Path(d)
        pins={}
        for name,val in files.items():
            (path/name).write_bytes(val)
            pins[name]=sha(val)
        b=text_bytes(pins)
        (path/'pins.json').write_bytes(b)
        bundle=v.Bundle(path,sha(b)if trusted else None)
        need(parse(bundle.load('plan.json'))==p,'plan')
        return v.evaluate(bundle,p)[0]

class Checks(unittest.TestCase):
    def setUp(self):
        self.p,self.logs,self.k,self.r=fixture()
    def report(self):
        return evaluate(self.p,render(self.p,self.logs,self.k,self.r))
    def bad(self):
        z=self.report()
        self.assertEqual(z['verdict'],'inconclusive',z.get('issues'))
    def test_matched(self):
        z=self.report()
        self.assertEqual(z['verdict'],'confirmed',z.get('issues'))
        self.assertEqual(z['T0_ns'],T+2*NS)
        self.assertLess(z['T3_ns'],z['T4_ns'])
        self.assertEqual(len(z['streams']),8)
    def test_not_zero(self):
        for r in self.k:r['ingress_payload_drops']=0
        self.bad()
    def test_leak(self):
        self.k[-1]['egress_pass']+=1
        self.assertEqual(self.report()['verdict'],'failed')
    def test_missing_role(self):
        del self.logs['witness']
        self.bad()
    def test_seq(self):
        del self.k[7]
        self.bad()
    def test_duplicate(self):
        self.k.insert(8,self.k[7])
        self.bad()
    def test_wrong_boot(self):
        self.r[6]['boot_id']='other'
        self.bad()
    def test_utc(self):
        self.r[8]['utc_ns']+=5_000_001
        self.bad()
    def test_pid_reuse(self):
        self.r[-1]['start_ticks']+=10
        self.bad()
    def test_expired(self):
        self.k[1]['expired']=True
        self.bad()
    def test_no_updated(self):
        self.k[5]['updated']=False
        self.bad()
    def test_accidental_block(self):
        self.k[5]['reason']='decision_unavailable'
        self.bad()
    def test_counter_reset(self):
        self.k[-1]['ingress_drops']=0
        self.bad()
    def test_bad_reply(self):
        next(d for _,k,d in self.logs['client']if k=='reply')['responder']='changed'
        self.bad()
    def test_new_connection_on_persistent(self):
        for _,k,d in self.logs['target']:
            if k=='attempt'and d['message']['mode']=='persistent'and d['message']['seq']==1:
                d['message']['connection']='0'*32
        self.bad()
    def test_truncate(self):
        files=render(self.p,self.logs,self.k,self.r)
        files['target.jsonl']=files['target.jsonl'][:-10]
        self.assertEqual(evaluate(self.p,files)['verdict'],'inconclusive')
    def test_unsealed(self):
        files=render(self.p,self.logs,self.k,self.r)
        self.assertEqual(evaluate(self.p,files,False)['verdict'],'inconclusive')
    def test_mismatch_marker(self):
        self.k[5]['assessment_uid']='other'
        self.bad()
    def test_control_loss(self):
        for _,kind,d in self.logs['witness']:
            if kind=='result'and d['message']['seq']==0:d['outcome']='unavailable'
        self.bad()
    def test_process_stop(self):
        self.r[7].update(running=False,finished_ns=T+3*NS)
        self.bad()
        self.assertIn('first_exit_seen_ns',self.report()['runtime'])
    def test_decision_drift(self):
        self.logs['observer'][-1][-1]['object']['decision']['state']='TRUSTED'
        self.bad()
    def test_replayed_payload(self):
        self.logs['target'].append(self.logs['target'][-2])
        self.bad()
    def test_cgroup(self):
        p='123-ab'
        cid='1'*64
        cg='0::/kubepods.slice/kubepods-pod123_ab.slice/cri-containerd-'+cid+'.scope'
        self.assertIn('pod123_ab',paths(cg,p,cid)[0])
        with self.assertRaises(ValueError):paths(cg,p,'2'*64)
    def test_duplicate_key_after_edit(self):
        files=render(self.p,self.logs,self.k,self.r)
        files['client.jsonl']=files['client.jsonl'].replace(b'"seq":0',b'"seq":1',1)
        self.assertEqual(evaluate(self.p,files)['verdict'],'inconclusive')
    def test_expiry_tamper(self):
        self.k[7]['expires_at_ns']+=1
        self.bad()
    def test_agent_restart(self):
        self.k[8]['session']='other'
        self.bad()
    def test_saturated(self):
        self.k[-1]['egress_drops']=2**64-1
        self.bad()
    def test_lost_hubble(self):
        files=render(self.p,self.logs,self.k,self.r)
        files['hubble.jsonl']=serial([dict(event_id='lost',kind='lost',utc_ns=T+3*NS,count=3)])
        z=evaluate(self.p,files)
        self.assertEqual(z['hubble']['lost'],3)
        self.assertEqual(z['verdict'],'confirmed')
    def test_renewals(self):
        for _,k,d in self.logs['observer']:
            if d['resource']!='decision':continue
            item=d['object']['decision']
            if d['seq']<2:item['generation']='41'
            elif d['seq']<4:item.update(generation='42',decidedAt=date(T+NS),expiresAt=date(T+11*NS))
            else:item['generation']='43'
        for i,k in enumerate(self.k):
            if i<2:k['generation']=41
            elif i<5:k.update(generation=42,decided_at_ns=T+NS,expires_at_ns=T+11*NS,deadline_boot_ns=111*NS)
            else:k['generation']=43
        r=self.report()
        self.assertEqual(r['verdict'],'confirmed',r['issues'])
        self.assertEqual(r['generation'],43)
        self.k[5]['generation']=42
        self.bad()
    def test_wrong_floor(self):
        self.p['generation']=3
        for r in self.r:r['plan']=sha(text_bytes(self.p))
        self.bad()
    def test_b_origin(self):
        p=self.p
        p['backend']='B'
        labels={'trg31.io/target':'target','trg31.io/workload':p['workload_uid'],'trg31.io/assessment':p['assessment_uid']}
        policy=dict(apiVersion='cilium.io/v2',kind='CiliumNetworkPolicy',
                    metadata=dict(namespace=p['namespace'],name='trg31-deny-target',uid='rule',resourceVersion='7',
                                  labels=labels,ownerReferences=[dict(uid=p['assessment_uid'])]),
                    spec=dict(endpointSelector=dict(matchLabels={'trg31.io/target':'target'}),
                              ingressDeny=[dict(fromEntities=['all'])],egressDeny=[dict(toEntities=['all'])]))
        peer=p['peers']['target']
        pod=dict(metadata=dict(uid=peer['uid'],labels=labels),status=dict(podIP=peer['ip']),spec=dict(nodeName='node'))
        ep=dict(owner_uid=peer['uid'],pod_ip=peer['ip'],cep_uid='cep',attachment='x',cep_attachment='x',
                id=1,identity=12,revision=33,state='ready',origins=['rule'],deny_all=['ingress','egress'])
        c={k:7 for k in v.COUNTERS}
        proof=dict(policy=policy,pod=pod,endpoint=ep,counters=c)
        stream=dict(c,evidence='b-proof-1.json',policy_uid='rule',policy_rv='7',endpoint_id=1,
                    endpoint_revision=33,identity=12,expected_revision=33,uid_proven=True,imported=True)
        class Source:
            def load(self,name):return text_bytes(proof)
        self.assertEqual(v.b_policy(Source(),p,stream)[0],'rule')
        proof['network_policy']=dict(kind='NetworkPolicy',apiVersion='networking.k8s.io/v1',
               metadata=dict(policy['metadata'],uid='np',name='trustgap-quarantine-target'),
               spec=dict(podSelector=policy['spec']['endpointSelector'],policyTypes=['Ingress','Egress']))
        proof['cep']=dict(kind='CiliumEndpoint',metadata=dict(uid='cep',namespace=p['namespace'],name=peer['name'],
              ownerReferences=[dict(kind='Pod',uid=peer['uid'],name=peer['name'])]),
              status={'id':1,'state':'ready','identity':{'id':12},'external-identifiers':{'cni-attachment-id':'x'},
                      'networking':{'addressing':[{'ipv4':peer['ip']}]}})
        active={'policy-revision':33,'policy-enabled':'both'}
        proof['endpoint_raw']={'status':dict(proof['cep']['status'],policy=dict(spec=active,realized=active))}
        row=dict(stream,seq=1,backend='B',applied=True)
        del row['evidence']
        self.assertIn('b-proof-1.json',v.b_files(p,serial([dict(proof=proof,observation=row)])))
        proof['network_policy']['spec']['egress']=[{}]
        self.assertRaises(ValueError,v.b_files,p,serial([dict(proof=proof,observation=row)]))
        ep['origins'].append('other')
        self.assertRaises(ValueError,v.b_policy,Source(),p,stream)
    def test_no_cm_baseline(self):
        self.p['backend']='A'
        for _,k,d in self.logs['observer']:
            if d['resource']=='decision':d.update(code=404,error='http',object=None)
        for r in self.r:r['plan']=sha(text_bytes(self.p))
        files=render(self.p,self.logs,self.k,self.r)
        del files['kernel.jsonl']

        z=evaluate(self.p,files)
        self.assertEqual(z['verdict'],'inconclusive')
        self.assertEqual(z['T0_ns'],T+2*NS)
        self.assertIn('no_kernel_activation_A',z['issues'])
    def test_long_lease(self):
        p,logs,k,r=fixture(18)
        z=evaluate(p,render(p,logs,k,r))
        self.assertEqual(z['verdict'],'confirmed',z['issues'])
        self.assertEqual(z['kernel']['expired_denied_samples'],13)
        k[-2]['reason']='decision_unavailable'
        z=evaluate(p,render(p,logs,k,r))
        self.assertEqual(z['verdict'],'inconclusive')
    def test_pending(self):
        self.logs['observer'][3][-1]['object']['decision']['operational']='pending'
        self.bad()
        self.assertEqual(self.report()['channel_transitions'][0]['operational'],'pending')
    def test_attempted_reservation(self):
        files=render(self.p,self.logs,self.k,self.r)
        files['controller.jsonl']+=files['controller.jsonl'].splitlines()[-1]+b'\n'
        self.assertEqual(evaluate(self.p,files)['verdict'],'inconclusive')
    def test_trace_timing(self):
        files=render(self.p,self.logs,self.k,self.r)
        lines=list(v.rows(files['controller.jsonl']))
        for key in ('utc_ns','mono_before_ns','mono_after_ns'):lines[-1][key]+=1000
        files['controller.jsonl']=serial(lines)
        files['decision.json']=text_bytes(v.trace(self.p,files['controller.jsonl'],v.Clock(),2))
        z=evaluate(self.p,files)
        self.assertEqual(z['T0_ns'],T+2*NS+1000)
        self.assertEqual(z['freshness_decided_at_ns'],T+2*NS)
    def test_parser(self):
        with self.assertRaises(ValueError):parse('{"seq":42,"seq":1}')
        with self.assertRaises(ValueError):v.date_ns('1900-02-31T12:10:42Z')

if __name__=='__main__':
    unittest.main()

