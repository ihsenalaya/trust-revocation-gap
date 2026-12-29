"""Non-network unit tests. No trial is created or loaded by this suite."""
import unittest,copy,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from src import binding24 as b,p2_evidence as ev,p2_replay
from src.p2 import QUARANTINE as Q
def fixture():
    ids={};s={'agent':'test-agent','node_ip':'node-a','start_ns':1,'end_ns':2,'errors':[]}
    for i,role in enumerate(('target','client')):
        ref=ids[role]=dict(name=role,uid='u'+role,ip='test'+role,node='node'+role,container_id='container'+role)
        m=dict(namespace='test',uid=ref['uid'],name=role,resourceVersion='r',labels={Q:'true'} if not i else {})
        k='client_' if i else ''
        s[k+'pod']=dict(metadata=m,spec=dict(nodeName=ref['node']),status=dict(podIP=ref['ip'],hostIP='node-b' if i else 'node-a',phase='Running',
                        containerStatuses=[dict(ready=True,state={'running':{}},containerID=ref['container_id'],restartCount=0)]))
        s[k+'cep']=dict(metadata=dict(m,uid='cep'+role,ownerReferences=[dict(apiVersion='v1',name=role,kind='Pod',uid=m['uid'])]),
              status=dict(id=10+i,identity=dict(id=100+i),state='ready',networking={'node':s[k+'pod']['status']['hostIP'],'addressing':[{'ipv4':ref['ip']}]},
                     **{'external-identifiers':{'cni-attachment-id':'attach'+role}}))
    sel='&LabelSelector{MatchLabels:map[string]string{reserved:host: ,},MatchExpressions:[]LabelSelectorRequirement{},}'
    labels=[['reserved:io.cilium.policy.derived-from=allow-localhost-ingress']]
    host={'derived-from-rules':labels,'rules-by-selector':{sel:labels},'rule':json.dumps({'tier':255,'port':0,'protocol':'ANY','l7-rules':[{sel:{'priority':10}}]})}
    rp={'id':100,'policy-revision':3,'policy-enabled':'both','allowed-ingress-identities':[1],'allowed-egress-identities':None,'l4':{'ingress':[host],'egress':[]}}
    s['endpoint']=[dict(id=10,status=dict(copy.deepcopy(s['cep']['status']),policy=dict(realized=rp,spec=copy.deepcopy(rp))))]
    p=dict(metadata=dict(namespace='test',uid='p',name='policy',resourceVersion='42'),
          spec=dict(podSelector=dict(matchLabels={Q:'true'}),policyTypes=['Ingress','Egress']))
    s['policy_list']=dict(metadata=dict(resourceVersion='43'),items=[copy.deepcopy(p)])
    rule=dict(Subject=dict(matchLabels={'k8s:'+Q:'true','k8s:io.kubernetes.pod.namespace':'test'}),DefaultDeny=True,Log={},Authentication=None,Node=False,
              L3=None,L4=None,Priority=0,Verdict=0,Tier=200,Labels=['k8s:io.cilium.k8s.policy.'+k+'='+v for k,v in
                [('name','policy'),('namespace','test'),('uid','p'),('derived-from','NetworkPolicy')]])
    s['repository']=dict(revision=3,policy=[dict(rule,Ingress=True),dict(copy.deepcopy(rule),Ingress=False)])
    f=dict(destination={'identity':100,'ID':10},source={'identity':101})
    return s,p,ids,f
class Tests(unittest.TestCase):
    def setUp(self):self.s,self.p,self.ids,self.f=fixture()
    def proof(self):return b.realization(self.s,self.p,self.ids,'test')
    def refuse(self):
        with self.assertRaises((ValueError,TypeError,KeyError)):self.proof()
    def test_owner_without_pod_field(self):
        a,c,*_=self.proof();self.assertEqual(a[1],10);self.assertEqual(c[0],101)
    def test_double_direction(self):
        x=self.proof();self.s['repository']['policy'].reverse();self.assertEqual(self.proof(),x)
    def test_rule_ambiguity(self):
        self.s['repository']['policy'][1]['Labels'][-2]+='2';self.refuse()
    def test_rule_recreated(self):
        self.s['policy_list']['items'][0]['metadata']['uid']='new';self.refuse()
    def test_extra_policy(self):
        self.s['policy_list']['items']*=2;self.refuse()
    def test_selectors(self):
        self.s['repository']['policy'][0]['Subject']['matchLabels']['other']='z';self.refuse()
    def test_unrealized(self):
        self.s['repository']['revision']+=1;self.refuse()
    def test_extra_allow(self):
        for v in self.s['endpoint'][0]['status']['policy'].values():v['allowed-ingress-identities']+=[101]
        self.refuse()
    def test_mac_ip_reuse(self):
        self.s['cep']['metadata']['ownerReferences'][0]['uid']='other';self.refuse()
    def test_same_name(self):
        self.s['pod']['metadata']['uid']='new';self.refuse()
    def test_missing(self):
        del self.s['cep']['metadata']['ownerReferences'];self.refuse()
    def test_agent_restart(self):
        self.s['endpoint'][0]['status']['external-identifiers']['cni-attachment-id']='reuse';self.refuse()
    def test_wrong_node(self):
        self.s['pod']['spec']['nodeName']='other';self.refuse()
    def test_not_ready(self):
        self.s['endpoint'][0]['status']['state']='regenerating';self.refuse()
    def test_shared_numeric_identity(self):
        self.s['endpoint'][0]['id']+=1;self.refuse()
    def test_bad_client_binding(self):
        self.s['client_cep']['status']['networking']['addressing'][0]['ipv4']='other';self.refuse()
    def test_ambiguous_cep(self):
        self.s['cep']['status']['identity']['id']=111;self.refuse()
    def test_bad_direction(self):
        self.s['repository']['policy'][0]['Ingress']=False;self.refuse()
    def test_bad_clock(self):
        row=dict(campaign='c',attempt='a',status='TIMEOUT',clock_id='k',node='n',start_utc_ns=5000002,start_mono_ns=1)
        with self.assertRaises(ValueError):p2_replay.clocks([row],dict(campaign='c',attempt='a',clock_id='k',epoch=dict(utc_ns=1,mono_ns=1)))
    def test_window(self):
        q=self.proof();a=(0,12,q,'a');c=(20_000_000,20_000_001,q,'b')
        self.assertEqual(b.bracket(10_000_000,self.f,[a,c]),(a,c))
        for t,seq in [(0,[a,c]),(10_000_000,[a,None,c]),(10_000_000,[a,(19_000_000,21_000_000_000,q,'b')])]:
            with self.assertRaises(ValueError):b.bracket(t,self.f,seq)
    def test_stale(self):
        a=(0,1,self.proof(),'a')
        self.s['cep']['metadata']['resourceVersion']='new'
        with self.assertRaises(ValueError):b.bracket(10_000_000,self.f,[a,(20_000_000,20_000_001,self.proof(),'b')])
    def test_hubble_id_required(self):
        q=self.proof();del self.f['destination']['ID']
        with self.assertRaises(ValueError):b.bracket(10_000_000,self.f,[(0,1,q,'a'),(20_000_000,20_000_001,q,'b')])
if __name__=='__main__':unittest.main()

