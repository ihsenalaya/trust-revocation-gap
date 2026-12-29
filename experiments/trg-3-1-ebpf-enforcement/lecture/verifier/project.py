"""Projection hors ligne des événements trace31.go et des preuves de politique B."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from evidence import EPS,NS,need,parse,plan_ok,sha,text_bytes

def trace(p,raw,clk,generation):
    need(raw.endswith(b'\n'),'trace_truncated')
    seq=0
    prev=0
    choices=[]
    trusted=False
    for line in raw.splitlines():
        need(0<len(line)<65536,'trace_line')
        r=parse(line)
        need(r['event']=='trg31_decision'and r['backend']==p['backend']and
             r['assessmentUID']==p['assessment_uid']and r['workloadUID']==p['workload_uid']and
             r['assessmentRV']and r['image']==p['image'],'trace_binding')
        t=clk.add(dict(lo=r['mono_before_ns'],hi=r['mono_after_ns'],utc=r['utc_ns']))
        g=r['generation']
        need(type(g)is int and 0<g<2**64 and g==seq+1 and prev<r['mono_before_ns'],'trace_gap_or_reservation')
        seq=g
        prev=r['mono_after_ns']
        if t<p['start_ns']+p['duration_s']*NS:
            if r['state']=='TRUSTED':
                need(not choices,'trace_reopened')
                trusted=True
            elif r['state']=='REVOKED':
                if not choices:
                    need(trusted and t>p['start_ns']and g>=p['generation'],'trace_unexpected_revoke')
                choices.append(r)
            else:
                need(t<p['start_ns'],'trace_interruption')
                trusted=False
    need(choices,'trace_missing')
    r=choices[0]
    if generation is not None:
        need(generation==r['generation'],'generation_mismatch')
    return dict(run=p['run'],backend=p['backend'],image=p['image'],workload_uid=p['workload_uid'],
                assessment_uid=p['assessment_uid'],assessment_rv=r['assessmentRV'],generation=r['generation'],
                state='REVOKED',decided_at_ns=r['utc_ns'],mono_before_ns=r['mono_before_ns'],
                mono_after_ns=r['mono_after_ns'],controller_sha256=sha(raw))

def b_files(p,raw):
    need(raw.endswith(b'\n'),'snapshot_truncated')
    files={}
    stream=[]
    for i,line in enumerate(raw.splitlines(),1):
        obj=parse(line)
        r=obj['observation']
        need(r['seq']==i and r['backend']=='B'and 'evidence'not in r,'snapshot_order')
        if r['applied']is True:
            e=obj['proof']
            network=e['network_policy']
            cnp=e['policy']
            n=network['metadata']
            c=cnp['metadata']
            selector=cnp['spec']['endpointSelector']
            work=selector['matchLabels']['trg31.io/target']
            need(network['kind']=='NetworkPolicy'and network['apiVersion']=='networking.k8s.io/v1'and
                 n['namespace']==p['namespace']and n['uid']and n['resourceVersion']and
                 n['name']=='trustgap-quarantine-'+work and n['labels']==c['labels']and
                 not n.get('deletionTimestamp')and n['ownerReferences']==c['ownerReferences']and
                 network['spec']==dict(podSelector=selector,policyTypes=['Ingress','Egress']),'network_policy')
            endpoint=e['endpoint']
            cep=e['cep']
            st=cep['status']
            owner,=cep['metadata']['ownerReferences']
            target=p['peers']['target']
            need(cep['kind']=='CiliumEndpoint'and cep['metadata']['uid']==endpoint['cep_uid']and
                 cep['metadata']['namespace']==p['namespace']and cep['metadata']['name']==target['name']and
                 owner['kind']=='Pod'and owner['uid']==target['uid']and owner['name']==target['name']and
                 st['id']==endpoint['id']and st['identity']['id']==endpoint['identity']and st['state']=='ready'and
                 st['external-identifiers']['cni-attachment-id']==endpoint['attachment']and
                 [a['ipv4']for a in st['networking']['addressing']if a.get('ipv4')]==[target['ip']],'cep')
            active=e['endpoint_raw']['status']
            realized=active['policy']['realized']
            need(active['state']=='ready'and active['identity']['id']==endpoint['identity']and
                 active['external-identifiers']['cni-attachment-id']==endpoint['attachment']and
                 realized['policy-revision']==endpoint['revision']and realized['policy-enabled']=='both'and
                 active['policy']['spec']==realized,'endpoint_raw')
            r['evidence']='b-proof-'+str(i)+'.json'
            files[r['evidence']]=text_bytes(e)+b'\n'
        stream.append(text_bytes(r)+b'\n')
    files['b-policy.jsonl']=b''.join(stream)
    return files

def main(src,out):
    from verify import Clock,series,kernel,Bundle,b_policy
    out.mkdir()
    outputs={}
    try:
        p=plan_ok(parse((src/'plan.json').read_bytes()))
        clk=Clock()
        raw=(src/'controller.jsonl').read_bytes()
        x=trace(p,raw,clk,p['generation']if p['backend']=='A'else None)
        outputs['decision.json']=text_bytes(x)+b'\n'
        if p['backend']=='B':
            values=b_files(p,(src/'b-snapshots.jsonl').read_bytes())
            class Projection:
                def load(self,name):return values[name]
            obs=[parse(v)for v in values['b-policy.jsonl'].splitlines()]
            active=[v for v in obs if v['applied']is True]
            need(active and active[0]['generation']==x['generation'],'realization_missing')
            for r in active:b_policy(Projection(),p,r)
            outputs.update(values)
        status=dict(status='projected',clock=clk.check(),outputs=sorted(outputs))
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OSError)as exc:
        status=dict(status='inconclusive',error=type(exc).__name__,reason=str(exc)if type(exc)is ValueError and
                    str(exc).replace('_','').isalpha()and len(str(exc))<48 else 'projection_incomplete')
    else:
        for name,value in outputs.items():
            with (out/name).open('xb')as f:f.write(value)
    with (out/'projection.json').open('xb')as f:f.write(text_bytes(status)+b'\n')
    return 0 if status['status']=='projected'else 2

if __name__=='__main__':
    sys.exit(main(*map(Path,sys.argv[1:])))

