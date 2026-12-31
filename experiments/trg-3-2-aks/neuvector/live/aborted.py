"""Recover only the two channels from a pre-opening Unknown incident, never a measurement."""
from pathlib import Path
import json,sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import retirement as T
from retirement import check,decode

def recover(raw,a,b):
    t=T.prepare(raw)
    check(t['phase']=='qualification' and not t['opening'] and t['status']['stage']=='control'
          and t['status']['exit']!=0 and a==b,'not_aborted')
    s=a.decode().strip()
    _,n=json.JSONDecoder().raw_decode(s)
    items=decode(s[:n])['items']
    journal=decode(s[n:].strip())
    r=T.verify_decision(journal['data'],t['scope'],t['created'])
    m=journal['metadata']
    check(m['uid']==t['scope']['JournalUID'] and m['name']==t['run'] and m['namespace']=='trg31-hc-u'
          and not m.get('deletionTimestamp') and r['State']=='Unknown' and r['Generation']==1,'journal')
    byname={x['metadata']['name']:x for x in items}
    check(len(items)==2 and set(byname)=={'trg31-anchor','trg31-decision'},'inventory')
    binding=r['Binding']
    labels={'trg31.io/assessment':binding['AssessmentUID'],'trg31.io/workload':binding['WorkloadUID'],
            'trg31.io/target':'target','trg31.io/manager':'controller31'}
    files=T.L.archive(T.b64(raw['left']),raw['sha256'],t['run'])
    event,=T.L.lines(files['anchors.events.jsonl'])
    anchor=byname['trg31-anchor']
    decision=byname['trg31-decision']['data']
    check(event['type']=='ADDED' and event['object']['metadata']['uid']==anchor['metadata']['uid']
          and event['object']['data']==anchor['data']=={'record':journal['data']['record']},'anchor')
    check(decision['assessmentUID']==binding['AssessmentUID'] and decision['workloadUID']==binding['WorkloadUID']
          and decision['image']==binding['Image'] and decision['backend']=='C' and decision['state']=='Unknown'
          and decision['generation']=='1' and decision['operational']=='pending','channel')
    for item in items:
        meta=item['metadata']
        check(meta['namespace']=='trg31-hc-a' and meta['labels']==labels and T.UID.fullmatch(meta['uid'])
              and meta['resourceVersion'] and not meta.get('deletionTimestamp') and not meta.get('ownerReferences'),'owner')
    return dict(cluster=t['cluster'],ns=t['namespace'],sys=t['journal_namespace'],journal=m['name'],juid=m['uid'],
                jrv=m['resourceVersion'],items=[x['metadata'] for x in items])

if __name__=='__main__':
    d=Path(sys.argv[1])
    doc=recover(decode((d/'dual.json').read_bytes()),*( (d/f'residue{i}.bin').read_bytes() for i in [0,1]))
    with (d/'closed-channel.json').open('xb') as f:f.write(T.pack(doc))
