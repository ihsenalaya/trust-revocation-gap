"""Recheck restored T0/T1/T2 in each run on its own selected worker.

These spans are after full signed private replay. In particular, the journal
*acknowledgement* is a response timestamp, not the instant of storage commit.
A signed difference to a GET can be negative when the response races the read.
"""
from pathlib import Path
import base64,csv,hashlib,io,json,sys,tarfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import review21
need=review21.need

def spans(n,folder,t):
    need(n in (19,20,21,22) and t['trial']==f'C{n}' and
         folder.name==f'trg32-pilot-c-{n}-run' and not folder.is_symlink(),'trial')
    raw=(folder/'reassembled/capture.tgz').read_bytes()
    receipt=json.loads((folder/'replayed-mixed.json').read_bytes())
    need(receipt['verified_archive'] is True and receipt['attempt']==t['trial'] and
         hashlib.sha256(raw).hexdigest()==receipt['archive_sha256']==t['archive'] and
         receipt['live120']['signed_transitions']==t['transitions'] and
         (n>=21 or t['archive']==review21.ARCHIVES[n+2]),'capture')
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as arc:
        def file(k):
            m,=[z for z in arc if z.name.removeprefix('./')==k]
            need(m.isreg() and not m.issparse() and m.size<=128*1024**2,'file')
            return arc.extractfile(m).read()
        inv=json.loads(file('inventory.json'))
        cfg=json.loads(file('settings.json'))
        key=Ed25519PublicKey.from_public_bytes(base64.b64decode(cfg['agent_public'],validate=True))
        frames=[]
        for line in file('agent.jsonl').splitlines():
            item=json.loads(line)
            payload=base64.b64decode(item['payload'],validate=True)
            key.verify(base64.b64decode(item['signature'],validate=True),payload)
            frames.append(json.loads(payload))
        events=[json.loads(line) for line in file('controller.jsonl').splitlines() if line.startswith(b'{')]
    v=t['transitions']
    restored=v['restored']
    decisions=[x for x in events if x['event']=='trg31_decision' and x['state']=='TRUSTED'
               and x['generation']>v['initial']['generation']]
    first=decisions[0]
    g=restored['generation']
    a,=[x for x in frames if x['seq']==restored['seq']]
    j,=[x for x in events if x['event']=='trg32_journal_commit' and x['generation']==g]
    need(a['generation']==g and first['generation']<=g<v['final']['generation'] and
         a['allow'] and a['applied'] and a['updated'] and not (a['expired'] or a['pending']) and
         a['record_sha256']==j['record_sha256']==hashlib.sha256(j['data']['record'].encode()).hexdigest() and
         a['run']==cfg['run']==inv['run']==folder.name[:-4] and
         a['boot_id']==inv['boots'][0] and a['node']==inv['nodes'][0] and
         len(frames)==t['agent_records'],'restored frame')
    lo,hi=first['mono_before_ns'],first['mono_after_ns']
    start,end=a['requested_mono_ns'],a['received_mono_ns']
    left,right=a['active_lo_ns'],a['active_hi_ns']
    ack=j['post']
    need(0<lo<=hi and 0<start<=end<=left<=right and 0<ack[0]<=ack[2] and
         [end-hi,end-lo]==restored['T1_ns'] and [left-hi,right-lo]==restored['T2_ns'],'signed span')
    row=dict(trial=t['trial'],archive=t['archive'],decision_generation=first['generation'],
             active_generation=g,decision_to_active_ack_lo_ns=ack[0]-hi,decision_to_active_ack_hi_ns=ack[2]-lo,
             active_ack_to_read_lo_ns=start-ack[2],active_ack_to_read_hi_ns=start-ack[0],
             read_ns=end-start,read_end_to_map_lo_ns=left-end,read_end_to_map_hi_ns=right-end,
             decision_to_map_lo_ns=left-hi,decision_to_map_hi_ns=right-lo)
    for k in ('from_restored_decision','from_restored_activation'):
        scope=receipt['live120']['target'][k]
        need(scope['failed']+scope['ok']==scope['n'],'window')
        for field in ('n','ok','failed'):
            row[k+'_'+field]=scope[field]
    return row

def pair(n,d,t):
    need(n in (21,22),'scope')
    ref=n-2
    old=HERE.parents[1]/'recover19/audit'/f'C{ref}'/'timing.json'
    rows=[spans(ref,d.parent/f'trg32-pilot-c-{ref}-run',json.loads(old.read_bytes())),
          spans(n,d,t)]
    buf=io.StringIO()
    w=csv.DictWriter(buf,list(rows[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue().encode('ascii')

def application_window(rows,start,stop):
    parts=[x for x in rows if start<=int(x['seq'])<=stop]
    need([int(x['seq']) for x in parts]==list(range(start,stop+1)),'contiguous slots')
    good=[x for x in parts if x['outcome']=='ok']
    served=[x for x in good if x['accepted']==x['executed']=='1']
    eligible=[x for x in parts if x['current_eligible']=='1' and x['boundary']=='0']
    return dict(first_seq=start,last_seq=stop,n=len(parts),transport_ok=len(good),
                successful_execution=len(served),eligible=len(eligible),
                eligible_served=sum(x['accepted']==x['executed']=='1' and x['outcome']=='ok' for x in eligible),
                stale_echoes=sum(x['decision']=='stale_generation' for x in good),
                first_executed_ok_seq=int(served[0]['seq']) if served else None)

def availability(n,d):
    """Same 5 ms margins and endpoints as live120, plus application evidence."""
    # detail.py also imports a module named compare. Bind only this pilot's reader.
    import importlib.util
    spec=importlib.util.spec_from_file_location('reauth21_compare',HERE/'compare.py')
    compare=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compare)
    report=[]
    for q in (n-2,n):
        folder=d.parent/f'trg32-pilot-c-{q}-run'
        trial,summary,rows,_=compare.trial(q)
        rc=json.loads((folder/'replayed-mixed.json').read_bytes())
        need(rc['verified_archive'] and rc['attempt']==f'C{q}' and
             rc['archive_sha256']==summary['archive'],'private continuity')
        live=rc['live120']
        raw=(folder/'reassembled/capture.tgz').read_bytes()
        need(hashlib.sha256(raw).hexdigest()==summary['archive'],'private capture')
        with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as arc:
            def file(k):
                member,=[x for x in arc if x.name.removeprefix('./')==k]
                need(member.isreg() and not member.issparse() and member.size<=128*1024**2,'file')
                return arc.extractfile(member).read()
            origin=json.loads(file('plan.json'))['start_ns']
            a,b=(origin+live['intervals_ns_from_plan'][k] for k in ('restored','final'))
            for role,dst in (('client','target'),('target','client')):
                entries=[json.loads(line) for line in file(role+'.jsonl').splitlines()]
                for mode in ('new','persistent'):
                    seqs={'attempt':{},'result':{}}
                    for e in entries:
                        if e['kind'] not in seqs:continue
                        data=e['data']
                        m=data['message']
                        if (m['src'],m['dst'],m['mode'])!=(role,dst,mode):continue
                        idx=seqs[e['kind']]
                        need(m['seq'] not in idx and m['run']==folder.name[:-4],'sender slots')
                        idx[m['seq']]=data
                    flow=role+'_'+dst+'_'+mode
                    ref=live['streams'][flow]
                    src=[x for x in rows if x['src']==role and x['dst']==dst and x['mode']==mode]
                    attempts,results=seqs['attempt'],seqs['result']
                    need(len(src)==864 and set(attempts)==set(results)==set(range(864)) and
                         all(x['outcome']==results[int(x['seq'])]['outcome'] for x in src),'flow coverage')
                    eligible=[i for i in range(864) if attempts[i]['begin']['utc']>a+5_000_000 and
                              results[i]['when']['utc']<b-5_000_000]
                    data=application_window(src,eligible[0],eligible[-1])
                    ctr=ref['from_restored_decision']
                    need(data['n']==len(eligible)==ctr['n'] and data['transport_ok']==ctr['ok'],'window counts')
                    first=data['first_executed_ok_seq']
                    data['first_executed_ok_result_ns']=results[first]['when']['utc']-a if first is not None else None
                    data['first_transport_ok_result_ns']=ref['first_success_from_restore_ns']
                    report.append(dict(trial=f'C{q}',flow=flow,**data))
    buf=io.StringIO()
    w=csv.DictWriter(buf,list(report[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(report)
    return buf.getvalue().encode('ascii')
