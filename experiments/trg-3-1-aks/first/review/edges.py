"""Supplementary Q1 boundary counts. Uses the independent audit.py reader on both private replicas."""
def supplement():
    global STAGE
    STAGE="manifest"
    op=read("opening.json")
    b=read("result.json")
    need(sha(op)=='6918de9aa4d6d0430f16fafab479fc161e42bbf4ae9584cf78bbc9bc1d631564')
    need(sha(b)=='af1ffcd6a522aeb8f2c753f7f1be8b2440821891288c75fa146238866d50999b')
    z=decode(b);events=[];marks=[];out={}
    need(z['completed'] and z['scope']=='aks-q1-trg31-signed' and not z['in_matrix'])
    for i,rec in enumerate(z['parts']):
        need(rec['name']=='part-%03d.json.gz'%i)
        raw=read(rec['name'])
        need(sha(raw)==rec['sha256'] and len(raw)==rec['bytes'])
        part=decode(gzip.GzipFile(fileobj=io.BytesIO(raw)).read(4194305))
        need(part['first']==len(events) and part['marks'][:len(marks)]==marks)
        events.extend(part['events']);marks=part['marks']
    STAGE="clocks"
    need(len(events)==z['events'] and len(marks)==z['marked'])
    pre={x['role']:x['identity'] for x in part['aux'] if x['control']=='pre'}
    need(all(pre['client'][key]==pre['collector'][key] for key in ('boot','time_ns')))
    def items(label):return [m['item'] for m in marks if m['label']==label]
    d=items('appraisal')
    need(d[-2]['decision']['State']=='REVOKED' and d[-1]['decision']['State']=='TRUSTED')
    t0=(d[-2]['before'][0],d[-2]['after'][2])
    end=d[-1]['before'][0]
    block,=items('block');restore,=items('restore')
    change=block['events'][4]
    patch=(change['before']['lo_ns'],change['after']['hi_ns'])
    need(change['status']==200 and change['verb']=='PATCH' and t0[1]<patch[0]<patch[1]<end)
    need(change['uid_sha256']==restore['events'][4]['uid_sha256'])
    def rel(pt,origin):return [pt["mono_lo_ns"]-origin[1],pt["mono_hi_ns"]-origin[0]]
    def success(x):return x['status'] in ('ok','late')
    out=dict(sha=sha(b),unit='ns',event_count=len(events),n_marks=len(marks),copies=2,flows={},
        reference_revision=REVISION,decision_width=t0[1]-t0[0],patch_width=patch[1]-patch[0],
        decision_to_patch=[patch[0]-t0[1],patch[1]-t0[0]],generations=[x['decision']['Generation'] for x in d],
        from_decision_to_reauthorization=[end-t0[1],d[-1]['after'][2]-t0[0]])
    STAGE='events'
    for i,name in enumerate(('target_new','witness_new','target_keep','witness_keep')):
        xs=[x for x in events if x['role']=='client' and x['event']=='sample' and x['flow']==name]
        need([x['number'] for x in xs]==list(range(i+1,2081,4)) and all(x['attempted'] for x in xs))
        peer=name.split('_')[0]
        need(all(x['peer_uid_sha256']==pre[peer]['uid'] for x in xs))
        sent={x['number'] for x in events if x['role']==peer and x['event']=='responded'}
        got={x['number'] for x in events if x['role']==peer and x['event']=='received'}
        need(all(x['number'] in got and x['number'] in sent for x in xs if success(x)))
        prior=[x for x in xs if success(x) and x['received']['mono_hi_ns']<end]
        last=prior[-1]
        info=dict(samples=len(xs),successful=sum(success(x) for x in xs),last_id=last['number'],
             last_reply_decision=rel(last['received'],t0),last_reply_patch=rel(last['received'],patch))
        for label,origin in (('decision',t0),('patch',patch)):
            a=[x for x in xs if origin[1]<=x['start']['mono_lo_ns']<=x['end']['mono_hi_ns']<end]
            info[label]=dict(complete=len(a),ok=sum(success(x) for x in a),timeouts=sum(x['status']=='timeout' for x in a),
              sent_ok=sum(success(x) and x['send_start']['mono_lo_ns']>=origin[1] for x in prior),
              received_ok=sum(x['received']['mono_lo_ns']>=origin[1] for x in prior),
              uncertain_start=sum(x['start']['mono_lo_ns']<=origin[1] and x['start']['mono_hi_ns']>=origin[0] for x in xs))
        boundary=[x for x in xs if t0[0]-250000000<=x['start']['mono_lo_ns']<patch[1]+600000000]
        info['edge']=[dict(id=x['number'],status=x['status'],phase=x['phase'],fresh=x['fresh'],original=x['client_conn']==1,
             start_d=rel(x['start'],t0),start_p=rel(x['start'],patch),end_p=rel(x['end'],patch),
             at_server=x['number'] in got,reply=x['number'] in sent) for x in boundary]
        a=[x for x in xs if block['ended']['hi_ns']<=x['start']['mono_lo_ns'] and x['end']['mono_hi_ns']<block['ended']['hi_ns']+60000000000]
        need(len(a)==z['observation']['flows'][name]['blocked']['complete'])
        for j in range(len(a)-4):
            q=a[j:j+5]
            if all(x['status']=='timeout' for x in q) and all(0<y['start']['mono_hi_ns']-x['start']['mono_lo_ns']<=500000000 and y['tick']==x['tick']+1 for x,y in zip(q,q[1:])):
                info.update(five_id=q[0]['number'],first5_d=rel(q[0]['start'],t0),first5_p=rel(q[0]['start'],patch),
                    confirm_d=rel(q[-1]['end'],t0),confirm_p=rel(q[-1]['end'],patch))
                break
        out['flows'][name]=info
    return out

try:
    BLOB=msi("https://storage.azure.com/")
    print("Q1REVIEW",json.dumps(supplement(),sort_keys=True,separators=(',',':')))
except Exception as exc:
    import traceback
    print("Q1ERROR",STAGE,type(exc).__name__,traceback.extract_tb(exc.__traceback__)[-1].lineno)
    raise RuntimeError(STAGE) from None
