    if not r["completed"]:
        STAGE='causes'
        out.update(calibration=r.get('calibration'),samples=sum(e.get('event')=='sample' for e in events),
                   observed_states=[],snapshots=[],claims=[],calibration_only=all(e.get('calibration') for e in events))
        for d in entries('transition'):
            need(d['state'] in ('TRUSTED','REVOKED','DEGRADED','UNTRUSTED','UNKNOWN','Unknown'))
            out['observed_states'].append(dict(state=d['state'],seq=d['generation'],rv_hash=sha(d['assessmentRV'].encode()),
                uid_hash=sha(d['assessmentUID'].encode()),workload_hash=sha(d['workloadUID'].encode()),utc=str(d['utc_ns'])))
        for d in entries('initial')+entries('snapshot'):
            need(d['state'] in ('TRUSTED','REVOKED','UNTRUSTED','DEGRADED','Unknown','UNKNOWN'))
            out['snapshots'].append({k:d[k] for k in ('policy','label','state','rv_sha256','uid_sha256','workload_uid_sha256','generation','observed_generation')})
        for d in entries('publication'):
            z=d['statement'];b=base64.b64decode(z['payload_b64'],validate=True)
            need(decode(b)==z['statement'] and sha(b)==z['payload_sha256'] and d['key']==z['signing_key_b64'])
            need(d['command'] in ('trusted','revoked') and decode(b)['status']==d['command'])
            out['claims'].append(dict(state=d['command'],verified=signature(d['key'],z['signature_b64'],b)))
        out['pre_ns']=r.get('pre_ns')
        out['event_counts']=dict(collections.Counter(e['event'] for e in events if re.fullmatch('[a-z_]+',e['event'])))
        out['chain']=[z['label'] for z in marks if re.fullmatch('[a-z_]+',z['label'])]
        return out
