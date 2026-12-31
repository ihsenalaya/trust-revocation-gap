"""Invoke after fresh.verify or fast.verify on both private copies using the same parameters.
Pass the original loader as audit32, its arguments as args and its verified output as r.
"""
def project(audit32,args,r):
    ver,old,d,result=audit32.unpack(*args)
    import json
    a0=d['t0'][1]; post=[x for x in d["api"] if x["a"][1]>=a0]
    first=next(j for j,x in enumerate(post) if not x['items'])
    assert first >0
    off=lambda t:t-a0
    span=[post[first-1]['a'][1]-d['commit'][1],off(post[first]['b'][1])]
    q=d["restart32"]
    updates=[x for x in map(json.loads,q['instrument']['transport.jsonl'].splitlines()) if x['method']=='PUT' and x['path'].endswith('/trg31-decision')]
    assert updates and all(x['code']==200 for x in updates)
    ls=[updates[-1]['start_ns']-d['commit'][1],off(updates[-1]['headers_ns'])]
    print(json.dumps(dict(api_empty_ns=span,last_put_ns=ls,after_empty_ns=[updates[-1]['start_ns']-post[first]['b'][1],updates[-1]['headers_ns']-post[first-1]['a'][1]],n_put=len(updates),states=[x['public']['data']['operational'] for x in q['snapshots']],decision_width=d['commit'][1]-a0,replacement_test=r['replacement_test'],new_instances=r['new_linux_instances'],new_pods=r['new_api_uids'],restart_test=r['restart_test'],result=r['result_sha256'])))
