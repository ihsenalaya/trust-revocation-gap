"""Only after a verified capture. Never export raw Kubernetes or signer identities."""
from pathlib import Path
import argparse
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import authority_check as ac
import traffic_check as check


def export(p, inventory, tag, ctrl, output):
    a=ac.verify(p,p.name[-5].upper(),ac.load(inventory.read_bytes()),tag,ctrl)
    ac.need((p/'clean.txt').read_text().strip()==p.name+' clean','cleanup')
    ac.need(a['detached_observed'] and a['guard_verified'],'observer or guard')
    a['cleanup']='verified'
    rows=lambda role:[ac.load(x) for x in (p/(role+'.log')).read_bytes().splitlines() if x.startswith(b'{')]
    raw={role:rows(role) for role in check.ROLES}
    def tcp():
        result=check.verify(raw, **{k:a[k] for k in ('revoke_ns','deny_hi_ns','grant_ns','allow_lo_ns','allow_hi_ns','run')})
        ac.need(result['at_ns']==a['at_ns'],'clock domain')
        return result
    before=tcp()
    ports={}
    for stream in raw.values():
        for row in stream:
            if row.get('p') is not None:
                row['p']=ports.setdefault(row['p'],len(ports)+1)
    ac.need(tcp()==before,'projection mismatch')
    logs=rows('agent')
    act=[x for x in logs if x.get('k')=='activation'][-1]
    a['direct_link_lookup_denied']=sum(x.get('k')=='lookup_error' and
        'operation not permitted' in x.get('error','') for x in logs)
    a['release_reads']=[{k:x[k] for k in ('ns','op','gets')} for x in logs
        if x.get('k')=='retry38' or x==act]
    ac.need(len(a['release_reads'])==1+a['retry38_n'],'ack')
    a['deny_counters']=act['before']
    a['final_counters']=ac.only(logs,'end')['counts']
    output.mkdir(exist_ok=True)
    out=output/(p.name+'.json')
    payload=json.dumps(dict(authority=a,tcp=raw),sort_keys=True,separators=(',',':'),allow_nan=False)+'\n'
    if out.exists():
        ac.need(out.read_bytes()==payload.encode(),'inconsistent previous export')
    else:
        with out.open('xb') as f:
            f.write(payload.encode())
    print(p.name, before['verdict'],a['raw_sha256'],a['retry38_n'])


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('p',type=Path)
    cli.add_argument('inventory',type=Path)
    cli.add_argument('agent')
    cli.add_argument('controller')
    cli.add_argument('output',type=Path)
    args=cli.parse_args()
    export(args.p,args.inventory,args.agent,args.controller,args.output)
