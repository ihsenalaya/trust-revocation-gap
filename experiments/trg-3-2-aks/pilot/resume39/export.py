"""Private verification of an AKS archive, followed by TCP recheck after projection."""
import hashlib
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import authority39 as ac
import traffic39 as traffic


def export(p, inventory, agent, controller, dest):
    parent=ac.prior()
    a=ac.verify(p,p.name[-5].upper(),parent.load(inventory.read_bytes()),agent,controller)
    ac.require((p/'clean.txt').read_text().strip()==p.name+' clean','cleanup')
    ac.require(a['detached_observed'] and a['guard_verified'],'observer or guard')
    a['cleanup']='verified'
    a['schema']='trg.resume39/authority-v1'
    def rows(role):
        return [parent.load(x) for x in (p/(role+'.log')).read_bytes().splitlines() if x.startswith(b'{')]
    tcp={r:[x for x in rows(r) if x['k']!='hint39'] for r in traffic.ROLES}
    before=traffic.verify(tcp,a,a['hint_ns'])
    ports={}
    for role in traffic.ROLES:
        for x in tcp[role]:
            if x.get('p') is not None:
                x['p']=ports.setdefault(x['p'],len(ports)+1)
    ac.require(traffic.verify(tcp,a,a['hint_ns'])==before,'port pseudonyms')
    logs=rows('agent')
    act=[x for x in logs if x.get('k')=='activation'][-1]
    a['direct_link_lookup_denied']=sum(x.get('k')=='lookup_error' and
        'operation not permitted' in x.get('error','') for x in logs)
    a['release_reads']=[{k:x[k] for k in ('ns','op','gets')} for x in logs
        if x.get('k')=='retry38' or x==act]
    ac.require(len(a['release_reads'])==1+a['retry38_n'],'ack')
    a['deny_counters']=act['before']
    a['final_counters']=parent.only(logs,'end')['counts']
    dest.mkdir(exist_ok=True)
    file=dest/(p.name+'.json')
    payload=(json.dumps(dict(authority=a,tcp=tcp),sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
    if file.exists():
        ac.require(file.read_bytes()==payload,'changed projection')
    else:
        with file.open('xb') as f:
            f.write(payload)
    print(p.name,hashlib.sha256(payload).hexdigest(),before['properties'])
    for row in before['routes']:
        print(row)


if __name__=='__main__':
    p,inv,agent,controller,dest=sys.argv[1:]
    export(Path(p),Path(inv),agent,controller,Path(dest))
