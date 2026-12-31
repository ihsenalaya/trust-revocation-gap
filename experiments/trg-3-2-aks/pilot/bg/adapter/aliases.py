"""Read the six actual Services. Project narrow local aliases and witness policy for separate review."""
from pathlib import Path
from types import SimpleNamespace
import json,re,sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'netguard'))
import paths
from paths import p

def project(run,data):
    p.need(re.fullmatch('[a-z][a-z0-9-]{1,28}[a-z0-9]',run),'scope')
    a=SimpleNamespace(run=run)
    ips=paths.addresses(a,data)
    paths.nr.exact(data['api_destinations'])
    paths.nr.exact(data['webhook_sources'])
    names=sorted(ips)
    def aliases(*roles):
        return [dict(ip=ips[name],hostnames=[name+'.'+p.LAB+'.svc']) for name in roles]
    rules=[
        p.policy(a,p.SYS,'bg-load-witness',p.match(a,'load'),
                 egress=[p.traffic('to',[p.peer(a,'backend',p.LAB)],[8080])]),
        p.policy(a,p.LAB,'bg-backend-witness',p.match(a,'backend'),
                 ingress=[p.traffic('from',[p.peer(a,'load',p.SYS)],[8080])])]
    binding=[(v['metadata']['name'],v['metadata']['uid'],v['metadata']['resourceVersion'],
              v['spec']['clusterIP']) for v in data['services']]
    return dict(run=run,services_sha256=p.hash_value(sorted(binding)),
                hostAliases=aliases(*names),proxy=aliases('blue','green'),
                load=aliases('proxy','backend'),controllers=aliases('backend'),
                witness_candidates=rules,historical_approved=False)

if __name__=='__main__':
    run,=sys.argv[1:]
    print(json.dumps(project(run,json.loads(sys.stdin.buffer.read(),object_pairs_hook=paths.audit.objpairs)),
                     sort_keys=True,separators=(',',':')))
