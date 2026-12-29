"""Instrument variant for a segregated client with private Service routing.
This executable does not target arbitrary hosts. It has no access to the decision API.
"""
import json,sys,os,hashlib,time,socket,ipaddress
from pathlib import Path
src=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(src/'traffic'))
import generator
from generator import s
def resolve(dest,scope):
    s.check(scope=='isolated-cluster-client'and dest in ('stable','backend'),'client scope')
    name,port=('proxy',443)if dest=='stable'else('backend',8080)
    service=name+'.trg31-bg.svc'
    ips={a[-1][0]for a in socket.getaddrinfo(service,port,socket.AF_INET,socket.SOCK_STREAM)}
    s.check(len(ips)==1,'ambiguous service')
    addr=ipaddress.IPv4Address(ips.pop())
    s.check(any(addr in ipaddress.ip_network(r)for r in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')),'private only')
    s.check(str(addr)==inventory[name]['clusterIP']and inventory[name]['uid'],'inventory drift')
    return str(addr),port
def execute(directory,pin,root):
    global inventory
    permit=(directory/'client.json').read_bytes()
    s.check(s.sha(permit)==pin,'client inventory')
    inventory=s.parse(permit)
    s.check(inventory['authorized_disposable']is True and inventory['offline']is True
            and inventory['expires_ns']>=time.time_ns()+120*s.NS,'closed test scope')
    s.check(inventory['proxy']['uid']!=inventory['backend']['uid'],'witness')
    s.check(s.sha((directory/'ingress-ca.crt').read_bytes())==inventory['ca_sha256'],'CA')
    s.run_id(inventory['run'])
    root.mkdir(mode=0o700)
    # Different process, explicitly different scope and resolver. Schedule, socket and content validation are reused.
    s.LOCAL='isolated-cluster-client'
    s.address=resolve
    for d in ('stable','backend'):resolve(d,s.LOCAL)
    plan=dict(scope=s.LOCAL,mode=inventory['mode'],run=inventory['run'],start_ns=time.monotonic_ns()+4*s.NS,
              duration_s=110,external=True,receipt=pin)
    s.check(plan['mode']in ('blue','green','switch'),'mode')
    s.write(root/'plan.json',plan)
    generator.Generator(root,directory).execute()
if __name__=='__main__':
    os.umask(0o077)
    execute(Path(sys.argv[1]),sys.argv[2],Path(sys.argv[3]))
