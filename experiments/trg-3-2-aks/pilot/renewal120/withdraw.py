"""Private C10 retirement. Reuse C08 predicates, accounting for the retained C08 directory and the idle B deployment."""
from pathlib import Path
import argparse, sys, json
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import launch10 as a
from launch10 import prep,mod,one,need
BASE=HERE.parent/'resume08'
def helper():
    path=BASE/'withdraw.py'
    s=prep.pinned(path,'500f1bc331735cd51731b99680d5afd982655c51a28f2d8ccdf3f27bf4a54843')
    s=s[:s.index('    verify=m.private')]+'    return m\n'
    s=one(s,'.continuation_of=="{C06}" and .interrupted=="{C07}" and .prior_generation==197',
          '.continuation_of=="{C06}" and .prior_generation==233')
    s=s.replace('renewal2','renewal120')
    s=s.replace("'parent_count=4'","'parent_count=5'").replace("'gate_count=3'","'gate_count=4'").replace("'count=3'","'count=4'")
    s=one(s,"{36},[0-9a-f-]{36},[0-9a-f-]{36}$ ]]'", "{36},[0-9a-f-]{36},[0-9a-f-]{36},[0-9a-f-]{36}$ ]]'")
    s=one(s,"tr=scoped(HERE/'transport.py','transport08')","tr=loader10")
    q=mod(path,s).helpers()
    q.loader10=a
    q.C06=a.C08
    q.C08=a.C10
    old=q.private
    def verify(d,cluster,copies):
        need(all((d/k).read_bytes()==v for k,v in a.bound(d).items()),'closure prefix')
        return old(d,cluster,copies)
    q.private=verify
    native=q.native
    def scripts(d,k,attempt):
        s=native(d,k,attempt)
        if k=='close-snapshot.sh':
            s=one(s,b'or .kind=="Pod" or .kind=="ReplicaSet"',
              b'or .kind=="Pod" or .kind=="ReplicaSet" or (.kind=="Deployment" and .metadata.name=="target-b" and .metadata.labels["trg32.io/pilot"]=="trg32-pilot-c-09")')
        return s
    q.native=scripts
    retained=q.retained
    def kept(attempt):
        files=retained(attempt)
        for k in ('inspect.sh','access.sh'):
            files[k]=one(files[k],b'[.[]|select(.kind=="ReplicaSet")] as $sets |',b'''
 [.[]|select(.kind=="Deployment" and .name=="target-b" and .replicas==0 and .deleted==null)] as $sibling |
 select(($sibling|length)==1 and $sibling[0].labels["trg32.io/pilot"]=="trg32-pilot-c-09")|
 select(all(.[]|select(.kind=="ReplicaSet" and .owner[0].uid!=$i[0].workload_uid);
  .deleted==null and .replicas==0 and (.ready//0)==0 and (.owner|length)==1 and .owner[0].kind=="Deployment" and
  .owner[0].name=="target-b" and .owner[0].controller==true and .owner[0].uid==$sibling[0].uid))|
 [.[]|select(.kind=="ReplicaSet" and .owner[0].uid==$i[0].workload_uid)] as $sets |''')
        return files
    q.retained=kept
    return q

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--stage',choices=['snapshot','quiesce','access','inspect','kept'],required=True)
    cli.add_argument('--directory',type=Path,required=True)
    cli.add_argument('--cluster-uid',required=True)
    cli.add_argument('--finish',action='store_true')
    for k in ('copies','snap','retire','inventory'):
        cli.add_argument('--'+k,nargs=2,required=k=='copies',default=[])
    print(json.dumps(helper().prepare(cli.parse_args())))
