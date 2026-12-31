"""C07 source-grant failure only. Build a transport bundle without contacting the cluster."""
from pathlib import Path
import argparse
import re
import sys
import io
import tarfile
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'pending'))
from resume import RUN,C06,C07,NAMES,archive,sha,read,encoded,save,load,need,signed

START='b8ee192f3ced5ab6c5d7f740c178a5b260f0f7ed907c1112fc75f522fe1b5fb0'
PIN={
    'settings':'d01fc2ef38b9401206d205603590d7cd95e96122d66094474052da41816ad57f',
    'prefix':'e494aee0f7854b334dc723c868144f88d54f63a1e31a2fc37122b375841ae3fd',
    'basis':'bfdfb4cd273648c1ba04c0760479b828a6ea598ba7b2f8f38f21108e2e5abff6',
    '10-rights':'8495b09749ef56210eb1b41788e338f9b589a2862ea0cca88b86ae52df334c36',
    '30-guard':'9fe400691e7163bbf918af680eebe792dfd55d859efe2267de4d7200246539e5',
    'retry':'9805b6d8ed1593a52fbc1c9221615f29055a67ea5e8642d53d475b75145b277e',
}
def scope(d,copies):
    data=read(d/'log-start'/'capture.tar',400000)
    need(archive.checked_digest(data,copies)==START,'unexpected incident')
    parts={}
    with tarfile.open(mode='r:',fileobj=io.BytesIO(data)) as tf:
        for x in tf:
            if x.name=='.' and x.isdir():continue
            n=x.name.removeprefix('./')
            need(x.isfile() and re.fullmatch('[a-z0-9.-]+',n) and n not in parts,'not an incident file')
            parts[n]=tf.extractfile(x).read()
    need(not {'agent-created.jsonl','commit.json','channel.json','plan.json'}&parts.keys(),'post-activation')
    def item(k):return load(parts[k+'.json'])
    def pinned(k):
        raw=read(d/(k+'.json'),250000)
        need(sha(raw)==PIN[k],'changed input '+k)
        return load(raw)
    cfg,pre,b,rights,guard,t=(pinned(k)for k in PIN)
    inv=pre['inventory']
    need(item('status')==dict(run=RUN,stage='source-grant',exit=3) and item('precheck')==pre
         and item('retry')==t and t['attempt']==C07 and t['continuation_of']==C06,'wrong transition')
    record=signed(pre['journal'],cfg,inv)
    need(record['State']=='REVOKED' and record['Generation']==197 and pre['journal']==b['journal']
         and pre['local']==b['local'] and b['node']==inv['nodes'][1] and cfg['nodes']==inv['nodes'],'authority')
    staged=item('staged')['deployments']
    need(len(staged)==7 and [x['name'] for x in staged]==sorted(x['name']for x in pre['deployments'])
         and all(any(y['name']==x['name'] and y['uid']==x['uid'] and y['ns']==x['ns']
                     and x['generation']==y['generation']+1 for y in pre['deployments'])for x in staged),'ownership')
    target=item('target0')
    need(target['metadata']['uid']==inv['workload_uid'] and target['spec']['replicas']==0 and
         target['spec']['template']['spec']['nodeSelector']['kubernetes.io/hostname']==inv['nodes'][0],'target')
    wh=guard['items'][0]['webhooks'][0]
    wh.update(namespaceSelector=item('guard')['selector'],objectSelector={})
    need(len(rights['items'])==20,'RBAC')
    return dict(run=RUN,attempt=C07,incident=START,inventory=inv,images=cfg['images'],
                journal=b['journal'],local=b['local'],policies=b['policies'],ata=b['ata'],
                deployments=staged,target=target['spec'],rights=rights['items'],webhook=wh,guard=item('guard'),
                probes={n:item('hold-'+n)for n in NAMES},pods={n:item(n)for n in ('webhook','source')})

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dir',required=True,type=Path)
    p.add_argument('--out',required=True,type=Path)
    p.add_argument('--copies',nargs=2,required=True)
    opt=p.parse_args()
    buf=encoded(scope(opt.dir,opt.copies))
    script=(HERE/'withdraw07.sh').read_bytes().replace(b'\r\n',b'\n')
    opt.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    save(opt.out/'scope07.json',buf)
    save(opt.out/'withdraw07.sh',script)
    print('scope',sha(buf),'script',sha(script))
