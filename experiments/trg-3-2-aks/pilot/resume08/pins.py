"""Verify retained pin metadata, not attachment. Inputs and observation remain private."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import re
import sys
import types
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import run as u
from run import need,one,load,read,sha,UID,C06,C08
path=u.PILOT/'direct'/'inspect_pair'/'compare.py'
pair=types.ModuleType('two_inventories')
pair.__file__=str(path)
exec(compile(u.source(path,'7113aba033c062f1dd275475053c802056b5085d212d041c163229b8687185fe'),str(path),'exec'),pair.__dict__)

def observer(n):
    need(n in (3,4),'count')
    body=pair.source().split('prior, target = os.environ')[0]
    body=one(body,'C04 and C05 metadata only.', 'Retained pilot pin metadata only.')
    body=one(body,'sorted([prior, target])','sorted(history)')
    body=one(body,'if names!=[target]:raise ValueError', 'if sorted(names)!=sorted(history[1:]):raise ValueError')
    body=one(body,"f=os.stat(target,dir_fd=fd,follow_symlinks=False)",'''for marker in history[1:]:
                    meta=os.stat(marker,dir_fd=fd,follow_symlinks=False)
                    if not (stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and stat.S_IMODE(meta.st_mode)==0o444
                            and meta.st_nlink==1 and meta.st_size==len(marker)+1):
                        raise ValueError('gate metadata')
                f=os.stat(target,dir_fd=fd,follow_symlinks=False)''')
    body+='''history=os.environ["PIN_UIDS"].split(",")
if len(set(history))!=len(history) or len(history)!='''+str(n)+''' or not all(re.fullmatch(UID,x) for x in history):
    raise ValueError("identity")
prior,target=history[0],history[-1]
def sample():
    with open('/proc/sys/kernel/random/boot_id',encoding='ascii') as f:
        if f.read().strip()!=os.environ['EXPECTED_BOOT']:
            raise ValueError('boot')
    return [inspect(mounts(),uid) for uid in history]
r=dict(version='metadata-history-v1',boot=os.environ['EXPECTED_BOOT'],start=time.monotonic_ns())
r["first"]=sample()
time.sleep(1)
r["second"]=sample()
r["end"]=time.monotonic_ns()
print(json.dumps(r,separators=(',',':')))
'''
    compile(body,'observer08','exec')
    return body

def extra(rows,t,obs,code):
    need(obs['archives_sha256'] and obs['probe_sha256']==sha(code) and
         obs['retirement']=='not-certified' and obs['retry']==t['attempt'] and
         obs['pod'] not in t['prior_pods'] and t['prior_pods']==[k['pod']for k in rows] and
         obs['boot']==rows[-1]['boot'] and obs['run']==rows[-1]['run'] and obs['image']==rows[-1]['image'] and
         obs['hold']['read_only_cgroup_spec'] is obs['hold']['host_path_bound_to_target'] is True,'history')
    p=obs['probe']
    need(p['first']==p['second'] and p['retained_inventory_verified'] is p['boot_verified'] is True and
         p['empty_verified'] is p['programs_verified'] is p['pins_removed'] is False and
         p['links_detached']==p['cgroup_removed']=='unknown' and
         rows[-1]['probe']['end_ns']<p['start_ns']<p['end_ns'],'status')
    a=rows[-1]['probe']['first']
    b=p['first']
    folder=b['pins']['trg32']
    leaf=folder['pod']
    need(folder['count']==len(rows)+1 and folder['pod_uid']==obs['pod'] and
         folder['prior_uid']==','.join(t['prior_pods']) and folder['prior_unopened'] is True and
         leaf['entries']==pair.SIX and leaf['count']==6 and re.fullmatch(pair.SHA,leaf['inventory_sha256']) and
         b['gates']['count']==len(rows) and b['gates']['gate_uid']==obs['pod'] and b['gates']['marker_verified'] is True and
         b['state']['count']==b['pins']['count']==1 and b['state']['durable_candidate'] is True and
         b['pins']['fs']=='bpf' and all(m['secure'] is m['ro'] is True for m in b.values()) and
         folder['secure'] is leaf['secure'] is True,'inventory')
    for prev,new in [(a[k],b[k])for k in ('pins','gates','state')]+[(a['pins']['trg32'],folder)]:
        need(all(prev[k]==new[k]for k in ('device','inode','uid','mode','secure')),'different host root')
    rows.append(obs)

def history(d,after=None):
    need(d.name==C06+'-run','prior')
    j=lambda n:u.render.read(n)
    c4=d.parent/'trg32-pilot-c-04-run'
    c5=d.parent/'trg32-pilot-c-05-run'
    z=read(c4/'log-failure'/'inventory04.json',64000)
    y=read(c5/'reassembled'/'close-c05'/'inventory05.json',64000)
    x=read(d/'reassembled'/'close-c06'/'inventory06.json',64000)
    av,bv,cv=map(load,(z,y,x))
    prev=read(c5/'retry.json',65536)
    now=read(d/'retry.json',65536)
    inv=j(d/'inventory.json')
    need(sha(z)==load(prev)['inventory_sha256'] and sha(y)==u.p.ROOT[2] and
         sha(x)==u.C06_SHA[2] and sha(prev)==bv['retry_sha256'] and sha(now)==cv['retry_sha256']
         and load(now)['inventory_sha256']==sha(y) and load(now)['prior_retry_sha256']==sha(prev)
         and inv==j(c5/'inventory.json')==j(c4/'inventory.json'),'earlier inventories')
    pair.check(av,bv,load(prev),inv)
    rows=[av,bv]
    pending=importlib.util.spec_from_file_location('pending_inventory',u.OLD/'withdraw.py')
    w=importlib.util.module_from_spec(pending)
    pending.loader.exec_module(w)
    extra(rows,load(now),cv,w.retained(C06)['inspect_pins.py'])
    if after:
        spec=importlib.util.spec_from_file_location('closure08',HERE/'withdraw.py')
        latest=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(latest)
        current=d.parent/(C08+'-run')
        path=current/'reassembled'/'close-c08'
        need(not (path/'retire.json').exists(),'conflicting native retirement')
        receipt=read(path/'inventory08.json',65536)
        u.archive.checked_digest(receipt,after)
        row=load(receipt)
        retry=read(current/'retry.json',65536)
        t=load(retry)
        need(row['retry_sha256']==sha(retry) and t['prior_retry_sha256']==sha(now) and t['prior_generation']==197 and
             t['inventory_sha256']==sha(x) and t['attempt']==C08 and t['restore_sha256']==u.C07_SHA[2] and
             t['agent'].endswith(u.AGENT) and j(current/'inventory.json')==inv,'C08 lineage')
        extra(rows,t,row,latest.helpers().retained(C08)['inspect_pins.py'])
    need(len({v['probe']['first']['pins']['trg32']['pod']['inode']for v in rows})==len(rows),'alias')
    return rows

def match(rows,report):
    need(report['version']=='metadata-history-v1' and report['boot']==rows[-1]['boot'] and
         type(report['start'])==type(report['end'])==int and report['end']-report['start']>=10**9 and
         report['first']==report['second'] and len(report['first'])==len(rows),'unstable')
    for row,observed in zip(rows,report['first']):
        expected=copy.deepcopy(rows[-1]['probe']['first'])
        root=expected['pins']['trg32']
        del root['prior_uid'],root['prior_unopened']
        root['pod_uid']=row['pod']
        root['pod']=row['probe']['first']['pins']['trg32']['pod']
        need(observed==expected,'unexpected metadata')

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--prior',type=Path,required=True)
    cli.add_argument('--after',nargs=2,help='only if C08 also has a sealed, retained inventory')
    mode=cli.add_mutually_exclusive_group()
    mode.add_argument('--observer',action='store_true')
    mode.add_argument('--observed',type=Path)
    opt=cli.parse_args()
    rows=history(opt.prior,opt.after)
    if opt.observer:
        print(observer(len(rows)),end='')
    else:
        if opt.observed:match(rows,load(read(opt.observed,100000)))
        print(json.dumps(dict(archived_lineage=True,retained_directories=len(rows),
             archived_entries=sum(row['probe']['first']['pins']['trg32']['pod']['count']for row in rows),
             metadata_rechecked=bool(opt.observed),links_detached='unknown',cgroup_removed='unknown',
             programs_verified=False,retirement='not-certified')))
