"""Collecte hôte sur un nœud et un conteneur préalablement autorisés. Aucune opération de mutation."""
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from evidence import NS,clock,mono,need,parse,plan_ok,sha,text_bytes,until

def hex64(s):
    return isinstance(s,str)and re.fullmatch('[a-f0-9]{64}',s)

def exec_read(node,*argv):
    need(hex64(node)and argv[0]in ('crictl','cat','stat'),'command')
    result=subprocess.run(['docker','exec',node,*argv],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,timeout=1.5,check=True)
    need(len(result.stdout)<=4*1024*1024,'size')
    return result.stdout.decode('utf-8')

def proc_stat(x,pid):
    need(x.startswith(str(pid)+' ('),'pid')
    fields=x.rsplit(')',1)[1].split()
    need(fields[0]not in ('X','Z'),'dead')
    return int(fields[19])

def paths(body,uid,cid):
    path,=[s[3:]for s in body.splitlines()if s.startswith('0::')]
    parts=path.strip('/').split('/')
    need(path.startswith('/') and len(parts)>=3 and all(re.fullmatch('[A-Za-z0-9_-]+(?:[.](?:slice|scope))?',a)for a in parts),'path')
    pod=parts[-2].replace('_','-')
    need(parts[0]in ('kubepods','kubepods.slice')and (pod=='pod'+uid or pod.endswith('-pod'+uid+'.slice')),'pod_path')
    need(parts[-1]in (cid,'cri-containerd-'+cid+'.scope'),'app_path')
    app='/sys/fs/cgroup/'+('/'.join(parts))
    return app.rsplit('/',1)[0],app

def inspect(node,cid,target):
    q=parse(exec_read(node,'crictl','inspect','--output','json',cid))
    s=q['status']
    labels=s['labels']
    need(s['id']==cid and labels['io.kubernetes.pod.uid']==target['uid'] and
         labels['io.kubernetes.pod.name']==target['name']and labels['io.kubernetes.pod.namespace']=='trg31-protected','cri_identity')
    if s['state']=='CONTAINER_EXITED':
        need(int(s['finishedAt'])>0,'exit')
        return dict(running=False,finished_ns=int(s['finishedAt']),exit_code=int(s['exitCode']))
    need(s['state']=='CONTAINER_RUNNING','state')
    pid=int(q['info']['pid'])
    need(pid>1,'pid')
    base='/proc/'+str(pid)
    raw=exec_read(node,'cat',base+'/stat',base+'/cgroup')
    start=proc_stat(raw,pid)
    pod,app=paths(raw,target['uid'],cid)
    ids=exec_read(node,'stat','-L','-c','%i',pod,app,base+'/exe').splitlines()
    cg,leaf,exe=map(int,ids)
    fields=exec_read(node,'cat',base+'/stat',app+'/cgroup.procs').splitlines()
    need(start==proc_stat(fields[0],pid),'pid_reuse')
    procs=sorted(int(v)for v in fields[1:])
    need(pid in procs and len(procs)<=128,'members')
    return dict(running=True,pid=pid,start_ticks=start,exe_inode=exe,cgroup_id=cg,app_cgroup_id=leaf,procs=procs)

def main(path,node,cid):
    need(hex64(node)and hex64(cid),'full_ids')
    p=plan_ok(parse(Path(path).read_bytes()))
    need(p['namespace']=='trg31-protected','namespace')
    target=p['peers']['target']
    anchor=clock()
    t=mono(anchor)+p['start_ns']-anchor['utc']
    need(time.monotonic_ns()<t,'late_runtime')
    boot=exec_read(node,'cat','/proc/sys/kernel/random/boot_id').strip()
    need(boot==Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'boot_id')
    session=secrets.token_hex(16)
    for seq in range(1,p['duration_s']*2+2):
        until(t+(seq-1)*NS//2)
        c=clock()
        row=dict(plan=sha(text_bytes(p)),session=session,seq=seq,node=target['node'],boot_id=boot,pod_uid=target['uid'],
                 container_id=cid,mono_lo_ns=c['lo'],mono_hi_ns=c['hi'],utc_ns=c['utc'],observed=False)
        try:
            row.update(inspect(node,cid,target))
            row['observed']=True
        except Exception as exc:
            row['error']=type(exc).__name__
        row['end']=clock()
        sys.stdout.buffer.write(text_bytes(row)+b'\n')
        sys.stdout.buffer.flush()
        if 'error'in row or mono(row['end'])-mono(c)>NS:
            sys.exit(3)

if __name__=='__main__':
    try:
        main(*sys.argv[1:])
    except Exception as exc:
        print(type(exc).__name__,file=sys.stderr)
        sys.exit(3)

