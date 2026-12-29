"""Diagnostic non mutant sous la chaîne de verrous de 2.5. N'admet aucun cluster."""
import json,os,sys,hashlib,subprocess,runpy,contextlib,io,time,pathlib
from pathlib import Path
src=Path(sys.argv[1])
if hashlib.sha256(src.read_bytes()).hexdigest()!='a83868cd7362ba2aa7605748ac912bd7dfe8bb67d063f6a52ee3508784efdd89':raise ValueError('parent')
buf=io.StringIO()
with contextlib.redirect_stdout(buf):
 try:runpy.run_path(str(src))
 except SystemExit as exc:
  if exc.code!=75:raise
from src import lab
orig=json.loads(buf.getvalue())
if not(orig['matched']==12 and orig['pending']==0 and orig['containers']==orig['ready_nodes']==3):raise ValueError('cible modifiée')
ids=json.loads(lab.ID_FILE.read_bytes())
ids.pop('system_uid')
def cmd(*args):
 return subprocess.check_output(args,timeout=12,stdin=subprocess.DEVNULL,text=True).strip()
def node(id):
 def get(*args):return cmd('docker','exec',id,*args)
 return dict(kernel=get('uname','-r'),cgroup=get('stat','-fc','%T','/sys/fs/cgroup'),
  btf_size=int(get('stat','-c','%s','/sys/kernel/btf/vmlinux')),bpffs=get('stat','-fc','%T','/sys/fs/bpf'),
  runtime=get('crictl','version').splitlines(),kubelet=get('kubelet','--version'),
  cpu_psi=get('cat','/proc/pressure/cpu').splitlines()[0],
  clocksource=get('cat','/sys/devices/system/clocksource/clocksource0/current_clocksource'),
  current_boot=get('cat','/proc/sys/kernel/random/boot_id')==cmd('cat','/proc/sys/kernel/random/boot_id'),
  timens=get('readlink','/proc/self/ns/time')==cmd('readlink','/proc/self/ns/time'))
print(json.dumps(dict(observed_utc=orig['utc'],admitted=False,host_kernel=cmd('uname','-r'),docker_cgroup=cmd('docker','info','--format','{{.CgroupVersion}}'),
 nodes=[node(i) for n,i in sorted(ids.items())],hook_load='not_authorized_on_divergent_target',clock_resolution_s=time.clock_getres(time.CLOCK_MONOTONIC)),indent=2))
