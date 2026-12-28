from pathlib import Path
import subprocess,os,json,re,shutil,datetime
A=Path(__file__).resolve().parents[1]
def call(*args):return subprocess.check_output(args,text=True).strip()
def volume(p):
    t,u,f=shutil.disk_usage(p)
    return dict(total=t,used=u,available=f)
C=volume('/mnt/c');home=volume(Path.home());work=volume(A)
fs=os.statvfs(A)
b=C['available']//2**20
mem=int(re.search(r'MemAvailable:\s+([0-9]+)',Path('/proc/meminfo').read_text())[1])//1024
print(call('df','-B1','/mnt/c',str(Path.home()),str(A)))
out=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),C=C,home=home,work=work,work_inodes=fs.f_files,work_free_inodes=fs.f_favail,
        docker_context=call('docker','context','show'),docker_running=len(call('docker','ps','-q').splitlines()),memory_MiB=mem,free_C_MiB=b,
        missing_MiB={k:max(0,v-b) for k,v in [('kindnet',4096),('p2',12288),('optional',20480)]},
        remaining_above_floor_MiB=b-1200,minimum_mem_MiB=2000)
print(json.dumps(out,indent=2))
with (A/'export/capacity-final.json').open('x') as f:json.dump(out,f,indent=2)
