"""Read cgroup v2 and /proc stat for a sealed allowlist of measured containers only."""
from pathlib import Path
import hashlib,json,os,re,time
now=time.time_ns
mono=time.monotonic_ns
tick=os.sysconf("SC_CLK_TCK")
page=os.sysconf("SC_PAGE_SIZE")
def check(ok):
    if not ok: raise ValueError("process identity or coverage")

def digest(x):
    return hashlib.sha256(x.encode("ascii")).hexdigest()

def group(entry):
    uid,cid=entry["uid"],entry["cid"]
    check(re.fullmatch(r"[a-f0-9-]{36}",uid) and re.fullmatch(r"containerd://[a-f0-9]{64}",cid))
    check(entry["unit"] in {"decision","enforcer","controller","agent","adapter"})
    c=entry["cid"].split("://")[1]
    root=Path("/host-cgroup/kubepods.slice")
    qos=entry["qos"]
    check(qos in ("BestEffort","Burstable","Guaranteed"))
    prefix="kubepods"
    if qos!="Guaranteed":
        prefix+="-"+qos.lower()
        root/=prefix+".slice"
    folder=root/(prefix+"-pod"+uid.replace("-","_")+".slice")/("cri-containerd-"+c+".scope")
    check(folder.is_dir() and folder.resolve(strict=True)==folder)
    return folder

def pids(folder):
    ids=set((folder/"cgroup.procs").read_text().split())
    check(ids and all(i.isdigit() and int(i)>1 for i in ids))
    return ids

def sample(obj):
    folder=group(obj)
    before=pids(folder)
    inode=folder.stat().st_ino
    rows=[]
    for pid in sorted(before):
        check(pid in pids(folder))
        proc=Path("/proc")/pid
        cg=(proc/"cgroup").read_text().strip()
        check(cg.startswith("0::/") and Path(cg).parts[-2:]==folder.parts[-2:])
        raw=(proc/"stat").read_text()
        fields=raw.rsplit(") ",1)[1].split()
        check(raw.split()[0]==pid and fields[0] not in ("Z","X") and pid in pids(folder) and
              (proc/"cgroup").read_text().strip()==cg and inode==folder.stat().st_ino)
        cpu=(int(fields[11])+int(fields[12]))*10**9//tick
        rss=int(fields[21])*page
        check(rss>0 and cpu>=0)
        rows.append(dict(process_sha256=digest(obj["cid"]+"/"+pid+"/"+fields[19]+"/"+str(inode)),
                         cpu_ns=cpu,rss_bytes=rss,identity=digest(obj["cid"]),unit=obj["unit"]))
    check(before==pids(folder))
    return rows

def main():
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    check(boot==os.environ["BOOT_ID"])
    tasks=json.loads(os.environ["ROSTER"])
    check(len(tasks)==len({t["cid"] for t in tasks})<=10)
    start=int(os.environ["START_UTC_NS"])
    origin=mono()+start-now()
    check(origin>mono()+2*10**9)
    for entry in tasks:sample(entry)
    print(json.dumps(dict(pre=True,count=len(tasks),boot=boot,tick=tick,page=page)),flush=True)
    for i in range(81):
        time.sleep(max(0,(origin+i*10**9-mono())/1e9))
        before=now()
        groups=[sample(t) for t in tasks]
        print(json.dumps(dict(seq=i,utc_ns=before,end_ns=now(),processes=sum(groups,[])),separators=(",",":")),flush=True)

if __name__=="__main__":main()
