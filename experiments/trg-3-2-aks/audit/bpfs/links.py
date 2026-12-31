"""Read the six pins of one TRG trial. No enumeration, write, update, unpin or lookup by global ID."""
import ctypes as ct
import hashlib, json, os, re, stat, struct, time
ROOT="/trg-read-only"
MAPS=("trg31_lease","trg31_counts")
HOOKS=("trg31_ingress","trg31_egress")
lib=ct.CDLL(None,use_errno=True)
stage="identity"

def need(ok):
    if not ok: raise ValueError(stage)

def bpf(cmd,data):
    # Linux x86_64. Only MAP_LOOKUP_ELEM, OBJ_GET and OBJ_GET_INFO_BY_FD.
    need(cmd in (1,7,15))
    raw=ct.create_string_buffer(data,len(data))
    rc=lib.syscall(321,cmd,ct.byref(raw),len(data))
    if rc<0:raise OSError(ct.get_errno(),stage)
    return rc

def pin(path,readonly):
    name=ct.create_string_buffer(path.encode())
    return bpf(7,struct.pack("<QII",ct.addressof(name),0,8 if readonly else 0))

def info(fd,program=False):
    data=ct.create_string_buffer(256)
    ids=(ct.c_uint32*2)()
    if program:struct.pack_into("<IQ",data,52,2,ct.addressof(ids))
    bpf(15,struct.pack("<IIQ",fd,len(data),ct.addressof(data)))
    return data.raw,list(ids)

def number(data,offset):
    return struct.unpack_from("<I",data,offset)[0]

def lease(fd):
    key=ct.c_uint32(0)
    data=ct.create_string_buffer(464)
    bpf(1,struct.pack("<I4xQQQ",fd,ct.addressof(key),ct.addressof(data),0))
    return data.raw

def sample(base,uid,boot,expect):
    global stage
    stage="uid"
    path=base+"/"+uid
    try:s=os.lstat(path)
    except FileNotFoundError:
        need(expect=="after")
        return {"status":"absent"}
    need(stat.S_ISDIR(s.st_mode) and not s.st_uid and not s.st_mode&0o022)
    fds={}
    try:
        for name in (*MAPS,*HOOKS,*(h+"_prog" for h in HOOKS)):
            stage="open."+name
            p=path+"/"+name
            v=os.lstat(p)
            need(stat.S_ISREG(v.st_mode) and not v.st_uid and not v.st_mode&0o022 and
                 v.st_nlink==1 and v.st_dev==s.st_dev)
            fds[name]=pin(p,name in MAPS)
            need(os.path.samestat(v,os.lstat(p)))
        maps=[]
        for name,kind,size,entries in zip(MAPS,[1,2],[464,40],[1,2]):
            stage="map."+name
            m,_=info(fds[name])
            need(number(m,0)==kind and number(m,8)==4 and number(m,12)==size and
                 number(m,16)==entries and m[24:40].split(b"\0")[0]==name.encode())
            maps.append(number(m,4))
        need(min(maps)>0 and maps[0]!=maps[1])
        stage="owner"
        l=lease(fds[MAPS[0]])
        fields=struct.unpack_from("<12Q",l)
        names=[l[i:i+40].rstrip(b"\0").decode() for i in (224,264,304,344)]
        need(fields[0]==31 and fields[1]>0 and names==[boot,uid,os.environ["ATA"],os.environ["WORKLOAD"]]
             and l[192:224].hex()==os.environ["PROBE"])
        attached=[]
        for hook,name in enumerate(HOOKS):
            stage="link."+name
            lk,_=info(fds[name])
            cg,direction=struct.unpack_from("<QI",lk,16)
            need(number(lk,0)==3 and number(lk,4)>0 and number(lk,8)>0 and direction==hook)
            stage="prog."+name
            pg,ids=info(fds[name+"_prog"],True)
            need(number(pg,0)==8 and number(pg,4)==number(lk,8) and pg[64:80].split(b"\0")[0]==name.encode()
                 and number(pg,52)==2 and sorted(ids)==sorted(maps))
            attached.append(dict(link=number(lk,4),prog=number(pg,4),tag=pg[8:16].hex(),hook=direction,cg=cg))
        need(all(attached[0][k]!=attached[1][k] for k in ("prog","link")))
        cgs={a["cg"] for a in attached}
        status="attached" if cgs=={fields[1]} else "detached" if cgs=={0} else "inconsistent"
        return dict(status=status,ids=attached,maps=maps,parent=fields[1],grant=fields[8],pending=fields[11])
    finally:
        for fd in fds.values():os.close(fd)

def run():
    global stage
    run,uid,boot,phase=[os.environ[k] for k in ("PILOT","TARGET","TRG_BOOT","PHASE")]
    need(re.fullmatch("trg32-pilot-c-2[12]",run) and re.fullmatch("[0-9a-f-]{36}",uid) and phase in ("before","after"))
    with open("/proc/sys/kernel/random/boot_id") as f:need(f.read().strip()==boot)
    with open("/proc/self/status") as f:s=dict(row.split(":",1) for row in f)
    need(int(s["CapEff"],16)==1<<39 and int(s["NoNewPrivs"])==1)
    stage="mount"
    with open("/proc/self/mountinfo") as f:
        m,=[line.split() for line in f if line.split()[4]==ROOT]
    need(m[3]=="/"+run and m[m.index("-")+1]=="bpf" and "ro" in m[5].split(","))
    base=ROOT+"/trg32"
    st=os.lstat(base)
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022)
    start=time.time_ns()
    a=sample(base,uid,boot,phase)
    time.sleep(.2)
    b=sample(base,uid,boot,phase)
    stage="stable"
    need(a==b and os.path.samestat(st,os.lstat(base)))
    return dict(a,start_ns=start,end_ns=time.time_ns(),samples=2,identity=True,phase=phase,readonly=True)

if __name__=="__main__":
    try:print(json.dumps(run(),separators=(",",":")))
    except Exception as e:
        print(json.dumps(dict(error=stage,errno=getattr(e,"errno",None))))
        raise SystemExit(2)
