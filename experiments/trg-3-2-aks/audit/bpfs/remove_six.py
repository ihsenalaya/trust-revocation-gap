"""Last step only, six preverified TRG pins of an already detached target."""
def release():
    global stage
    stage="release-scope"
    a=json.loads(os.environ["CHECK"])
    run,uid,boot=a["run"],a["pod"],a["boot"]
    need(re.fullmatch("trg32-pilot-c-2[12]",run) and re.fullmatch("[0-9a-f-]{36}",uid))
    with open("/proc/sys/kernel/random/boot_id") as f:need(f.read().strip()==boot)
    with open("/proc/self/status") as f:s=dict(row.split(":",1) for row in f)
    need(int(s["CapEff"],16)==1<<39 and int(s["NoNewPrivs"])==1)
    with open("/proc/self/mountinfo") as f:
        m,=[line.split() for line in f if line.split()[4]==ROOT]
    need(m[3]=="/"+run+"/trg32/"+uid and m[m.index("-")+1]=="bpf" and "rw" in m[5].split(","))
    exact=sorted((*MAPS,*HOOKS,*(h+"_prog" for h in HOOKS)))
    fd=os.open(ROOT,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    root=os.fstat(fd)
    need(root.st_uid==0 and root.st_ino==a["inode"] and not root.st_mode&0o022)
    def row(name):
        v=os.stat(name,dir_fd=fd,follow_symlinks=False)
        need(stat.S_ISREG(v.st_mode) and not v.st_uid and not v.st_mode&0o022 and
             v.st_dev==root.st_dev and v.st_nlink==1)
        return [name,v.st_dev,v.st_ino,v.st_mode,v.st_uid,v.st_gid,v.st_nlink,v.st_ctime_ns]
    expected={name:row(name) for name in exact}
    stage="release-identity"
    need(sorted(os.listdir(fd))==exact and
         hashlib.sha256(json.dumps(list(expected.values()),separators=(",",":")).encode()).hexdigest()==a["fingerprint"])
    def check():
        z=sample(ROOT,uid,boot,"before")
        need(z=={k:a[k] for k in ("parent","ids","maps","status","grant","pending")} and
             z["status"]=="detached" and z["grant"]==z["pending"]==0 and all(i["cg"]==0 for i in z["ids"]))
        grant=pin(ROOT+"/trg31_lease",True)
        try:
            v=lease(grant)
            need(struct.unpack_from("<QQ",v,16)==(a["child"],a["generation"]) and
                 v[128:160].hex()==a["runtime"] and v[384:424].rstrip(b"\0").decode()==a["control"]
                 and v[424:464].rstrip(b"\0").decode()==a["anchor"])
        finally:os.close(grant)
    check()
    time.sleep(.2)
    check()
    stage="release-stability"
    need(os.path.samestat(root,os.lstat(ROOT)) and sorted(os.listdir(fd))==exact and
         all(row(name)==expected[name] for name in exact))
    # No cgroup operation, link detach, data write, directory deletion or wildcard.
    for i,name in enumerate((*HOOKS,*(h+"_prog" for h in HOOKS),"trg31_counts","trg31_lease")):
        stage="release-"+str(i)
        need(row(name)==expected[name])
        os.unlink(name,dir_fd=fd)
    stage="release-post"
    need(os.listdir(fd)==[] and os.path.samestat(root,os.lstat(ROOT)))
    os.close(fd)
    return dict(status="six-pins-removed",identity=True,detached=True,remaining=0,samples=2)
