"""Inserted into the rendered collector only. Never executed on import."""
def restart_identity(proc,binary):
    from observer import process
    path=Path("/proc",str(proc.pid))
    left=stamp()
    data=process(proc.pid)
    need(data["parent"]==os.getpid() and data["state"] not in ("X","Z") and
         path.joinpath("exe").samefile(binary) and proc.poll() is None,"process")
    data.update(boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        pod=sha(os.environ["POD_UID"].encode()),before=left,after=stamp())
    return data


def restart_socket(proc,port):
    # Only the matching loopback tuple and descriptor of our direct child.
    from observer import process
    path=Path("/proc",str(proc.pid))
    peer="0100007F:%04X"%18773
    local="0100007F:%04X"%port
    first=stamp()
    with (path/"net"/"tcp").open() as f:
        next(f)
        row,=[r for r in map(str.split,f) if r[1]==local and r[2]==peer and r[3]=="01"]
    inode=int(row[9])
    need(inode>0,"socket-identity")
    fds=[]
    for p in (path/"fd").iterdir():
        try:
            if os.readlink(p)=="socket:[%d]"%inode:
                fds.append(int(p.name))
        except FileNotFoundError:
            continue
    fd,=fds
    info=process(proc.pid)
    need(proc.poll() is None and info["parent"]==os.getpid(),"socket-parent")
    return dict(before=first,after=stamp(),inode=inode,fd=fd,pid=proc.pid,ticks=info["ticks"],
                rx=int(row[4].split(":")[1],16))


def restart_answer(t,h):
    import fcntl,struct,termios
    run=t.data["restart32"]
    try:
        # A new child can only read the original proof. No source signer runs here.
        need(t.replay_gate.wait(2) and t.proc and t.proc.poll() is None,"candidate")
        need(h.client_address[0]=="127.0.0.1" and h.command=="GET" and
             h.request_version=="HTTP/1.1" and h.connection.getsockname()==("127.0.0.1",18773),"loopback")
        port=h.client_address[1]
        point=restart_socket(t.proc,port)
        body=pack(t.data["signed"][-2][2])
        event=dict(begin=point,port=port,server=18773,payload=t.data["signed"][-2][2]["payload_sha256"],
                   bytes=len(body),response_sha256=sha(body))
        with t.lock:
            event["seq"]=len(run["requests"])
            run["requests"].append(event)
        # Preserve a keep-alive connection for a second, independent read.
        h.protocol_version="HTTP/1.1"
        h.close_connection=h.headers.get("Connection","").lower()=="close"
        h.connection.settimeout(10)
        h.send_response(200)
        h.send_header("Content-Type","application/json")
        h.send_header("Content-Length",str(len(body)))
        h.end_headers()
        event["write"]=stamp()
        h.wfile.write(body)
        h.wfile.flush()
        event["sent"]=stamp()
        # On Linux TIOCOUTQ=0 confirms TCP acknowledgement. The *other* end
        # must still be ESTABLISHED, held by this same PID, with an empty RX
        # queue. ACK alone does not demonstrate consumption by userspace.
        deadline=now()+S
        while now()<deadline:
            pending=struct.unpack("i",fcntl.ioctl(h.connection.fileno(),termios.TIOCOUTQ,b"\0"*4))[0]
            if not pending:
                end=restart_socket(t.proc,port)
                need(end["inode"]==point["inode"] and end["fd"]==point["fd"],"socket-change")
                if end["rx"]==0:
                    with t.lock:
                        event.update(acked=pending,end=end)
                    t.log("restart-read",event)
                    return
            time.sleep(.005)
        raise ValueError("socket-drain")
    except Exception as exc:
        h.close_connection=True
        with t.lock:
            run["errors"].append(["http",type(exc).__name__,stamp()])


def restart_snapshot(t):
    # Journal, channel, assessment and policy are directly re-read under
    # identical journal UID/RV brackets. Project only the named objects.
    sample={}
    t.data["restart32"]["snapshots"].append(sample)
    for k,path in (
        ("journal",t.jpath),("anchor",BASE+"configmaps/trg31-anchor"),
        ("public",BASE+"configmaps/trg31-decision"),("assessment",ATA_PATH),
        ("deployment",DEP),("source",BASE+"configmaps/"+CFG),
        ("policy","/apis/networking.k8s.io/v1/namespaces/"+NS+"/networkpolicies/trustgap-quarantine-"+WORK),
        ("journal_after",t.jpath)):
        start=stamp()
        obj=t.api.request(path)
        stop=stamp()
        m=obj["metadata"]
        need(m.get("uid") and m.get("resourceVersion") and not m.get("deletionTimestamp") and
             m["namespace"]==path.split("/namespaces/")[1].split("/")[0] and
             m["name"]==path.split("/")[-1],"changed-resource")
        item=dict(before=start,after=stop,uid=m["uid"],rv=m["resourceVersion"])
        if k=="assessment":
            status=obj.get("status",{})
            item.update(state=status.get("trustState"),action=status.get("currentEnforcementAction"),
                        observed=status.get("observedGeneration"),generation=m["generation"],
                        conditions=[c for c in status.get("conditions",[]) if c["type"]=="TRG31Applied"])
        elif k=="deployment":
            item.update(desired=obj["spec"]["replicas"],
                        scaled=m.get("annotations",{}).get("trustgap.io/evict-scaled-to-zero"),
                        generation=m["generation"],observed=obj.get("status",{}).get("observedGeneration"))
        elif k=="policy":
            item.update(spec=obj["spec"],owners=m.get("ownerReferences",[]))
        else:
            need(not m.get("ownerReferences") and not obj.get("binaryData"),"cm-owner")
            item.update(data=obj["data"])
            if k=="anchor":
                item["policy_uid"]=m.get("annotations",{}).get("trg31.io/np-uid")
            if k=="source":
                item["immutable"]=obj.get("immutable")
        sample[k]=item
    t.log("restart-snapshot",sample)


def restart_stop(t,x):
    proc=t.proc
    if proc is None:
        return
    x["before"]=stamp()
    x["alive"]=proc.poll() is None
    if x["alive"]:
        proc.terminate()
    try:
        x["rc"]=proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        x.update(forced=True,rc=proc.wait(timeout=3))
    x["after"]=stamp()
    t.logs.join(3)
    x["drained"]=not t.logs.is_alive()
    t.proc=None
    need(x["alive"] and x["rc"] in (0,-15) and x["drained"] and not x.get("forced"),"restart-stop")


def restart_log(t,child):
    run=t.data["restart32"]
    try:
        with (ROOT/"restart-operator.log").open("xb") as out:
            for line in child.stdout:
                when=stamp()
                out.write(line)
                if line.strip().startswith(b"{") and any(k in line for k in
                        (b"trg31_decision",b"trg32_journal_commit",b"trg31_scale_fence")):
                    run["events"].append([when,json.loads(line)])
                if b"stale or absent proof, denial retained" in line:
                    run["stale"].append([when,sha(line)])
            out.flush()
            os.fsync(out.fileno())
    except Exception as e:
        run["errors"].append(["stdout",type(e).__name__,stamp()])


def restart_control(t,normal):
    # Qualify the restart only after the normal readers have closed. The
    # original verdict remains intact even when the extra check is incomplete.
    run=t.data["restart32"]=dict(start=stamp(),requests=[],events=[],stale=[],errors=[],snapshots=[],
                                 first_stop={},second_stop={},instrument={})
    if normal["status"]!="ok" or not normal["strict"]:
        return "skipped"
    try:
        t.check()
        key,binary,env=t.restart_args
        run["original"]=restart_identity(t.proc,binary)
        restart_snapshot(t)
        restart_stop(t,run["first_stop"])
        need(not t.errors,"collection-error")
        revoked=t.data["signed"][-1][2]
        stale=t.data["signed"][-2][2]
        need(revoked["statement"]["status"]=="revoked" and stale["statement"]["status"]=="trusted"
             and stale["statement"]["version"]<revoked["statement"]["version"] and
             t.latest==revoked,"challenge")
        for variable in ("TRG_TRANSPORT","TRG_STATUS","TRG_COLLECTOR"):
            original=Path(env[variable])
            env[variable]=str(ROOT/("restart-"+original.name))
            need(not Path(env[variable]).exists(),"restart-file-exists")
        run["binary"]=sha(binary.read_bytes())
        need(run["binary"]==t.data["binary"],"binary")
        t.replay_gate=threading.Event()
        run["launch"]=stamp()
        t.proc=start32(t,key,binary,env)
        t.logs=threading.Thread(target=restart_log,args=(t,t.proc),daemon=True)
        t.logs.start()
        try:
            run["child"]=restart_identity(t.proc,binary)
            fields=dict(instance=run["child"]["pod"],pid=t.proc.pid,ticks=run["child"]["ticks"],
                        verdict=t.data["commits32"][-1][1]["record_sha256"],
                        challenge=stale["payload_sha256"],binary=run["binary"],scope=t.scope)
            run["key_receipt"]=b64(key.sign(b"TRG32/restart/v1\n"+pack(fields)))
            t.replay_gate.set()
            end=now()+22*S
            while now()<end:
                t.check()
                need(not run["errors"],"reader")
                with t.lock:
                    records=run["requests"][:]
                    complete=bool(records and all("end" in x for x in records))
                if complete and (len(run["snapshots"])==1 or
                        now()-run["snapshots"][-1]["journal_after"]["after"][2]>=S):
                    restart_snapshot(t)
                if complete and len(records)>=2 and len(run["snapshots"])>=3 and (
                    now()-records[0]["end"]["after"][2]>=5*S
                    and sum(e.get("Event")=="trg31_scale_fence" for _,e in run["events"])==len(records)):
                    restart_snapshot(t)
                    # A further GET may have begun during the API reads.
                    # Never qualify it with the preceding fence.
                    with t.lock:
                        if len(run["requests"])!=len(records):
                            continue
                        run["final"]=restart_identity(t.proc,binary)
                    break
                time.sleep(.05)
            else:
                raise ValueError("restart-timeout")
        finally:
            t.replay_gate.set()
            restart_stop(t,run["second_stop"])
        # One final read after the second process was reaped.
        restart_snapshot(t)
        need(not run["errors"],"observations")
        run["finish"]=stamp()
        return "recorded"
    except Exception as e:
        run["errors"].append(["control",str(e) if isinstance(e,ValueError) and
                              re.fullmatch("[a-z0-9-]+",str(e)) else type(e).__name__,stamp()])
        return "incident"
    finally:
        for path in ("transport.jsonl","status.jsonl","collector.jsonl"):
            file=ROOT/("restart-"+path)
            try:
                if file.is_file():
                    run["instrument"][path]=file.read_text()
            except Exception as e:
                run["errors"].append(["instrument",type(e).__name__,stamp()])
