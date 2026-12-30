"""Inserted in the pinned collector. Requires its existing Api and Trial classes."""
def begin32(t):
    t.jpath="/api/v1/namespaces/trg31-hc-a/configmaps/"+t.name
    j=t.api.request(t.jpath)
    m=j["metadata"]
    need(m["name"]==t.name and m["namespace"]=="trg31-hc-a" and
         m["labels"].get("trg32.io/p14")==t.name and m.get("uid") and m.get("resourceVersion")
         and not m.get("ownerReferences") and not m.get("deletionTimestamp") and
         not j.get("binaryData") and j.get("data")=={"bootstrap":"trg32/v1"},"journal-bootstrap")
    key=Ed25519PrivateKey.generate()
    pub=b64(key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
    cfg=dict(ClusterUID=t.p.cluster_uid,NamespaceUID=t.p.namespace_uid,Namespace=NS,Workload=WORK,
             Image=t.ref,Backend="B",JournalNamespace="trg31-hc-a",JournalName=t.name,
             JournalUID=m["uid"],PublicKeyB64=pub,SourceKeyB64=t.pub)
    t.data["scope32"]=cfg
    t.data["bootstrap32"]=m["resourceVersion"]
    t.data["commits32"]=[]
    t.scope=sha(b"TRG32/scope/v1\n"+json.dumps(cfg,separators=(",",":")).encode())
    t.reason="TRG32/v1:"+t.scope+":"+t.uid[1]+":"+t.uid[0]+":"
    t.granted=False
    return key


def start32(t,key,binary,env):
    cfg=t.data["scope32"]
    r,w=os.pipe()
    try:
        try:
            need(os.write(w,key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,
                                                serialization.NoEncryption()))==32,"descriptor")
        finally:
            os.close(w)
        env.update(TRG32_CLUSTER_UID=cfg["ClusterUID"],TRG32_NAMESPACE_UID=cfg["NamespaceUID"],
                   TRG32_JOURNAL_NAMESPACE=cfg["JournalNamespace"],TRG32_JOURNAL_NAME=cfg["JournalName"],
                   TRG32_JOURNAL_UID=cfg["JournalUID"],TRG32_PUBLIC_KEY_B64=cfg["PublicKeyB64"],
                   TRG32_SOURCE_KEY_B64=cfg["SourceKeyB64"],TRG32_SEED_FD=str(r))
        return subprocess.Popen([str(binary),"--leader-elect=false","--max-concurrent-reconciles=1",
            "--metrics-bind-address=127.0.0.1:18771","--health-probe-bind-address=127.0.0.1:18772"],
            cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
            pass_fds=(r,))
    finally:
        os.close(r)


def snapshot32(t):
    records=[]
    for path in (t.jpath,BASE+"configmaps/trg31-anchor",BASE+"configmaps/trg31-decision",t.jpath):
        start=stamp()
        cm=t.api.request(path)
        stop=stamp()
        m=cm["metadata"]
        need(m["uid"] and m["resourceVersion"] and not m.get("deletionTimestamp"),"receipt")
        records.append(dict(before=start,after=stop,uid=m["uid"],rv=m["resourceVersion"],data=cm["data"]))
    return records

