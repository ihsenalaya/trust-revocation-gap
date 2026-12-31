"""Read the pinned C11/C12 archives and signed events. No cluster calls, no duplicate-copy claims."""
import argparse,collections,json,re,sys,types
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"live120"))
import replay_live as L
from replay_live import need,sha,read,EPS,NS

def traffic(x,plan,logs,src,dst,epochs):
    def mine(z):
        m=z["data"].get("message",{})
        return (m.get("src"),m.get("dst"),m.get("mode"))==(src,dst,"persistent")
    tx=[z for z in logs[src] if mine(z)]
    rx=[z for z in logs[dst] if mine(z)]
    need(len({z["data"]["message"]["connection"] for z in tx+rx})==1 and
         all(z["data"]["message"]["uid"]==plan["peers"][src]["uid"] for z in tx+rx),"connection")
    port,=[z["data"]["local_port"] for z in tx if z["kind"]=="connect"]
    need(all(z["data"]["remote_port"]==port for z in rx),"port")
    token,={z["data"]["server_token"] for z in rx}
    need(all(z["data"]["responder"]==plan["peers"][dst]["uid"] and
             z["data"]["server_token"]==token for z in tx if z["kind"]=="reply"),"recipient")
    # socket_end lacks a source IP. Do not assign by port if any other sender
    # connecting to that listener used it in the capture.
    links=[z for a,b in x.v.PAIRS if b==dst for z in logs[a] if z["kind"]=="connect" and z["data"]["local_port"]==port]
    need(len(links)==1 and mine(links[0]),"ambiguous_port")
    ends=[z for z in logs[dst] if z["kind"]=="socket_end" and z["data"]["remote_port"]==port]
    need(len(ends)<=1,"duplicate_end")
    last=rx[-1]
    result=[z for z in tx if z["kind"]=="result"]
    first_reset=next((z for z in result if z["data"]["outcome"]=="reset"),None)
    closed=[z for z in result if z["data"]["stage"]=="closed"]
    if closed:
        i=closed[0]["data"]["message"]["seq"]
        need(i>0 and result[i:]==closed and result[i-1]["data"]["outcome"] not in ("ok","timeout"),"closed_tail")
    origin=plan["start_ns"]
    first,restored,final=epochs
    oc=collections.Counter()
    first_sent={z["data"]["message"]["seq"]:z["data"] for z in tx if z["kind"]=="sent"}
    starts={z["data"]["message"]["seq"]:z["data"]["begin"] for z in tx if z["kind"]=="attempt"}
    for z in rx:
        j=z["data"]["message"]["seq"]
        a=starts[j]; b=z["data"]["when"]
        key=z["kind"]
        oc[key]+=1
        # The client's deadline is set just AFTER begin. A terminal result
        # recorded before delivery proves the client had already finished.
        if result[j]["data"]["when"]["hi"]<b["lo"] and result[j]["data"]["outcome"]!="ok":
            oc[key+"_after_client_failure"]+=1
        if b["hi"]-a["lo"]<=180_000_000:oc[key+"_within_180ms"]+=1
        if "target" in (src,dst):
            send=first_sent[j]
            if send["when"]["lo"]>first["active_hi_ns"] and send["after"]["hi"]<restored["active_lo_ns"]:
                if b["lo"]>restored["active_hi_ns"]:oc[key+"_from_denial_after_regrant"]+=1
                elif b["hi"]<restored["active_lo_ns"]:oc[key+"_under_denial"]+=1
                else:oc[key+"_edge"]+=1
    out=dict(last_event=last["kind"],last_seq=last["data"]["message"]["seq"],
             last_from_origin_ns=last["stamp"]["utc"]-origin,closed_slots=len(closed),
             first_closed_seq=closed[0]["data"]["message"]["seq"] if closed else None,
             first_reset_seq=first_reset["data"]["message"]["seq"] if first_reset else None,
             first_reset_from_origin_ns=first_reset["stamp"]["utc"]-origin if first_reset else None,
             counts={k:oc[k] for k in ("received","responded","received_after_client_failure","responded_after_client_failure",
                                      "received_within_180ms","responded_within_180ms")},
             application_execution="NOT_INSTRUMENTED")
    if "target" in (src,dst):
        out["denial"]={k:oc[k] for k in ("received_from_denial_after_regrant","responded_from_denial_after_regrant",
                                      "received_under_denial","responded_under_denial","received_edge","responded_edge")}
    if ends:
        stop=ends[0]
        need(stop["stamp"]["lo"]>=last["stamp"]["hi"],"chronology")
        out.update(socket_end=stop["data"]["reason"],socket_end_from_origin_ns=stop["stamp"]["utc"]-origin,
                   end_before_regrant=stop["stamp"]["hi"]<restored["active_lo_ns"],
                   after_last_log_ns=[stop["stamp"]["lo"]-last["stamp"]["hi"],stop["stamp"]["hi"]-last["stamp"]["lo"]])
    return out

def replay(d,archive):
    n=L.l.number(d)
    need(n in (11,12),"parent")
    cf,inv,pre,trial=L.l.validate(d)
    cap=d/"reassembled"/"capture"
    f=L.l.parts(n)
    body,record,members=f.assemble(d/"parts")
    need(archive==sha(body) and body==(cap.parent/"capture.tgz").read_bytes(),"anchor")
    files=f.unpack(body)
    f.identify(files)
    need(set(files)=={p.name for p in cap.iterdir()} and all((cap/k).read_bytes()==v for k,v in files.items()),"extraction")
    pin=sha(files["SHA256SUMS"])
    get=lambda k:f.load(files[k+".json"])
    need(get("settings")==cf and get("inventory")==inv,"identity")
    signed=L.q.r if n==11 else L.m.signed
    chain=types.FunctionType(L.rv.chain.__code__,dict(L.rv.chain.__globals__,r=signed))
    commits=list(L.rv.read_commits(cap/"controller.jsonl"))
    proof=chain(cf,inv,pre,commits,get("journal"))
    need(proof["revoked"]==2 and proof["state"]=="REVOKED" and proof["initial_generation"]==trial["prior_generation"],"chain")
    x=L.reader(n,pin,proof)
    x.cap_root=cap
    res=x.examine(d,cap,None,pin)
    p=get("plan")
    origin=p["start_ns"]
    need(p["duration_s"]==216 and p["image"]==cf["images"]["probe"] and
         p["image"].endswith("/trg/d32-probes@sha256:400c0a1f56cc27a98dad2d3c707a4c48b20d9f74b4618dfa7fda0d1885eabcd1"),"image")
    clk=x.v.Clock()
    logs={role:x.v.journal(files[role+".jsonl"],p,role,clk) for role in x.v.ROLES}
    for role,rows in logs.items():
        pod=get(role);peer=p["peers"][role]
        ctr,=pod["spec"]["containers"];status,=pod["status"]["containerStatuses"]
        need(rows[0]["data"]["boot"]==inv["boots"][n-11] and peer["node"]==inv["nodes"][n-11] and
             peer["uid"]==pod["metadata"]["uid"] and peer["ip"]==pod["status"]["podIP"] and peer["node"]==pod["spec"]["nodeName"]
             and ctr["image"]==p["image"] and not ctr.get("command") and not ctr.get("args")
             and status["imageID"].split("@")[-1]==p["image"].split("@")[-1] and status["restartCount"]==0,"peer")
    data=L.evidence(x,commits,p,res)
    previous=read(d/"replayed-live.json")
    need(previous["verified_archive"] and previous["archive_sha256"]==archive and previous["manifest_sha256"]==pin and
         previous["live120"]==dict(data,source=L.commands(d,x,p)),"receipt")
    transitions=data["signed_transitions"]
    epochs=[]
    for kind in ("initial","restored","final"):
        part=transitions[kind]
        event,=[z for z in x.signed_events if z["seq"]==part["seq"]]
        need(event["generation"]==part["generation"] and event["boot_id"]==inv["boots"][n-11] and
             event["allow"]==(kind=="restored") and not event["expired"] and not event["pending"],"activation")
        epochs.append(event)
    need(all(a["active_hi_ns"]<b["active_lo_ns"] and a["generation"]<b["generation"]
             for a,b in zip(epochs,epochs[1:])),"ordering")
    flows={}
    for s,t in x.v.PAIRS:
        flows[s+"_"+t]=traffic(x,p,logs,s,t,epochs)
    return dict(capture_sha256=archive,manifest_sha256=pin,attempt="C"+str(n),
                parent=res["verdict"],continuity=data["continuity"],clock=clk.check(),
                signed_events=len(x.signed_events),checks=len(x.traces),transitions=transitions,
                witness=data["witness"]["all"],persistent=flows,
                after_activation={k:v["from_restored_activation"] for k,v in data["streams"].items()})

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("directory",type=Path)
    cli.add_argument("--archive-sha",required=True)
    opt=cli.parse_args()
    try:print(json.dumps(replay(opt.directory,opt.archive_sha),sort_keys=True,indent=2))
    except Exception as e:
        print("replay_refused "+type(e).__name__,file=sys.stderr)
        raise SystemExit(3)
