"""C16/C17. Verify full original chains before separating application and transport."""
import sys,json,types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis16 as base
from basis16 import bound as b,change,need

SPECIAL=("app_issue","app_result")

def streams(logs):
    """Keep the original stamps and hashes. The native transport reader sees only its own events."""
    clean={};channels={};counts={k:0 for k in SPECIAL}
    for role,rows in logs.items():
        clean[role]=[]
        for row in rows:
            kind=row["kind"]
            app=kind in SPECIAL
            if not app:clean[role].append(row)
            if not app and kind not in ("attempt","received","responded","sent","result"):continue
            msg=row["data"]["message"]
            key=tuple(msg[k] for k in ("src","dst","mode","seq"))
            if "target" not in key[:2]:
                need(not app,"application event on witness")
                continue
            group=channels.setdefault(key,{})
            need(kind not in group,"duplicate message event")
            group[kind]=row
            if app:
                counts[kind]+=1
                need(role==msg["src" if kind=="app_issue" else "dst"],"application role")
    for group in channels.values():
        msg=group["attempt"]["data"]["message"]
        for k,r in group.items():
            need(r["data"]["message"]==msg,"application message")
        issue=group.get("app_issue")
        result=group.get("app_result")
        need(("received" in group)==bool(result) and ("sent" not in group or issue),"application coverage")
        terminal=group["result"]
        if issue:
            need(group["attempt"]["seq"]<issue["seq"]<terminal["seq"] and
                 terminal["data"]["stage"] in ("response","send") and
                 ("sent" not in group or issue["seq"]<group["sent"]["seq"]),"application issue order")
        if result:
            need(issue and result["data"]["op"]==issue["data"]["op"] and
                 group["received"]["seq"]<result["seq"] and
                 ("responded" not in group or result["seq"]<group["responded"]["seq"]),"application result order")
    need(min(counts.values())>0,"empty application traces")
    return clean,counts

def mounts(n,cfg,get):
    for role in ("target","client","agent","observer","webhook","witness","source","controller"):
        spec=get(role)["spec"]
        env=spec["containers"][0].get("env",[])
        volumes=[v for v in spec.get("volumes",[]) if v["name"]=="auth"]
        locations=[v for v in spec["containers"][0].get("volumeMounts",[]) if
                   v["name"]=="auth" or v["mountPath"]=="/app-auth"]
        peer=role in ("client","target")
        if peer or role=="agent":
            mount=dict(name="auth",mountPath="/app-auth")
            if peer:mount["readOnly"]=True
            need(volumes==[dict(name="auth",hostPath=dict(path="/run/"+base.tag(n)+"-auth",type="DirectoryOrCreate"))]
                 and locations==[mount],"local authority")
        else:need(not volumes and not locations,"foreign authority")
        if peer or role=="webhook":
            need([e.get("value") for e in env if e["name"]=="TRG32_AGENT_PUBLIC"]==[cfg["agent_public"]],"key mismatch")
    return True

def build():
    s=change(base.script("replay_idle.py"),"selected_worker=n-14","selected_worker=n-16")
    s=change(s,"result['selected_worker']==n-14","result['selected_worker']==n-16")
    s=change(s,"    mod.extra=extra","    mod.extra=extra\n    original_reader=mod.reader\n    mod.reader=lambda *args:transport_reader(original_reader(*args))")
    s=change(s,"    count=runtime(n,cf,inv,p,get)","    count=runtime(n,cf,inv,p,get)\n    mounts(n,cf,get)")
    s=change(s,'application_operation="NOT_INSTRUMENTED"','application_operation="SEPARATE_REPLAY",application_rows=x.application_rows')
    s=change(s,'    result=rendered(n,loader).verify(d,copies,prefix)',"""    need(b.DIGEST=="sha256:"+loader.IMAGES['probe'],'image')
    result=rendered(n,loader).verify(d,copies,prefix)""")
    return s

def transport_reader(x):
    # v.journal has already checked the complete byte chain, stamps, roles, hashes, close counts and errors.
    # v is an attempt-local copy created by the original C09 reader.
    original=x.v.probe_trace
    def trace(plan,logs,clock):
        clean,x.application_rows=streams(logs)
        return original(plan,clean,clock)
    x.v.probe_trace=trace
    return x

adapter=base.derive("replay_idle.py",build())
adapter.transport_reader=transport_reader
adapter.mounts=mounts
rendered,late,runtime,verify=adapter.rendered,adapter.late,adapter.runtime,adapter.verify
if __name__=="__main__":
    exec(compile("if True:\n"+build().split("if __name__=='__main__':\n",1)[1],
                 "mixed16_reader","exec"),vars(adapter))
