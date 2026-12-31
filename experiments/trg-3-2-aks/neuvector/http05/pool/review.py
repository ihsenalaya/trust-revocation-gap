"""Replay both private copies with original H05 fences and a transport receipt."""
from pathlib import Path
import sys
import re
sys.path.insert(0,str(Path(__file__).resolve().parent))
import render as R
import report_tail as T
from build import need,sha,replace
LOAD=T.load
SCRIPT="26b3c4501ba0290d6af0c8a62c6ad13683014a8b6e427826595383b2ca6ce06d"
POOL="9e9daffbe1a25b1a7f9041f70a4ef859f93c1f2d15b67802bb460ab52eb2933f"
REPORT="733e497b65d03321bf38b5912197a5c86dee770ff7c936e26ea687786cdab2ee"

def transport(files,row,decode):
    """No substitution for the original signed evidence or for action verification."""
    run=row["id"]
    need(re.fullmatch("nv32h-0[1-8]-[12]-h5",run),"run")
    opened=decode(files["pool.json"])
    closed=decode(files["pool-close.json"])
    need(set(opened)=={"run","sha256","script_sha256","start_us","ready_us","wrong_path","wrong_method"}
        and (opened["run"],opened["sha256"],opened["script_sha256"])==(run,POOL,SCRIPT)
        and opened["wrong_path"]==opened["wrong_method"]==403,"pool_open")
    need(set(closed)=={"run","closed_us","exit"} and closed["run"]==run
        and type(closed["exit"]) is int and closed["exit"] in (0,143),"pool_close")
    t0=decode(files["start.json"])
    times=[opened["start_us"],opened["ready_us"],closed["closed_us"],t0]
    need(all(type(v) is int and v>0 for v in times) and times[0]<times[1] and
        times[1]*1000<t0 and times[2]*1000>=t0+80_000_000_000,"pool_coverage")
    expected={"probe":7}
    if row["arm"]=="NeuVector" and row["stimulus"]=="quarantine":
        expected.update(withdraw=21,restore=21)
    need({k.split("/")[0] for k in files if k.startswith("bridge-") and "/" in k}
         =={"bridge-"+op for op in expected},"unexpected_action")
    right=times[1]
    for op,n in expected.items():
        prefix="bridge-"+op+"/"
        for key in ("time-","read-"):
            need({f for f in files if f.startswith(prefix+key)}==
                  {prefix+key+str(j)+".json" for j in range(1,n+1)},"get_count")
        slots=[]
        for j in range(1,n+1):
            t=decode(files[prefix+f"time-{j}.json"])
            need(set(t)=={"begin_us","end_us"} and all(type(x) is int for x in t.values())
                 and right<=t["begin_us"]<t["end_us"]<=times[2],"timing")
            slots.append((t["begin_us"],t["end_us"]))
        for i in range(0,n,7):
            a,*m,b=slots[i:i+7]
            need(right<=a[0] and a[1]<=min(x[0] for x in m)
                 and max(x[1] for x in m)<=b[0],"fence_order")
            right=b[1]
        if op=="probe":need(right*1000<t0,"probe_window")
        else:need(slots[0][0]*1000>=t0+(5 if op=="withdraw" else 65)*10**9-5_000_000,"action_window")

def load(tools):
    P,X=LOAD(tools)
    need(sha(R.script(tools)[0].encode())==SCRIPT and R.transport()[0]==POOL,"renderer")
    reconcile=P.reconcile
    def verify(files,aks):
        result=reconcile(files,aks)
        transport(files,result["row"],P.decode)
        return result
    P.reconcile=verify
    return P,X

def edition():
    path=Path(T.H.__file__)
    raw=path.read_bytes().replace(b"\r\n",b"\n")
    need(sha(raw)==REPORT and R.transport()[0]==POOL,"report")
    s=raw.decode()
    s=replace(s,'"-np8"','"-np15"')
    s=replace(s,'EXTRA={','EXTRA={"pool_sha256","script_sha256",')
    s=replace(s,'tools_sha256=TOOLS,','tools_sha256=TOOLS,pool_sha256=POOL,script_sha256=SCRIPT,')
    s=replace(s,'item=B.validate(row,pos,sha(B.pack(plan)))',
                 '''need(row.pop("pool_sha256")==POOL and row.pop("script_sha256")==SCRIPT,"pool")
            item=B.validate(row,pos,sha(B.pack(plan)))''')
    s=replace(s,'    return ("\\n".join(lines)+"\\n").encode("utf-8")',
        '''    lines.extend(["", "Transport H5-Pool. Les deux bras utilisent le même contrôle initial. "
        "Sur le bras NeuVector avec retrait, chaque action exige trois instantanés distincts, "
        "chacun formé de sept lectures Kubernetes fraîches. Les cinq lectures du milieu sont lancées "
        "en parallèle. Le temps écoulé inclut leur traitement côté gestion. Le nombre de connexions "
        "TLS réellement réutilisées sur AKS n’est pas instrumenté. Les coûts CPU des Pods ne couvrent "
        "pas le proxy de gestion. Aucun gain causal ne se déduit d’une comparaison avec les qualifications.",
        "",f"SHA-256 du transport {POOL}. SHA-256 du lanceur {SCRIPT}."])
    return ("\\n".join(lines)+"\\n").encode("utf-8")''')
    m=T.H.E.module(s,path)
    m.POOL=POOL
    m.SCRIPT=SCRIPT
    return m

if __name__=="__main__":
    try:
        T.H=edition()
        T.load=load
        T.main()
    except Exception as exc:
        msg=str(exc) if isinstance(exc,ValueError) and re.fullmatch(r"[a-z_]{2,36}",str(exc)) else type(exc).__name__
        print("Rejeu refusé — "+msg,file=sys.stderr)
        raise SystemExit(3)
