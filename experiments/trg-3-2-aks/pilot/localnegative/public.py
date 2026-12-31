"""Public aggregate only. One arm or a complete H05 qualification, never a nominal."""
import argparse
import csv
import hashlib
import io
from pathlib import Path
import sys
import types

HERE=Path(__file__).resolve().parent
LOCK="8c17428d8a13c1d4d2d29c310f3fc6606c3558a31e31ed51c9157967ed723061"
EXPORT="28e60b0bbf3b5adf426effd8fb6e8ce6f44dc22e8481c13adc92b4bfc4a34a4c"
sha=lambda b:hashlib.sha256(b).hexdigest()

def need(value):
    if not value: raise ValueError("inconsistent evidence")

def load(root,aks,observer):
    sums=(root.parent/"SHA256SUMS").read_bytes()
    need(root.name=="qualification" and sha(sums)==LOCK)
    actual={p.relative_to(root.parent).as_posix():sha(p.read_bytes()) for p in root.rglob("*")
            if p.is_file() and not p.is_symlink()}
    need(all(not p.is_symlink() for p in root.rglob("*")))
    need(actual=={k:h for h,k in (r.split("  ",1) for r in sums.decode().splitlines())})
    sys.path.insert(0,str(root))
    import review_event as R
    K,timing,scripts=R.load(root,aks,observer)
    sys.path.insert(0,str(HERE))
    import tail
    tail.install(K)
    # Bind the original byte-pinned 4-flow projection to the verified edition's
    # already imported review_combined; never load the HTTP04 runtime.
    path=HERE.parents[1]/"results/actuator/export.py"
    source=path.read_bytes().replace(b"\r\n",b"\n")
    need(sha(source)==EXPORT)
    base=types.ModuleType("h05_projection")
    base.__file__=str(path)
    exec(compile(source,str(path),"exec"),base.__dict__)
    need(base.K is K and base.V is K.V and base.L is K.L)
    return R,K,timing,scripts,base

def project(root,aks,observer,paths):
    R,K,timing,scripts,base=load(root,aks,observer)
    need(len(paths) in (1,3))
    rows=[]
    entries=[]
    for n,path in enumerate(paths):
        need(path.is_file() and not path.is_symlink())
        files,pin=K.load(path)
        doc=K.decode(files["render.json"])
        arm=doc["contrast"]["treatment"]
        ix,=[i for i,case in enumerate(R.CASES) if case[1]==arm]
        need(len(paths)==1 or n==ix)
        R.check_case(doc,R.CASES[ix],observer)
        need(doc["contrast"]["script_sha256"]==scripts[ix])
        item=(K.read_combined if arm==K.C.TREATMENT else K.reference)(path,aks)
        summary=item["row"]
        need(summary["raw_sha256"]==pin and summary["counted"] is False)
        phase=R.summarize(path,item,K,timing)
        negative=phase["local_negative"]
        need(negative["observed"]==negative["planned"]==80 and "error" not in negative["outcomes"])
        who,data=base.export(path,aks)
        need(arm==who and K.load(path)[1]==pin)
        flow=list(csv.DictReader(io.StringIO(data.decode())))
        need([x["flow"] for x in flow]==["target","target_health","witness","witness_health"])
        for x in flow:
            need(x["raw_sha256"]==pin and x["arm"]==arm)
            x.update(qualification_only=True,network_contract=summary["network_contract"],
                     cpu_ns=summary["target_and_controller_cpu_ns"],
                     peak_rss_bytes=summary["target_and_controller_peak_rss_bytes"])
            # These are 80 separate TCP connects, not extra HTTP slots.
            live=x["flow"]=="target_health"
            for field in ("observed","verdict","health_ok_during_revocation","connections_during_revocation",
                          "rejected_with_overlapping_health","overlapping_with_egress_counter_increase"):
                x["negative_"+field]=negative[field] if live else None
            for key in ("before","revoked","after","ambiguous","reference"):
                group=negative["by_interval"].get(key)
                for outcome in ("connected","timeout","refused","denied"):
                    x["negative_"+key+"_"+outcome]=group.get(outcome,0) if live and group else None
            rows.append(x)
        entries.append(item)
    if len(paths)==3:K.compare(*entries)
    need(all(K.load(p)[1]==e["row"]["raw_sha256"] for p,e in zip(paths,entries)))
    out=io.StringIO()
    writer=csv.DictWriter(out,list(rows[0]),lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue().encode()

def main():
    cli=argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument("--root",type=Path,required=True)
    cli.add_argument("--aks",type=Path,required=True)
    cli.add_argument("--observer",choices=("passive","absent"),required=True)
    cli.add_argument("dual",type=Path,nargs="*")
    group=cli.add_mutually_exclusive_group()
    group.add_argument("--check",type=Path)
    group.add_argument("--out",type=Path)
    opt=cli.parse_args()
    root=opt.root.resolve()
    try:
        if not opt.dual:
            need(not opt.out and not opt.check)
            load(root,opt.aks,opt.observer)
            print("offline_render_only")
            return 0
        data=project(root,opt.aks,opt.observer,opt.dual)
        path=opt.out or opt.check
        if not path:
            sys.stdout.buffer.write(data)
            return 0
        need(path.suffix==".csv" and root not in path.resolve().parents)
        digest=path.with_suffix(".csv.sha256")
        stamp=(sha(data)+"  "+path.name+"\n").encode()
        if opt.check:
            need(path.read_bytes()==data and digest.read_bytes()==stamp)
        else:
            need(not path.exists() and not digest.exists())
            with path.open("xb") as f:f.write(data)
            with digest.open("xb") as f:f.write(stamp)
    except Exception as exc:
        print("Export refusé — "+type(exc).__name__,file=sys.stderr)
        return 3
    return 0

if __name__=="__main__":sys.exit(main())
