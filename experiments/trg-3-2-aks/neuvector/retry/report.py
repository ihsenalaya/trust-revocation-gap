"""Verify complete pairs before any export. Public-only mode never issues a raw verdict."""
import argparse
import csv
from hashlib import sha256
import io
from pathlib import Path
import re
import subprocess
import sys
import types

HERE=Path(__file__).resolve().parent
REFERENCE=HERE.parents[1]/"results/nvhttp"
PINS={"export":"5779a29a77b582858d65166c5f22b62aac7a1a7d436a7c8a9dfe4af94930993d",
      "bilan":"4f4f3b24af177f86faf7b115376363cbceb6fe307c5b6a9fc27cd5ae4d1b8536"}
ADDED=("counted_in_edition","run","source_run","reason","retry_of","source_sha256",
       "source_seal_sha256","tools_sha256","control_digest","http_digest")
PLAN_SHA={"r1":"bb06a86efbaaf9c05611cf6e71ae5099dcc2fbe538729748008f58044cb96814",
          "r2":"3cd12d0fe01b90e6208d8d8e71d824489d4deb2f9398e91d1d18ab0ee70fa991"}

def check(value,reason):
    if not value:raise ValueError(reason)

def sha(b):return sha256(b).hexdigest()

def reader(name,ed):
    path=REFERENCE/(name+".py")
    data=path.read_bytes().replace(b"\r\n",b"\n")
    check(sha(data)==PINS[name],"parent_reader")
    code=data.decode()
    if name=="bilan":
        # A separate accounting label. No numeric, cost or timing clause changes.
        before='raw["phase"]=="comparison" and raw["counted"]=="True"'
        check(code.count(before)==1,"accounting_label")
        code=code.replace(before,'raw["phase"]=="'+ed+'" and raw["counted"]=="False"')
    module=types.ModuleType("nv_"+name)
    module.__file__=str(path)
    exec(compile(code,str(path),"exec"),module.__dict__)
    return module

def paths(o):
    check(o.pairs and o.pairs==sorted(set(o.pairs)) and
          (o.pairs==[1] if o.edition=="r1" else all(2<=n<=8 for n in o.pairs)),"pairs")
    return [f"{o.edition}-{n:02}.csv" for n in o.pairs]

def verify(o):
    args=[sys.executable,"-I","-B",str(HERE/"verify_stage.py"),
          str(o.tools),str(o.captures),str(o.aks),o.edition]
    r=subprocess.run(args,capture_output=True,check=True)
    pin=r.stdout.decode("ascii").strip()
    check(re.fullmatch("[0-9a-f]{64}",pin) and pin==sha((o.tools/"SHA256SUMS").read_bytes()),"tools")
    live=o.tools/"experiments/trg-3-2-aks/neuvector/live"
    sys.path.insert(0,str(live))
    import pair as P
    check(Path(P.__file__).resolve()==(live/"pair.py").resolve() and
          P.pack(P.H.plan())+b"\n"==(live.parent/"http_plan.json").read_bytes(),"edition")
    X=reader("export",o.edition)
    check(X.P is P and X.L is P.L,"reader_selection")
    seen=set()
    ranges=[]
    source=None
    for n,name in zip(o.pairs,paths(o),strict=True):
        arms=[]
        for j in (1,2):
            run=f"nv32h-{n:02}-{j}-{o.edition}"
            folder=o.captures/("comparison-"+run+"-np8")
            arm=P.decode((folder/"dual.json").read_bytes())
            check(arm["run"]==run,"attempt")
            # This also verifies byte-identical copies, record signatures, CNI,
            # generations, UID/trace joins and all four 320-slot streams.
            checked=P.read(arm,o.aks)
            root=checked["root"]
            identities=checked["identities"]|{root["source_key"],root["decision_key"]}
            check(not seen.intersection(identities),"duplicate_identity")
            seen.update(identities)
            ranges.append((checked["start"],checked["end"]))
            condition=P.pack([root[k] for k in ("cluster_uid","namespace_uid","conditions_sha256","engines")])
            if source is None:source=condition
            check(source==condition,"different_conditions")
            arms.append(arm)
        result=P.replay(dict(arms=arms),o.aks)
        check(result["phase"]=="comparison" and result["count_towards_pairs"] is False
              and result["count_towards_"+o.edition] is True and
              set(result["lineage"])=={a["run"] for a in arms},"edition_mismatch")
        output=[]
        for arm,row in zip(arms,result["arms"],strict=True):
            check(row["pair"]==n and row["id"]==arm["run"],"pair_identity")
            output.append(dict(phase=o.edition,counted=False,plan_sha256=result["plan_sha256"],
                  counted_in_edition=True,run=row["id"],tools_sha256=pin,
                  control_digest=P.L.CONTROL,http_digest=P.L.IMAGE,
                  **{k:v for k,v in result["lineage"][row["id"]].items() if k!="series"},
                  **X.project(arm,row)))
        f=io.StringIO()
        w=csv.DictWriter(f,fieldnames=list(output[0]),lineterminator="\n")
        w.writeheader()
        w.writerows(output)
        yield name,f.getvalue().encode()
    times=sorted(ranges)
    check(all(x[1]+P.EPS<y[0] for x,y in zip(times,times[1:])),"overlap")

def audit(ed,items):
    B=reader("bilan",ed)
    plan=B.H.plan()
    if sha(B.pack(plan)+b"\n")=="e90fc016e7d5d023dc1eb3239f4423328d1bdff219cf40682f1d72a16422bf9c":
        # Public-only checks reconstruct the names from the original plan.
        plan["positions"]=[dict(p,id=p["id"]+("-"+ed if p["pair"]==1 or ed=="r2" else ""))
                           for p in plan["positions"]]
    check(sha(B.pack(plan)+b"\n")==PLAN_SHA[ed],"plan_generation")
    seen=set()
    info=None
    pairs=[]
    for name,value in items.items():
        check(len(value)<=65536 and re.fullmatch(ed+r"-0[1-8]\.csv",name),"csv")
        n=int(name[-6:-4])
        check((ed=="r1" and n==1) or (ed=="r2" and n in range(2,9)),"series")
        expected=[p for p in plan["positions"] if p["pair"]==n]
        reader_csv=csv.DictReader(io.StringIO(value.decode()),strict=True)
        fields=reader_csv.fieldnames or []
        check(len(fields)==len(set(fields)) and set(fields)==B.TEXT|B.BOOL|B.SHA|B.NUM|set(ADDED),"columns")
        rows=list(reader_csv)
        check(len(rows)==len(expected)==2,"incomplete_pair")
        pair={}
        for raw,pos in zip(rows,expected,strict=True):
            check(raw["counted_in_edition"]=="True" and raw["run"]==pos["id"] and
                  raw["source_run"]==pos["id"][:-3],"physical_id")
            meta=tuple(raw[k] for k in ("tools_sha256","control_digest","http_digest"))
            check(re.fullmatch("[0-9a-f]{64}",meta[0]) and all(re.fullmatch("sha256:[0-9a-f]{64}",s)
                  for s in meta[1:]) and meta[1]!=meta[2],"digests")
            if info is None:info=meta
            check(info==meta,"different_binaries")
            reason=raw["reason"]
            if reason=="new_physical_pair":
                check(ed=="r2" and pos["id"]!="nv32h-02-1-r2" and
                      not (raw["retry_of"] or raw["source_sha256"] or raw["source_seal_sha256"]),"fresh")
            else:
                check(all(re.fullmatch("[0-9a-f]{64}",raw[k]) for k in ("source_sha256","source_seal_sha256"))
                      and raw["source_sha256"]!=raw["raw_sha256"],"lineage")
                if ed=="r1" and pos["order"]==1:
                    check(reason=="matched_new_build" and not raw["retry_of"],"repeat_control")
                else:
                    check(reason==("recovery_state_unknown" if ed=="r1" else "preflight_only_no_fresh_grant")
                          and raw["retry_of"]==raw["source_sha256"],"retry")
            validated=B.validate(raw,pos,sha(B.pack(plan)))
            for key in ("raw_sha256","projection_sha256"):
                check(raw[key] not in seen,"reused")
                seen.add(raw[key])
            pair[raw["arm"]]=validated
        pairs.append(pair)
    check(pairs,"no_pairs")
    text=B.report(pairs)
    lines=text.splitlines()
    heading=f"# HTTP04 — série complémentaire {ed.upper()}"
    first="La paire 01 initiale reste incomplète. Le bras 01-1 valide et défavorable est conservé. Son homologue R1 sert de référence aux nouveaux binaires." if ed=="r1" else "La première tentative 02-1 a quitté la préparation avant le retrait et la fenêtre HTTP. Son journal reste distinct."
    pre=[heading,"",f"**{len(pairs)}/{1 if ed=='r1' else 7} paires** dans cette édition. La qualification et les autres éditions sont exclues.",
         "",first,"","Le débit et les seuils HTTP restent identiques. La sélection du premier droit frais et la phase du démarrage ont changé avant la mesure.",
         "",f"Les empreintes du contrôleur et des sondes sont respectivement `{info[1]}` et `{info[2]}`. Le manifeste des lecteurs et outils porte l’empreinte `{info[0]}`."]
    return ("\n".join(pre+lines[3:]).replace("](comparison-","]("+ed+"-")+"\n").encode()

def main(o):
    names=paths(o)
    if o.public:
        check(not o.write and not (o.tools or o.aks or o.captures),"public_check_only")
        items={k:(o.out/k).read_bytes() for k in names}
    else:
        check(o.tools and o.aks and o.captures,"private_inputs")
        items=dict(verify(o))
    check(list(items)==names,"pair_order")
    tag=o.edition.upper()+"_"+"-".join(f"{n:02}" for n in o.pairs)
    results={**items,"BILAN_"+tag+"_FR.md":audit(o.edition,items)}
    files={**results,**{k+".sha256":(sha(v)+"  "+k+"\n").encode() for k,v in results.items()}}
    for name,data in files.items():
        path=o.out/name
        if path.exists() or o.check or o.public:
            check(not path.is_symlink() and path.read_bytes()==data,"output_drift")
    if o.write:
        o.out.mkdir(mode=0o700,parents=True,exist_ok=True)
        for name,data in files.items():
            dest=o.out/name
            if not dest.exists():
                with dest.open("xb") as f:f.write(data)
            check(dest.read_bytes()==data,"write")
    for name,data in results.items():print(sha(data),name)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--edition",choices=("r1","r2"),required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--pairs",type=int,nargs="+",required=True)
    for k in ("tools","captures","aks"):p.add_argument("--"+k,type=Path)
    p.add_argument("--public",action="store_true")
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check",action="store_true")
    mode.add_argument("--write",action="store_true")
    mode.add_argument("--validate",action="store_true")
    try:main(p.parse_args())
    except Exception as exc:
        msg=str(exc) if isinstance(exc,ValueError) and re.fullmatch("[A-Za-z0-9_]{1,48}",str(exc)) else type(exc).__name__
        print("Export refusé — "+msg,file=sys.stderr)
        sys.exit(3)
