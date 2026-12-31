"""HTTP05 h5 private replay and public consistency checks. No cloud client."""
import argparse
import csv
import io
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import edition as E
from build import need,sha
import delays as D

HTTP="sha256:fa78c7943b5c53e5aebf73b389f20a250015bbfb4d22355b066b2a548d50cc8b"
CONTROL="sha256:e0cbe61abcfbb584463e0323ad9e4d9fe32ef08afb5706ec14edf576a9e2c66f"
TOOLS="f0f27942768fe1f712358468fe29f7d2888477ff18cf1f7be206ee475396fb16"
PLAN="63949d3b57d54e03f5ae9d6e89b3dd18af27cbe2b43e880a13208f2fdec9a2ab"
EXTRA={"counted_in_edition","run","tools_sha256","control_digest","http_digest"}
PARENT="9f8991b5a1c548dce13a295ed1209af2572097736bc966ca77e6868ab3a35afa"

def parent():
    p=E.LAB/"neuvector/retry/report.py"
    source=p.read_bytes().replace(b"\r\n",b"\n")
    need(sha(source)==PARENT,"parent_reader")
    return E.module(source,p)

def lock(root):
    root=root.resolve(strict=True)
    manifest=root/"SHA256SUMS"
    need(not manifest.is_symlink() and sha(manifest.read_bytes())==TOOLS,"tools")
    files={}
    for p in root.rglob("*"):
        need(not p.is_symlink() and p.resolve()==p.absolute(),"tools_path")
        if p.is_file() and p!=manifest:files[p.relative_to(root).as_posix()]=p.read_bytes()
    need(sha(E.build.sums(files))==TOOLS,"tools_content")
    return root/"comparison"/E.L

def load(tools):
    live=lock(tools)
    sys.path.insert(0,str(live))
    import pair as P
    for m in (P,P.L,P.R,P.H,P.A):
        need(live.parent in Path(m.__file__).resolve().parents,"shadow_reader")
    need((P.L.IMAGE,P.L.CONTROL)==(HTTP,CONTROL) and sha(P.pack(P.H.plan())+b"\n")==PLAN
         and (live.parent/"http_plan.json").read_bytes()==P.pack(P.H.plan())+b"\n","plan")
    X=parent().reader("export","h5")
    need(X.P is P and X.L is P.L,"reader_selection")
    return P,X

def csv_bytes(rows,fields=None):
    f=io.StringIO()
    w=csv.DictWriter(f,fieldnames=fields or list(rows[0]),lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return f.getvalue().encode()

def names(n):return f"h5-{n:02}.csv",f"h5-{n:02}-delays.csv"

def private(o):
    P,X=load(o.tools)
    P.R.reader(o.aks)
    seen=set()
    conditions=None
    windows=[]
    result={}
    for n in o.pairs:
        arms=[]
        details=[]
        for j in (1,2):
            run=f"nv32h-{n:02}-{j}-h5"
            path=o.captures/("comparison-"+run+"-np8")/"dual.json"
            need(path.is_file() and not path.is_symlink() and not path.parent.is_symlink(),"dual")
            archive=P.decode(path.read_bytes())
            need(set(archive)=={"run","left","right","sha256"} and archive["run"]==run,"attempt")
            checked=P.read(archive,o.aks)
            info=checked["root"]
            identities=checked["identities"]|{info["source_key"],info["decision_key"]}
            need(not seen.intersection(identities),"duplicate_identity")
            seen.update(identities)
            common=P.pack([info[k] for k in ("cluster_uid","namespace_uid","campaign","conditions_sha256","engines")])
            if conditions is None:conditions=common
            need(conditions==common and info["campaign"]=="nv32h-h5","conditions")
            windows.append((checked["start"],checked["end"]))
            details.extend(D.phases(P,archive,o.aks,checked))
            arms.append(archive)
        replay=P.replay(dict(arms=arms),o.aks)
        need(replay["phase"]=="comparison" and replay["series"]=="nv32h-h5" and
             replay["count_towards_pairs"] is False and replay["count_towards_h5"] is True,"edition")
        rows=[]
        for raw,row in zip(arms,replay["arms"],strict=True):
            need(row["pair"]==n and raw["run"]==row["id"],"pair_identity")
            rows.append(dict(phase="h5",counted=False,plan_sha256=replay["plan_sha256"],counted_in_edition=True,
                             run=row["id"],tools_sha256=TOOLS,control_digest=CONTROL,http_digest=HTTP,**X.project(raw,row)))
        normal,extra=names(n)
        result[normal]=csv_bytes(rows)
        result[extra]=csv_bytes(details,D.FIELDS)
    seq=sorted(windows)
    need(all(a[1]+P.EPS<b[0] for a,b in zip(seq,seq[1:])),"overlap")
    lock(o.tools)
    return result

def parsed(data,fields):
    need(len(data)<=65536 and data.endswith(b"\n"),"csv")
    reader=csv.DictReader(io.StringIO(data.decode("utf8")),strict=True)
    need(len(reader.fieldnames)==len(set(reader.fieldnames)) and set(reader.fieldnames)==fields,"fields")
    rows=list(reader)
    need(all(None not in row and None not in row.values() for row in rows),"columns")
    return rows

def audit(selected,items):
    B=parent().reader("bilan","h5")
    plan=B.H.plan()
    if sha(B.pack(plan)+b"\n")==E.build.PLAN:
        for pos in plan["positions"]:pos["id"]+="-h5"
    need(sha(B.pack(plan)+b"\n")==PLAN,"plan_generation")
    seen=set()
    pairs=[]
    phases=[]
    for n in selected:
        a,b=names(n)
        rows=parsed(items[a],B.TEXT|B.BOOL|B.SHA|B.NUM|EXTRA)
        timing=parsed(items[b],set(D.FIELDS))
        expected=[x for x in plan["positions"] if x["pair"]==n]
        need(len(rows)==len(expected)==2,"incomplete_pair")
        pair={}
        i=0
        for row,pos in zip(rows,expected,strict=True):
            need(row["counted_in_edition"]=="True" and row["run"]==pos["id"] and
                 (row["tools_sha256"],row["control_digest"],row["http_digest"])==(TOOLS,CONTROL,HTTP),"identity")
            for key in ("raw_sha256","projection_sha256"):
                need(row[key] not in seen,"reused")
                seen.add(row[key])
            item=B.validate(row,pos,sha(B.pack(plan)))
            pair[row["arm"]]=item
            actions=["none"] if pos["stimulus"]=="control" else ["withdraw","restore"]
            for op in actions:
                need(i<len(timing),"missing_phase")
                phases.append(D.validate(timing[i],item,op))
                i+=1
            if len(actions)>1:
                need(phases[-2]["generation"]<phases[-1]["generation"],"generation")
        need(len(timing)==i,"unexpected_phase")
        pairs.append(pair)
    return summary(B,pairs,phases)

def summary(B,pairs,phases):
    lines=B.report(pairs).replace("HTTP04","HTTP05").replace("](comparison-","](h5-").splitlines()
    lines.extend(["","## De la décision à la réponse HTTP","",
        "Intervalles en millisecondes, arrondis vers l’extérieur. Le signal est le créneau prévu. Le premier résultat et le cinquième sont les fins de sondes de la première série de cinq pertes consécutives au retrait ou de cinq succès à la levée. Ces bornes décrivent le service observé et ne datent pas un paquet rejeté par une règle précise.","",
        "| Paire | Bras | Action | Signal → décision | Décision → commande | Décision → contrôle local | Décision → premier | Décision → cinquième | Signal → cinquième |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|"])
    actions={"withdraw":"Retrait","restore":"Levée","none":"Témoin"}
    for record in phases:
        def interval(k):
            l,h=record[k+"_lo_ns"],record[k+"_hi_ns"]
            return "—" if l is None else f"[{l//10**6}, {-((-h)//10**6)}]"
        n=record["run"][6:8]
        operation="activation_from_decision" if record["arm"]=="TRG32" else "observed_from_decision"
        cells=[f"[{n}](h5-{n}-delays.csv)",record["arm"],actions[record["action"]],
            *(interval(k) for k in ("decision_from_signal","decision_to_command",operation,
                                    "first_from_decision","confirmation_from_decision","confirmation_from_signal"))]
        lines.append("| "+" | ".join(cells)+" |")
    lines.extend(["","TRG32 mesure la réception par l’agent et l’écriture locale encadrée. NeuVector mesure l’intention de PATCH du pont et le constat final du contrôleur après relecture. Ces jalons sont distincts. La décision signée ne démontre à elle seule aucun blocage. Le tiret indique une valeur inapplicable ou non observée. Le détail des phases et des coûts figure en nanosecondes et octets dans les tableaux liés.",
        "","Les identifiants « -h5 » appartiennent uniquement à cette série. Les qualifications, HTTP04 et les reprises R1/R2 restent hors de ce dénominateur. Les empreintes des fichiers publics permettent de contrôler leur cohérence. Seules les deux copies privées de chaque bras permettent de vérifier les signatures et de recalculer les observations.",
        "",f"Contrôleur {CONTROL}. Image commune {HTTP}. Outils {TOOLS}."])
    return ("\n".join(lines)+"\n").encode("utf-8")

def main(o):
    need(o.pairs and o.pairs==sorted(set(o.pairs)) and all(1<=n<=8 for n in o.pairs),"pairs")
    if o.public:
        need(o.check and not (o.tools or o.aks or o.captures),"public_check_only")
        items={k:(o.out/k).read_bytes() for n in o.pairs for k in names(n)}
    else:
        need(o.tools and o.captures and o.aks,"private_inputs")
        items=private(o)
    name="BILAN_H5_"+"-".join(f"{n:02}" for n in o.pairs)+"_FR.md"
    items[name]=audit(o.pairs,items)
    files={**items,**{k+".sha256":(sha(v)+"  "+k+"\n").encode() for k,v in items.items()}}
    for k,data in files.items():
        path=o.out/k
        need(not path.is_symlink(),"link")
        if o.check or path.exists():need(path.read_bytes()==data,"output_drift")
    if o.write:
        o.out.mkdir(mode=0o700,parents=True,exist_ok=True)
        for k,data in files.items():
            dest=o.out/k
            if not dest.exists():
                with dest.open("xb") as h:h.write(data)
            need(dest.read_bytes()==data,"write")
    for k,data in items.items():print(sha(data),k)

if __name__=="__main__":
    cli=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("tools","captures","aks","out"):cli.add_argument("--"+k,type=Path,required=k=="out")
    cli.add_argument("--pairs",type=int,nargs="+",required=True)
    cli.add_argument("--public",action="store_true")
    mode=cli.add_mutually_exclusive_group(required=True)
    for k in ("check","write","validate"):mode.add_argument("--"+k,action="store_true")
    try:main(cli.parse_args())
    except Exception as exc:
        reason=str(exc) if type(exc) is ValueError and re.fullmatch("[a-z_]{2,40}",str(exc)) else type(exc).__name__
        print("Rejeu refusé — "+reason,file=sys.stderr)
        sys.exit(3)
