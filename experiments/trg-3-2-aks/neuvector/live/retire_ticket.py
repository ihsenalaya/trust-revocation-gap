"""Local glue for retirement.py. All unredacted input stays in the private run folder or stdin."""
import argparse,base64,json,re,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import retirement as M
from plan import decode,pack,require as check,sha

def read(run):
    case=decode((run/"case.json").read_bytes())
    doc=decode((run/"dual.json").read_bytes())
    check(set(doc)=={"left","right","sha256","run"},"dual_fields")
    ticket=M.prepare(doc)
    data=M.L.archive(M.b64(doc["left"]),doc["sha256"],doc["run"])
    check(pack(decode(data["render.json"]))==pack(case),"different_case")
    return doc,ticket

def generate(stage,run,out,incoming):
    doc,ticket=read(run)
    journal=run/"journal.private.json"
    expected=""
    if stage!="preserve":
        if stage=="release":check(ticket["phase"]=="qualification","never_release_nominal")
        check(journal.is_file() and not journal.is_symlink(),"journal_missing")
        payload=journal.read_bytes()
        check(payload.endswith(b"\n") and b"\r" not in payload and payload.count(b"\n")==1,"journal_bytes")
        replies=decode(incoming)
        check(set(replies)=={"left","right"},"journal_fields")
        check(M.b64(replies["left"])==M.b64(replies["right"])==payload,"journal_bytes_changed")
        doc["journal"]=dict(replies,sha256=sha(payload))
        expected=M.verify_backup(ticket,doc["journal"])
    if stage=="verify":
        print(json.dumps(dict(verified=True,sha256=expected,phase=ticket["phase"],run=ticket["run"])))
        return
    check(out and out.parent.resolve()==run.resolve() and not out.exists() and not out.is_symlink(),"private_output")
    check(stage!="preserve" or not journal.exists(),"journal_already_saved")
    result=subprocess.run([sys.executable,"-I","-B",str(HERE/"retirement.py"),stage,str(out)],
                          input=pack(doc),capture_output=True,check=True)
    for name,value in (("ticket.json",pack(ticket)+b"\n"),(stage+".sh",M.script(ticket,expected))):
        check((out/name).read_bytes()==value and (sha(value)+" "+name).encode() in result.stdout.splitlines(),"local_generation")
    print(json.dumps(dict(script=sha((out/(stage+".sh")).read_bytes()),ticket=sha((out/"ticket.json").read_bytes()))))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("stage",choices=("preserve","verify","release"))
    p.add_argument("path",type=Path)
    p.add_argument("out",nargs="?",type=Path)
    o=p.parse_args()
    try:
        generate(o.stage,o.path,o.out,sys.stdin.buffer.read() if o.stage!="preserve" else b"")
    except Exception as exc:
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch("[a-z_]+",str(exc)) else type(exc).__name__
        print(reason,file=sys.stderr)
        raise SystemExit(3)
