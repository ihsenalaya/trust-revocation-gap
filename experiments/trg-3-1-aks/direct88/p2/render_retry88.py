"""P2 retry only. Produce a distinct inline build, keep the frozen reader unchanged."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import render88


def once(source, old, new):
    if source.count(old)!=1:
        raise ValueError("read88-source-drift")
    return source.replace(old,new)


def adapt(data, name, prior):
    p=json.loads(data["trial.json"])
    if (p["name"],p["retry_of"])!=(name,prior) or name[-2:]=="01" or prior!=name[:-2]+f"{int(name[-2:])-1:02d}":
        raise ValueError("retry-chain")
    body=data["read88.py"]
    if p["pins"]["read88.py"]!=hashlib.sha256(body.encode()).hexdigest():
        raise ValueError("parent-sha")
    writer=Path(__file__).with_name("httpwriter.py").read_text(encoding="utf-8")
    body=once(body,"def main():",writer+"\n\ndef main():")
    body=once(body,"with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:",
              "with HTTPWriter(self.log) as writer, concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:")
    body=once(body,'self.log("http",r)','writer.submit(r)')
    body=once(body,"i=max(i+1,(now()-start+PERIOD-1)//PERIOD)",
              """i=http_next(i,now(),start,PERIOD)
            self.data["writer"]={"submitted":writer.sent,"durable":writer.stored}
        except HTTPWriteFault as e:
            self.errors.append(str(e))
            self.data["writer_error"]=str(e)""")
    compile(body,"read88.py","exec")
    data["read88.py"]=body
    p["http_writer"]={"version":"p2-http-1","capacity":16,
                      "parent":p["pins"]["read88.py"],"source":hashlib.sha256(writer.encode()).hexdigest()}
    p["pins"]["read88.py"]=hashlib.sha256(body.encode()).hexdigest()
    data["trial.json"]=json.dumps(p)


def render(args):
    objects=list(render88.render(args))
    code,=(o["data"] for o in objects if o["kind"]=="ConfigMap" and "read88.py" in o["data"])
    adapt(code,args.id,args.retry_of)
    for o in objects:
        o["metadata"].setdefault("labels",{})["trg31.io/p2-run"]=args.id
    return objects


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--nodes",nargs=2,required=True)
    ap.add_argument("--id",required=True)
    ap.add_argument("--rank",type=int,required=True)
    ap.add_argument("--registry",required=True)
    ap.add_argument("--retry-of",required=True)
    print(json.dumps(dict(apiVersion="v1",kind="List",items=render(ap.parse_args())),separators=(",",":")))
