"""Offline release eligibility. Preserve the native retained receipt and all archives."""
import argparse, base64, json, hashlib, re, sys, types
from pathlib import Path
HERE=Path(__file__).resolve().parent
AUDIT=HERE.parents[1]/"pilot/reauth21/audit"
sys.path.insert(0,str(AUDIT))
import close_idle

def need(v,why):
    if not v:raise ValueError(why)

def sha(b):return hashlib.sha256(b).hexdigest()

def verified(o):
    n=o.trial
    need(n in (21,22),"trial")
    run="trg32-pilot-c-"+str(n)
    d=o.work/(run+"-run")
    ev=d/"reassembled"/("close-c"+str(n))
    q=close_idle.helper(n,close_idle.adapter.b.loader())
    # Native private replay verifies both copies, the signed final REVOKED
    # journal, the complete agent chain, snapshot and Kept proof.
    q.prepare(types.SimpleNamespace(directory=d,stage="kept",cluster_uid=o.cluster,
              copies=o.copies,snap=o.snap,inventory=o.inventory,finish=True))
    files=q.c.unpack((d/"reassembled/capture.tgz").read_bytes())
    cfg=json.loads(files["settings.json"])
    inv=json.loads(files["inventory.json"])
    z=json.loads((ev/f"inventory{n}.json").read_bytes())
    need((ev/f"permit-c{n}.txt").read_text().strip()=="trg32-permit-cleared:"+run,"permit")
    need(any("stage=retire.cgroup_not_empty errno=2" in p.read_text() for p in d.glob("closure-Quiesce-*.private")),"native refusal")
    last=json.loads(base64.b64decode(json.loads(files["agent.jsonl"].splitlines()[-1])["payload"],validate=True))
    journal=json.loads(files["journal.json"])["data"]
    need(last["applied"] and not last["allow"] and not last["pending"] and
         last["record_sha256"]==sha(journal["record"].encode()) and
         last["generation"]==json.loads(journal["record"])["Generation"],"final signed grant")
    holder,=[json.loads(line) for line in files["agent-created.jsonl"].splitlines()
             if json.loads(line)["name"]==run+"-retire"]
    need(holder["uid"]==z["hold"]["uid"] and holder["target_uid"]==last["pod_uid"]==z["pod"] and
         z["hold"]["host_path_bound_to_target"] and z["hold"]["read_only_cgroup_spec"] and
         z["boot"]==last["boot_id"]==inv["boots"][0],"holder")
    pair=[]
    for phase,label in [("before",o.before),("after",o.after)]:
        need(re.fullmatch("r[0-9]{2}",label),"id")
        p=o.work/f"links-{n}-{label}"
        lines=(p/"receipt.private").read_text().strip().splitlines()
        need(lines[1:]==["links-complete","rc-0"],"receipt")
        j=json.loads(lines[0])
        b=j["probe"]
        need(j["holder"]==dict(holder=holder["uid"],uid=z["pod"]) and j["pod_removed"] is True and
             j["code"]==sha((HERE/"links.py").read_bytes()) and b["identity"] and b["readonly"] and
             b["phase"]==phase and b["samples"]==2 and b["parent"]==last["cgroup_id"],"probe")
        pair.append(b)
    first,second=pair
    need(first["status"]=="attached" and second["status"]=="detached" and
         first["end_ns"]<second["start_ns"] and first["maps"]==second["maps"] and
         second["pending"]==second["grant"]==0 and len(first["ids"])==len(second["ids"])==2 and
         all(x["cg"]==first["parent"] and dict(x,cg=0)==y for x,y in zip(first["ids"],second["ids"])),"detachment")
    pin=z["probe"]["first"]["pins"]["trg32"]["pod"]
    need(pin==z["probe"]["second"]["pins"]["trg32"]["pod"] and pin["secure"] and pin["count"]==6,"pin inventory")
    return dict(pod=z["pod"],inode=pin["inode"],fingerprint=pin["inventory_sha256"],
                ids=second["ids"],maps=second["maps"],parent=second["parent"],grant=0,pending=0,status="detached",
                generation=last["generation"],child=last["app_cgroup_id"],runtime=last["runtime_sha256"],
                control=last["decision_uid"],anchor=last["anchor_uid"],
                node=inv["nodes"][0],boot=inv["boots"][0],nodeuid=inv["node_uids"][0],run=run,
                cluster=inv["cluster_uid"],system=inv["system_uid"],protected=inv["namespace_uid"],
                controls=inv["controls_uid"],workload=inv["workload_uid"],ata=inv["assessment_uid"],
                probe=cfg["images"]["probe"].split(":")[-1],journal=inv["journal_uid"],
                journal_sha256=sha(journal["record"].encode()),
                image=cfg["images"]["agent"].split("/")[0]+"/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824")


def once(s,old,new):
    need(s.count(old)==1,"source drift")
    return s.replace(old,new)

def script():
    shell=(HERE/"links_check.sh").read_text()
    i=shell.index('  sys get pod "$run-retire"')
    j=shell.index('\n}\nverify()',i)
    shell=shell[:i]+'''  k get ns trg31-controls -o json |jq -e --slurpfile c "$cfg" '.metadata.uid==$c[0].controls' >/dev/null
  for ns in trg31-system trg31-controls trg31-protected;do
    k -n "$ns" get pods -o json |jq -e '(.items|length)==0' >/dev/null
  done
  k -n trg31-protected get deployment "target-i${run##*-}" -o json |
     jq -e --slurpfile c "$cfg" '.metadata.uid==$c[0].workload and .metadata.deletionTimestamp==null and .status.observedGeneration==.metadata.generation and .spec.replicas==0 and (.status.replicas//0)==0' >/dev/null
  sys get cm "$run" -o json |jq -je .data.record |sha256sum|grep -q "^$(jq -er .journal_sha256 "$cfg") "
  jq -c '{uid:.pod}' "$cfg"'''+shell[j:]
    shell=once(shell,'path:("/sys/fs/bpf/"+$run)','path:("/sys/fs/bpf/"+$run+"/trg32/"+$uid)')
    shell=once(shell,',readOnly:true,recursiveReadOnly:"Enabled"','')
    shell=once(shell,'{name:"PHASE",value:$c[0].phase}','{name:"CHECK",value:($c[0]|tojson)}')
    shell=once(shell,'and .readonly==true','and .detached==true and .remaining==0 and .status=="six-pins-removed"')
    shell=once(shell,'obj=$(sys create -f - -o json','[[ $(scope) == "$holder" ]]\n  obj=$(sys create -f - -o json')
    shell=once(shell,'trg32-links-$id','trg32-six-$id')
    shell=shell.replace('/trg-read-only','/trg-retirement').replace('links-complete','retired-six')
    shell=once(shell,'# Strictly C21/C22. A separately attested read-only mount of a single run, never the bpffs root.',
                '# C21/C22 only. Writable mount of the preverified six-pin folder after detachment.')
    return shell

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--trial",type=int,choices=(21,22),required=True)
    for k in ("before","after","id","cluster"):parser.add_argument("--"+k,required=True)
    for k in ("copies","snap","inventory"):parser.add_argument("--"+k,nargs=2,required=True)
    parser.add_argument("--work",type=Path,required=True)
    o=parser.parse_args()
    o.work=o.work.resolve()
    need(all(re.fullmatch("r[0-9]{2}",v) for v in (o.id,o.before,o.after)) and not o.work.is_relative_to(HERE.parents[3]),"work")
    a=verified(o)
    text=(HERE/"links.py").read_text()
    text=once(text,'path=base+"/"+uid','path=ROOT')
    text=once(text,'if __name__=="__main__":',(HERE/"remove_six.py").read_text()+'\nif __name__=="__main__":')
    text=once(text,'json.dumps(run(),','json.dumps(release(),')
    text=text.replace('/trg-read-only','/trg-retirement')
    text=once(text,text.splitlines()[0],'"""Targeted release, exact six detached pins only."""')
    compile(text,"release","exec")
    a.update(id=o.id,phase='after',code=sha(text.encode()))
    p=o.work/f"six-{o.trial}-{o.id}"
    p.mkdir(exist_ok=False)
    for name,value in (('links.py',text),('links_check.sh',script()),('bpfs-scope.json',json.dumps(a,separators=(',',':')))):
        (p/name).write_bytes(value.encode())
    print("verified-six")

if __name__=="__main__":main()
