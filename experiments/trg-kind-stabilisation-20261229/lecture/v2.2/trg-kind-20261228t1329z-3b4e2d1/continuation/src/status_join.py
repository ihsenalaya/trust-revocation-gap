"""Tie API transport events to an actual reconciliation. Never infer a PUT from a transition."""
import collections,json

def join(rows,calls):
    by=collections.defaultdict(dict)
    http=collections.defaultdict(list)
    for row in rows:
        rec=row["reconcile_id"]
        if not rec or row["phase"] in by[rec]:raise ValueError("missing or ambiguous status event")
        by[rec][row["phase"]]=row
    for call in calls:
        if call.get("reconcile_id"):http[call["reconcile_id"]].append(call)
    out=[]
    conflicts={}
    for rec,steps in by.items():
        a,b=steps.get("request"),steps.get("response")
        item=steps.get("decision") or a or b
        uid=item["uid"]
        link=dict(reconcile_id=rec,uid=uid,name=item["name"],decision=steps.get("decision"),request=a,response=b,
                  evidence="GET_bounds_required",http_code=None,write_bounds=None,
                  retry_after_conflict=conflicts.get(uid),actions=[r for r in http[rec] if r["method"] in ("PATCH","POST","DELETE")])
        out.append(link)
        if not a or not b:continue
        if not uid or not all(a[x]==b[x] for x in ("uid","name","state","action")) or a["mono_ns"]>b["mono_ns"]:
            raise ValueError("mixed identity or reversed status clock")
        hits=[r for r in http[rec] if r["method"]=="PUT" and r["path"].endswith("/artifacttrustassessments/"+a["name"]+"/status")
              and a["mono_ns"]<=r["start_clock_mono_ns"]<=r["headers_clock_mono_ns"]<=b["mono_ns"]]
        if len(hits)!=1:continue
        r=hits[0]
        link["http_code"]=r["code"]
        link["transport"]=r
        if r["code"]==409:
            conflicts[uid]=rec
            link["evidence"]="conflict"
        if not b["failed"] and not r["failed"] and 200<=r["code"]<300 and a["resource_version"] and b["resource_version"] and a["resource_version"]!=b["resource_version"]:
            link.update(evidence="attributed",write_bounds=[r["start_clock_mono_ns"],r["headers_clock_mono_ns"]])
            conflicts.pop(uid,None)
    return out

def for_attempt(root,attempt):
    def read(name):
        return [json.loads(s) for s in (root/"logs"/(attempt+"-"+name+".jsonl")).read_text().splitlines()]
    result=join(read("status"),read("transport"))
    if not result:raise ValueError("absent status traces")
    return result
