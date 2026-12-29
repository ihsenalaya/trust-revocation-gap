"""Acquisition unique sans authentification. Ne pas appeler lors du rejeu.

This product uses the NVD API but is not endorsed or certified by the NVD.
"""
import argparse
import calendar
import datetime as dt
import http.client
import json
import os
from pathlib import Path
import sys
import time
from urllib.parse import urlencode

sys.path.insert(0,str(Path(__file__).resolve().parent))
import commun as c

HOSTS={"ghsa":"api.github.com","nvd":"services.nvd.nist.gov","osv":"api.osv.dev"}
BUDGET={"ghsa":24,"nvd":24,"osv":480}
SHA=c.PINS["protocole.json"]


def clock():
    return dt.datetime.now(c.UTC).isoformat(timespec="microseconds")


def target(source,month,ids):
    c.require(month in c.MONTHS,"mois hors cadre")
    if source=="ghsa":
        c.require(not ids,"requête ciblée")
        stop=calendar.monthrange(*map(int,month.split("-")))[1]
        params=dict(type="reviewed",published=f"{month}-01..{month}-{stop}",
                    sort="published",direction="asc",per_page=100)
        return "/advisories?"+urlencode(params)
    c.require(ids and all(c.CVE.fullmatch(v) for v in ids),"clé non autorisée")
    if source=="nvd":
        c.require(len(ids)<=20,"lot trop long")
        return "/rest/json/cves/2.0?"+urlencode({"cveIds":",".join(ids)},safe=",")
    c.require(source=="osv" and len(ids)==1,"requête non admise")
    return "/v1/vulns/"+ids[0]


def projection(source,obj):
    if source=="ghsa":
        c.require(type(obj) is list and len(obj)<=100,"page invalide")
        return [c.project_ghsa(row) for row in obj]
    if source=="nvd":
        rows=obj["vulnerabilities"]
        c.require(type(rows) is list and len(rows)==obj["totalResults"]<=20 and obj["startIndex"]==0,
                  "lot incomplet")
        return [c.project_nvd(row) for row in rows]
    return [c.project_osv(obj)]


def acquire(row,limit):
    source=row["source"]
    path=target(source,row["month"],row["ids"])
    headers={"User-Agent":"TRG-RQ1/3.0 (retrospective publication dates; research)",
             "Accept":"application/json","Accept-Encoding":"identity"}
    if source=="ghsa":
        headers.update({"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"})
    conn=http.client.HTTPSConnection(HOSTS[source],timeout=limit["timeout_seconds"])
    row["utc"]=clock()
    row["state"]="transport"
    try:
        conn.request("GET",path,headers=headers)
        rsp=conn.getresponse()
        row["code"]=rsp.status
        row["quota_stop"]=(rsp.getheader("X-RateLimit-Remaining")=="0" or
                           rsp.getheader("Retry-After") is not None)
        body=rsp.read(limit["maximum_bytes"]+1)
        if len(body)>limit["maximum_bytes"]:
            row["state"]="limite_taille"
            return
        row.update(sha256=c.sha(body),octets=len(body))
        if rsp.status!=200:
            row["state"]="absent" if rsp.status==404 and source=="osv" else "http"
            return
        row["state"]="format"
        try:
            row["items"]=projection(source,json.loads(body))
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
            return
        row["state"]="ok"
    except (OSError,http.client.HTTPException):
        row["state"]="transport"
    finally:
        conn.close()
        row["end_utc"]=clock()


def commit(stream,obj):
    stream.write(c.encode(obj)+"\n")
    stream.flush()
    os.fsync(stream.fileno())


class Session:
    def __init__(self,stream,limits,request=acquire,pause=time.sleep):
        self.stream,self.limit,self.request,self.pause=stream,limits,request,pause
        self.stopped=set()
        self.failures=c.Counter()
        self.counts=c.Counter()
        self.seq=0

    def get(self,source,month,ids):
        self.seq+=1
        row=dict(seq=self.seq,source=source,month=month,ids=ids,utc=None,end_utc=None,
                 code=None,state="non_demande",quota_stop=False,sha256=None,octets=None,items=[])
        if source not in self.stopped:
            if self.counts[source]:
                self.pause(self.limit["seconds_between_requests"][source])
            self.counts[source]+=1
            c.require(self.counts[source]<=BUDGET[source],"quota de protocole")
            self.request(row,self.limit)
            if row["state"] in ("ok","absent"):
                self.failures[source]=0
            else:
                self.failures[source]+=1
            if (self.failures[source]>=self.limit["max_consecutive_failures"] or
                    row["code"] in self.limit["stop_status"] or row["quota_stop"]):
                self.stopped.add(source)
        commit(self.stream,row)
        if source!="osv" or self.seq%25==0 or row["quota_stop"]:
            print(self.seq,source,month,row["state"],row["code"],len(row["items"]),flush=True)
        return row


def collect(dest):
    cfg=c.protocol()
    history=c.previous()
    dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    print("This product uses the NVD API but is not endorsed or certified by the NVD.",flush=True)
    with (dest/"observations.jsonl").open("x", encoding="utf-8") as out:
        session=Session(out,cfg["http"])
        pages=[session.get("ghsa",m,[]) for m in c.MONTHS]
        sample,pin=c.freeze_sample(pages,history)
        with (dest/"selection.json").open("x", encoding="utf-8") as selection:
            commit(selection,sample)
        c.require(c.sha((dest/"selection.json").read_bytes())==pin,"sélection non fixée")
        print("Cohorte fixée",len(sample),pin,flush=True)
        for args in c.schedule(sample):
            session.get(*args)
    with (dest/"recu.json").open("x",encoding="utf-8") as out:
        commit(out,dict(protocol=SHA,selection=pin,records=c.sha((dest/"observations.jsonl").read_bytes()),
                        attempts=dict(session.counts),stopped=sorted(session.stopped),n=len(sample),
                        end_utc=clock(),scripts={name:c.sha((c.BASE/name).read_bytes())
                                                 for name in ("commun.py","collecter.py")}))
    print("Terminé",dict(session.counts),flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination",type=Path)
    parser.add_argument("--gel",required=True,choices=[SHA])
    os.umask(0o077)
    collect(parser.parse_args().destination)
