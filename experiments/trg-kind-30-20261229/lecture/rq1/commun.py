"""Rejeu local des identifiants, dates et stratégies d’échantillonnage RQ1."""
import calendar
import csv
from collections import Counter
import datetime as dt
import hashlib
import json
from pathlib import Path
import re

BASE = Path(__file__).resolve().parent
PINS = {
    "PROTOCOLE.md": "7fb80ae6f3eeb7ded256c12f841dba0fd5833892ec94fd0adb92d0d11cb83365",
    "protocole.json": "62ce17ec66622e133835920d5969e463361a19c6792bd500c9913dba5b016454"
}
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,16}")
GHSA = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")
STAMP = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})?")
MONTHS = [f"{y}-{m:02}" for y in (2024,2025) for m in range(1,13)]
NS = 10**9
UTC = dt.timezone.utc


def require(condition, why):
    if not condition:
        raise ValueError(why)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",",":"), ensure_ascii=False, allow_nan=False)


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as src:
        return list(csv.DictReader(src))


def write_csv(path, rows, columns=None):
    rows = list(rows)
    with path.open("x", encoding="utf-8", newline="") as out:
        writer=csv.DictWriter(out,fieldnames=columns or list(rows[0]),lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def protocol():
    for name,pin in PINS.items():
        require(sha((BASE/name).read_bytes())==pin,"protocole RQ1 modifié")
    config=json.loads((BASE/"protocole.json").read_bytes())
    for name,pin in config["historical_sha256"].items():
        require(sha((BASE/"historique"/name).read_bytes())==pin,"table historique modifiée")
    return config


def previous():
    rows=read_csv(BASE/"historique/timestamps.csv")
    ids={r["cve"] for r in rows}
    require(len(ids)==len(rows)==300 and all(CVE.fullmatch(x) for x in ids),"cadre historique")
    return ids


def parse(value, source):
    """Renvoie instant UTC en ns et unité d’affichage en ns, sans flottant."""
    m=STAMP.fullmatch(value) if type(value) is str else None
    require(m is not None, "date invalide")
    base,sub,zone=m.groups()
    require(zone or source=="nvd","fuseau manquant")
    zone="+00:00" if zone in (None,"Z") else zone
    d=dt.datetime.fromisoformat(base+zone).astimezone(UTC)
    return calendar.timegm(d.timetuple())*NS+int((sub or "").ljust(9,"0")),10**(9-len(sub or ""))


def date_utc(value, source):
    return dt.datetime.fromtimestamp(parse(value,source)[0]//NS,UTC)


def project_date(value, source):
    if value is None or value=="":
        return None
    try:
        parse(value,source)
    except (ValueError,TypeError,OverflowError):
        return "invalide"
    return value


def valid_id(value, pattern):
    return value if type(value) is str and pattern.fullmatch(value) else None


def dates(row,source,published,updated,withdrawn=None):
    keys=[published,updated,withdrawn]
    values=[project_date(row.get(k),source) if k else None for k in keys]
    return dict(zip(("published","modified","withdrawn"),values))


def project_ghsa(obj):
    require(type(obj) is dict, "avis invalide")
    ids=obj.get("identifiers") or []
    require(type(ids) is list and all(type(i) is dict for i in ids),"identifiants invalides")
    candidates=[i.get("value") for i in ids if i.get("type")=="CVE"]
    if obj.get("cve_id") is not None:
        candidates.append(obj["cve_id"])
    names={valid_id(x,CVE) for x in candidates}
    gh=valid_id(obj.get("ghsa_id"),GHSA)
    consistent=all(i.get("value")==gh for i in ids if i.get("type")=="GHSA")
    return dict(ghsa=gh,cve=next(iter(names)) if len(names)==1 else None,
                ambiguous=len(names)>1 or not consistent,reviewed=obj.get("type")=="reviewed",
                reviewed_at=project_date(obj.get("github_reviewed_at"),"ghsa"),
                **dates(obj,"ghsa","published_at","updated_at","withdrawn_at"))


def project_nvd(obj):
    cve=obj["cve"]
    return dict(cve=valid_id(cve.get("id"),CVE),rejected=cve.get("vulnStatus")=="Rejected",
                **dates(cve,"nvd","published","lastModified"))


def project_osv(obj):
    return dict(cve=valid_id(obj.get("id"),CVE),**dates(obj,"osv","published","modified","withdrawn"))


def eligible(row, month, history):
    if not row["ghsa"] or not row["cve"] or row["ambiguous"]:
        return "sans_cle_unique"
    if not row["reviewed"]:
        return "hors_type"
    if row["withdrawn"] is not None:
        return "retrait"
    if row["published"] in (None,"invalide"):
        return "sans_date"
    if date_utc(row["published"],"ghsa").strftime("%Y-%m")!=month:
        return "hors_mois"
    if row["cve"] in history:
        return "historique"
    return "admissible"


def select(pages,history):
    require([p["month"] for p in pages]==MONTHS,"ordre des mois")
    frame=[]
    for p in pages:
        for i,row in enumerate(p["items"]):
            frame.append(dict(month=p["month"],index=i+1,**row,
                              category=eligible(row,p["month"],history),rank=None))
    candidates=sorted((r for r in frame if r["category"]=="admissible"),
                      key=lambda x:(parse(x["published"],"ghsa")[0],x["ghsa"]))
    unique={}
    for r in candidates:
        if r["cve"] in unique:
            r["category"]="doublon"
        else:
            unique[r["cve"]]=r
    sample=[]
    for month in MONTHS:
        group=[r for r in unique.values() if r["month"]==month]
        group.sort(key=lambda r:(sha(("20261229|"+month+"|"+r["cve"]).encode()),r["cve"]))
        for i,row in enumerate(group):
            row["rank"]=i+1
            row["category"]="retenu" if i<20 else "hors_rang"
            if i<20:
                sample.append(row)
    require(len(sample)==len({r["cve"] for r in sample})<=480,"cohorte incohérente")
    return frame,sample


def schedule(sample):
    """Définit tous les appels indépendamment des réponses des deux autres services."""
    for month in MONTHS:
        ids=[r["cve"] for r in sample if r["month"]==month]
        if ids:
            yield "nvd",month,ids
    for row in sample:
        yield "osv",row["month"],[row["cve"]]


def freeze_sample(pages,history):
    _,sample=select(pages,history)
    return sample,sha((encode(sample)+"\n").encode())
