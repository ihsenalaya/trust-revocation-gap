"""Collecte ARM minimale depuis une seule identité ACI. Aucun PUT, POST, client CLI ou secret enregistré."""
import email.utils
import hashlib
import http.client
import ipaddress
import os
from pathlib import Path
import re
import ssl
import sys
import time
import urllib.parse as url
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parent))
import admit as a

HOST = "management.azure.com"
MAX = 16 << 20
REGION = a.REGION
NETWORK_API = "2026-03-01"
STORAGE_API = "2023-05-01"
TAGS = ("campaign","owner","purpose","limitEUR","expiry","evidenceDays")
LAB_READS = ("group","resources","cluster","registry","storage","container","retention","workflow","append")
need = a.need


def keep(obj, fields):
    need(type(obj) is dict)
    return {k:obj[k] for k in fields if k in obj}


def base_resource(doc, expected):
    a.eq(doc["id"],expected)
    result = keep(doc,("name","id","type","location","kind"))
    if "tags" in doc and doc["tags"] is not None:
        result["tags"]=keep(doc["tags"], TAGS)
    return result


def endpoint(path, query):
    return path+"?"+url.urlencode(query)


def continuation(link, path, query):
    u=url.urlsplit(link)
    need(u.scheme=="https" and u.netloc.lower()==HOST and u.path.lower()==path.lower()
         and not u.fragment and u.query and len(link)<=8192 and link.isascii())
    fields=url.parse_qsl(u.query,strict_parsing=True)
    data={k.lower():v for k,v in fields}
    need(len(data)==len(fields))
    expected={k.lower():v for k,v in query.items()}
    for k,v in expected.items():
        need(data.get(k)==v)
    need(set(data)-set(expected) <= {"$skiptoken","skiptoken","$skip","$top","continuationtoken"})
    return u.path+"?"+u.query


def imds(client):
    q={"api-version":"2018-02-01","resource":"https://management.azure.com/","client_id":a.uuid(client)}
    remote=http.client.HTTPConnection("169.254.169.254",timeout=8)
    try:
        remote.request("GET",endpoint("/metadata/identity/oauth2/token",q),headers={"Metadata":"true"})
        result=remote.getresponse()
        need(result.status==200)
        data=result.read(65537)
        need(len(data)<=65536)
        obj=a.decode(data)
        need(obj["token_type"]=="Bearer" and int(obj["expires_on"])>time.time()+300)
        if "client_id" in obj:
            a.eq(obj["client_id"],client)
        token=obj["access_token"]
        need(isinstance(token,str) and 0<len(token)<32768 and not re.search(r"\s",token))
        return token
    finally:
        remote.close()


class ARM:
    def __init__(self,subscription,bearer):
        self.subscription="/subscriptions/"+a.uuid(subscription)
        self.token=bearer
        self.ctx=ssl.create_default_context()
        self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.limit=time.monotonic()+240
        self.calls=[]
        self.received=0

    def request(self,kind,target,version,allow_missing=False):
        lab=self.subscription+"/resourcegroups/rg-"+a.CAMPAIGN
        need(kind in LAB_READS and (target.split("?",1)[0].lower()==lab or target.lower().startswith(lab+"/")) and
             not any(t in target.split("?",1)[0] for t in ("%","#","..","\\")) and
             len(self.calls)<100 and time.monotonic()<self.limit)
        conn=http.client.HTTPSConnection(HOST,port=443,timeout=12,context=self.ctx)
        try:
            t=time.monotonic_ns()
            conn.request("GET",target,headers={"Authorization":"Bearer "+self.token,
                                              "Accept":"application/json","Accept-Encoding":"identity"})
            reply=conn.getresponse()
            raw=reply.read(MAX+1)
            self.received+=len(raw)
            need(len(raw)<=MAX and self.received<=128<<20)
            proof=dict(kind=kind,api=version,status=reply.status,payload_sha256=a.sha(raw),
                       elapsed_ns=time.monotonic_ns()-t)
            self.calls.append(proof)
            server=email.utils.parsedate_to_datetime(reply.getheader("Date"))
            need(abs(time.time()-server.timestamp())<=30)
            req=reply.getheader("x-ms-request-id") or reply.getheader("x-ms-correlation-request-id")
            need(req)
            proof.update(server_utc=a.utc(server.timestamp()),request_sha256=a.sha(req.encode()))
            if allow_missing and reply.status==404:
                reason=a.decode(raw)["error"]["code"]
                expected={"nodes_group":"ResourceGroupNotFound","cluster":"ResourceNotFound"}
                need(expected[kind]==reason)
                return None
            need(reply.status==200)
            return a.decode(raw)
        finally:
            conn.close()

    def get(self,kind,path,version,allow_missing=False):
        return self.request(kind,endpoint(path,{"api-version":version}),version,allow_missing)

    def pages(self,kind,path,version,params=None):
        query={"api-version":version,**(params or {})}
        target=endpoint(path,query)
        seen=set()
        while True:
            need(target not in seen and len(seen)<40)
            seen.add(target)
            item=self.request(kind,target,version)
            need(type(item["value"]) is list)
            yield from item["value"]
            if "nextLink" not in item or item["nextLink"] in (None,""):
                return
            target=continuation(item["nextLink"],path,query)


def safe_ranges(networks, own):
    # Aucun nom, ID, préfixe tiers ou topologie étrangère ne sort du processus.
    wanted={k:ipaddress.ip_network(a.NETWORK[k]) for k in ("vnet","pods","services")}
    counts={k:0 for k in wanted}
    total=addresses=0
    known=False
    for network in networks:
        total+=1
        ranges=network["properties"]["addressSpace"]["addressPrefixes"]
        need(type(ranges) is list and ranges)
        if network["id"].lower()==own.lower():
            known=True
        for cidr in ranges:
            addresses+=1
            prefix=ipaddress.ip_network(cidr)
            for key, target in wanted.items():
                if target.overlaps(prefix):
                    counts[key]+=1
    return dict(campaign=a.CAMPAIGN,requested=wanted_strings(wanted),examined_networks=total,
                examined_prefixes=addresses,conflicts=counts,own_network_present=known,nextLink=None)


def wanted_strings(wanted):
    return {k:str(v) for k,v in wanted.items()}


def quota_pair(compute, network, family):
    keep_names={"cores",family.lower(),"publicipaddresses","loadbalancers"}
    rows=[]
    for group in (compute,network):
        for v in group:
            code=v["name"]["value"]
            if code.lower() in keep_names:
                rows.append(dict(name={"value":code},limit=a.integer(v["limit"]),
                                 currentValue=a.integer(v["currentValue"])))
    need(len(rows)==4 and {v["name"]["value"].lower() for v in rows}==keep_names)
    return dict(location=REGION,value=rows,nextLink=None)


class Facts:
    def __init__(self, arm):
        self.arm=arm
        self.sub=arm.subscription
        self.root=self.sub+"/resourceGroups/rg-"+a.CAMPAIGN
        self.api=self.root+"/providers/"
        self.cluster=self.api+"Microsoft.ContainerService/managedClusters/aks-trg31-19d3b7b"
        self.registry=self.api+"Microsoft.ContainerRegistry/registries/trg31img19d3b7b261229"
        self.network=self.api+"Microsoft.Network/virtualNetworks/vnet-"+a.CAMPAIGN
        self.skus=None

    def group(self):
        obj=self.arm.get("group",self.root,"2022-09-01")
        out=base_resource(obj,self.root)
        need(out["location"]==REGION and out["tags"]["campaign"]==a.CAMPAIGN and
             out["tags"]["owner"]=="trg31-research" and out["tags"]["purpose"]=="isolated-lab"
             and out["tags"]["limitEUR"]=="30" and out["tags"]["expiry"]==a.END)
        need(obj["properties"]["provisioningState"]=="Succeeded")
        return dict(out,properties=keep(obj["properties"],["provisioningState"]))

    def resources(self):
        targets=[self.cluster,self.registry,self.network,
                 self.api+"Microsoft.Network/networkSecurityGroups/nsg-"+a.CAMPAIGN,
                 self.api+"Microsoft.ManagedIdentity/userAssignedIdentities/trg31-aks-control",
                 self.api+"Microsoft.ManagedIdentity/userAssignedIdentities/trg-collector"]
        selected={k.lower() for k in targets}
        observed=[]
        for item in self.arm.pages("resources",self.root+"/resources","2021-04-01"):
            if item["id"].lower() in selected:
                observed.append(base_resource(item,item["id"]))
        return dict(campaign=a.CAMPAIGN,resources=observed,nextLink=None)

    def vacant(self):
        obj=self.arm.get("cluster",self.cluster,"2025-10-01",allow_missing=True)
        if obj is None:
            return dict(http=404)
        return dict(http=200,target=base_resource(obj,self.cluster),
                    state=keep(obj["properties"],("provisioningState","powerState","kubernetesVersion")))

    def ownership(self,resources):
        root=self.sub+"/resourceGroups/"+a.COMPUTE["node_resource_group"]
        node=self.arm.get("nodes_group",root,"2022-09-01",allow_missing=True)
        if node is None:
            return dict(resources,nodes_group_http=404)
        a.eq(node["id"],root)
        out=dict(resources,nodes_group_http=200)
        if "managedBy" in node:
            a.eq(node["managedBy"], self.cluster)
            out["nodes_managed_by"]=node["managedBy"]
        return out

    def history(self, until):
        expr="eventTimestamp ge '%s' and eventTimestamp le '%s' and resourceUri eq '%s'"%(a.START,until,self.cluster)
        sel="eventTimestamp,operationName,status,resourceId,eventDataId"
        path=self.sub+"/providers/Microsoft.Insights/eventtypes/management/values"
        entries=[]
        for row in self.arm.pages("activity",path,"2015-04-01",{"$filter":expr,"$select":sel}):
            a.eq(row["resourceId"],self.cluster)
            when=row["eventTimestamp"]
            need(a.ts(a.START)<=a.ts(when)<=a.ts(until))
            action=row["operationName"]["value"]
            status=row["status"]["value"]
            need(re.fullmatch(r"[a-zA-Z0-9._/-]{1,190}",action) and re.fullmatch("[a-zA-Z]{1,24}",status))
            entries.append(dict(utc=when,action=action,status=status,
                                event_sha256=a.sha(row["eventDataId"].encode())))
        return dict(target_sha256=a.sha(self.cluster.lower().encode()),start=a.START,until=until,events=entries)

    def versions(self):
        path=self.sub+"/providers/Microsoft.ContainerService/locations/"+REGION+"/kubernetesVersions"
        obj=self.arm.get("versions",path,"2025-05-01")
        need(type(obj["values"]) is list and not obj.get("nextLink"))
        values=[keep(i,("version","isPreview","patchVersions","capabilities"))
                for i in obj["values"] if i["version"]=="1.35"]
        return dict(location=REGION,values=values)

    def sku(self):
        path=self.sub+"/providers/Microsoft.Compute/skus"
        candidate=[]
        for row in self.arm.pages("sku",path,"2021-07-01",{"$filter":"location eq '"+REGION+"'"}):
            if row["resourceType"]=="virtualMachines" and row["name"]==a.COMPUTE["vm_size"]:
                item=keep(row,("name","family","locations","resourceType","restrictions"))
                item["capabilities"]=[keep(c,("name","value")) for c in row["capabilities"] if c["name"] in
                                      ("vCPUs","MemoryGB","HyperVGenerations","CpuArchitectureType")]
                candidate.append(item)
        self.skus=candidate
        return dict(value=candidate,nextLink=None)

    def ranges(self):
        return safe_ranges(self.arm.pages("networks",self.sub+"/providers/Microsoft.Network/virtualNetworks",
                                          NETWORK_API),self.network)

    def acr(self):
        obj=self.arm.get("registry",self.registry,"2025-11-01")
        out=base_resource(obj,self.registry)
        need(out["tags"]["campaign"]==a.CAMPAIGN)
        return dict(out,properties=keep(obj["properties"],("provisioningState","adminUserEnabled",
                                                          "anonymousPullEnabled","roleAssignmentMode")))

    def account(self,account):
        need(account in (a.A,a.B))
        path=self.api+"Microsoft.Storage/storageAccounts/"+account
        obj=self.arm.get("storage",path,STORAGE_API)
        out=base_resource(obj,path)
        need(out["tags"]["campaign"] == a.CAMPAIGN)
        out["properties"]=keep(obj["properties"],("provisioningState","minimumTlsVersion",
            "supportsHttpsTrafficOnly","allowBlobPublicAccess","allowSharedKeyAccess","defaultToOAuthAuthentication"))
        out["containers"]={}
        return out

    def container(self,account,container):
        need(account in (a.A,a.B) and container in ("tfstate","state","source","evidence"))
        root=self.api+"Microsoft.Storage/storageAccounts/"+account+"/blobServices/default/containers/"
        obj=self.arm.get("container",root+container,STORAGE_API)
        a.eq(obj["id"],root+container)
        return keep(obj["properties"],("publicAccess","hasImmutabilityPolicy","hasLegalHold"))

    def policy(self,account):
        need(account in (a.A,a.B))
        path=(self.api+"Microsoft.Storage/storageAccounts/"+account+
              "/blobServices/default/containers/evidence/immutabilityPolicies/default")
        obj=self.arm.get("retention",path,STORAGE_API)
        a.eq(obj["id"],path)
        out=keep(obj["properties"],("state","allowProtectedAppendWrites","allowProtectedAppendWritesAll"))
        if "immutabilityPeriodSinceCreationInDays" in obj["properties"]:
            out["immutabilityDays"]=obj["properties"]["immutabilityPeriodSinceCreationInDays"]
        return out

    def append_role(self):
        # Identifiant déterministe de l'amorçage .NET, ordre des octets GUID inclus.
        key=hashlib.sha256((self.root+"/append-verify").encode()).digest()[:16]
        path=self.api+"Microsoft.Authorization/roleDefinitions/"+str(uuid.UUID(bytes_le=key))
        obj=self.arm.get("append",path,"2022-04-01")
        # The scoped GET returns a subscription ID. Verify the sole assignable group too.
        a.eq(obj["id"],self.sub+"/providers/Microsoft.Authorization/roleDefinitions/"+str(uuid.UUID(bytes_le=key)))
        p=obj["properties"]
        need(p["roleName"] == a.CAMPAIGN+"-append-verify" and
             [v.lower() for v in p["assignableScopes"]] == [self.root.lower()])
        need(p["type"]=="CustomRole" and len(p["permissions"])==1)
        row=p["permissions"][0]
        need(row["actions"]==[] and row["notActions"]==[] and row["notDataActions"]==[]
             and len(row["dataActions"])==2 and set(x.lower() for x in row["dataActions"])==
             {"microsoft.storage/storageaccounts/blobservices/containers/blobs/"+op for op in ("read","write")})
        out=keep(p,("roleName","type","assignableScopes"))
        out["permissions"]=[keep(row,("actions","dataActions","notActions","notDataActions")) for row in p["permissions"]]
        return dict(id=obj["id"],properties=out)

    def workflow(self):
        path=self.api+"Microsoft.Logic/workflows/trg31-safe-stop"
        obj=self.arm.get("workflow",path,"2019-05-01")
        out=base_resource(obj,path)
        need(out["tags"]["campaign"]==a.CAMPAIGN)
        p=obj["properties"]
        state=keep(p,("state","provisioningState"))
        state["definition_sha256"]=a.sha(a.pack(p["definition"]))
        self.observed=state
        guard=self.api+"Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop"
        ident=obj["identity"]["userAssignedIdentities"]
        need(len(ident)==1 and next(iter(ident)).lower()==guard.lower())
        params=p["parameters"]
        need(params["campaign"]["value"]==a.CAMPAIGN)
        a.eq(params["aks"]["value"],self.cluster)
        need(params["watchdog"]["value"]=="https://"+a.A+".blob.core.windows.net/state/watchdog.json")
        a.ts(params["deadline"]["value"])
        # Un workflow étranger ou différent peut contenir des secrets. Ne jamais le sérialiser.
        expected=a.decode((Path(__file__).resolve().parents[1]/"terraform"/"safety"/"watchdog.json").read_bytes())
        def walk(v):
            if isinstance(v,list):
                for i in v:
                    walk(i)
            elif isinstance(v,dict):
                if v.get("type") == "ManagedServiceIdentity":
                    a.eq(v.pop("identity"),guard)
                for c in v.values():
                    walk(c)
        normalized=a.decode(a.pack(p["definition"]))
        walk(normalized)
        need(a.pack(expected)==a.pack(normalized))
        parameter_names=("campaign","aks","watchdog","deadline")
        result=dict(state=p["state"],provisioningState=p["provisioningState"],
                    definition=p["definition"],parameters={k:{"value":params[k]["value"]} for k in parameter_names})
        return dict(out,properties=result,identity=dict(userAssignedIdentities={
            k:keep(v,("principalId",)) for k,v in ident.items()}))


def collect(ops,files,checks,api):
    for key,fn in ops:
        pos=len(api.calls)
        try:
            files[key+".json"]=fn()
            checks[key]="READ"
        except Exception:
            status=api.calls[-1]["status"] if len(api.calls)>pos else None
            checks[key]="HTTP_"+str(status) if status and status != 200 else "UNVERIFIED"


def lab_only(f):
    arm=f.arm
    files,checks={},{}
    collect([("group",f.group)],files,checks,arm)
    # Une réponse positive d'un groupe portant des tags étrangers ferme cette voie.
    if "group.json" not in files and arm.calls and arm.calls[-1]["status"]==200:
        return files,checks
    collect([("lab-resources",f.resources),("target-presence",f.vacant),("acr",f.acr),
             ("append-role",f.append_role),("workflow",f.workflow)],files,checks,arm)
    if hasattr(f,"observed"):
        files["workflow-state.json"]=f.observed
    for key,account in (("primary",a.A),("secondary",a.B)):
        operations=[(key,lambda:f.account(account)),(key+"-retention",lambda:f.policy(account))]
        for cname in (("evidence","tfstate","state","source") if account==a.A else ("evidence",)):
            operations.append((key+"-"+cname,lambda c=cname:f.container(account,c)))
        collect(operations,files,checks,arm)
        if key+".json" in files:
            area=files[key+".json"]["containers"]
            for k in ("evidence","tfstate","source","state"):
                if key+"-"+k+".json" in files:
                    area[k]=files[key+"-"+k+".json"]
            if "evidence" in area and key+"-retention.json" in files:
                area["evidence"].update(files[key+"-retention.json"])
    if "primary.json" in files and "secondary.json" in files:
        files["accounts.json"]={"accounts":[files["primary.json"],files["secondary.json"]]}
    return files,checks


class ReviewedReads(ARM):
    """Adaptateur GET d'une session approuvée. Aucun jeton ni identité de session dans ce module."""
    def __init__(self,get,subscription):
        self.subscription="/subscriptions/"+a.uuid(subscription)
        self.calls=[]
        self.reader=get
        self.received=0

    def request(self,kind,target,version,allow_missing=False):
        need(kind in ("nodes_group","versions","sku","compute_usage","network_usage","networks","activity")
             and target.lower().startswith(self.subscription+"/") and len(self.calls)<100)
        status,raw=self.reader(target)
        need(type(status) is int and 100<=status<=599 and type(raw) is bytes and len(raw)<=MAX)
        self.received+=len(raw)
        need(self.received<=128<<20)
        self.calls.append(dict(kind=kind,api=version,status=status,payload_sha256=a.sha(raw)))
        if allow_missing and status==404:
            need(kind=="nodes_group" and a.decode(raw)["error"]["code"]=="ResourceGroupNotFound")
            return None
        need(status==200)
        return a.decode(raw)


def public_capacity(get, subscription_id, until_utc, lab_resources=None):
    """Retour : (projections privées, journal minimal). Le rappel reçoit seulement un chemin ARM."""
    need(a.ts(a.START) < a.ts(until_utc) <= a.ts(a.END))
    arm=ReviewedReads(get,subscription_id)
    f=Facts(arm)
    files,checks={},{}
    ops=[("versions",f.versions),("skus",f.sku),("network-overlap",f.ranges),
         ("target-history",lambda:f.history(until_utc))]
    if lab_resources is not None:
        need(lab_resources["campaign"]==a.CAMPAIGN and lab_resources["nextLink"] is None)
        need(all(item["id"].lower().startswith(f.root.lower()+"/providers/") for item in lab_resources["resources"]))
        ops.append(("ownership",lambda:f.ownership(lab_resources)))
    else:
        def nodes_group():
            path=f.sub+"/resourceGroups/"+a.COMPUTE["node_resource_group"]
            record=arm.get("nodes_group",path,"2022-09-01",allow_missing=True)
            if record is None:
                return dict(http=404)
            a.eq(record["id"],path)
            return dict(http=200)
        ops.append(("nodes-group",nodes_group))
    collect(ops,files,checks,arm)
    family=f.skus[0].get("family") if f.skus and len(f.skus)==1 else None
    if type(family) is not str or not re.fullmatch(r"[a-zA-Z0-9._-]{1,89}",family):
        family=None
    def usage(compute):
        service="Microsoft.Compute" if compute else "Microsoft.Network"
        suffix="/providers/"+service+"/locations/"+REGION+"/usages"
        rows=arm.pages("compute_usage" if compute else "network_usage",arm.subscription+suffix,
                       "2024-07-01" if compute else NETWORK_API)
        allowed={"cores"} if compute else {"publicipaddresses","loadbalancers"}
        if family and compute:
            allowed.add(family.lower())
        selected=[]
        for t in rows:
            meter=t["name"]["value"]
            if meter.lower() in allowed:
                selected.append(dict(name=dict(value=meter),limit=a.integer(t["limit"]),
                                     currentValue=a.integer(t["currentValue"])))
        need(selected)
        return dict(location=REGION,nextLink=None,value=selected)
    collect([("quota-compute",lambda:usage(True)),("quota-network",lambda:usage(False))],files,checks,arm)
    if family:
        collect([("quota",lambda:quota_pair(files["quota-compute.json"]["value"],
                                             files["quota-network.json"]["value"],family))],files,checks,arm)
    return files,dict(checks=checks,calls=arm.calls)


def main():
    need(os.name=="posix" and os.environ.get("TRG_ARM_INVENTORY")=="1" and len(sys.argv)==2
         and os.environ.get("TRG_CAMPAIGN")==a.CAMPAIGN)
    os.umask(0o077)
    dest=Path(sys.argv[1])
    dest.mkdir(mode=0o700,exist_ok=False)
    start=int(time.time())
    need(a.ts(a.START)<=start<a.ts(a.END))
    sub=a.uuid(os.environ["ARM_SUBSCRIPTION_ID"].lower())
    client=a.uuid(os.environ["AZURE_CLIENT_ID"].lower())
    arm=ARM(sub,imds(client))
    facts=Facts(arm)
    material,checks=lab_only(facts)
    pins={k:a.write(dest,k,v) for k,v in material.items()}
    trace=dict(schema="trg.aks.arm-read/1",scope="lab_only",started=a.utc(start),
               ended=a.utc(time.time()),checks=checks,calls=arm.calls,files=pins)
    a.write(dest,"arm-reads.json",trace)
    for name,status in checks.items():
        print("ARM_FACT",name,status,flush=True)
    return 0 if all(status=="READ" for status in checks.values()) else 3


if __name__=="__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit("ARM_FACTS_REFUS")

