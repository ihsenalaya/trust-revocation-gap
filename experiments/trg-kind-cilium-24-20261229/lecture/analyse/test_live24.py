#!/usr/bin/env python3
"""Réexécuter les onze scénarios historiques avec des entrées synthétiques 2.4.

Lancer hors ligne avec python3 -B analyse/test_live24.py DOSSIER_PRIVE
Aucune assertion historique n’est remplacée. Seule la construction des données
et le répertoire temporaire sont adaptés. Ce test ne constitue pas un essai P2.
"""
import argparse
import copy
import hashlib
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


PINS = {
    "test_p2_live": "ab89bb804752f23dc8dd088e535d0acf359ee6e3ba23724c5a3a2cc0bdbb031b",
    "test_binding24": "d497bf49dcced2ce5ed43757cccfe8632ab90094e756530630d7c0d913513744",
}


def module(root, name):
    path=root/"tests"/(name+".py")
    if path.resolve()!=path or hashlib.sha256(path.read_bytes()).hexdigest()!=PINS[name]:
        raise ValueError("Jeu de tests d’origine différent")
    spec=importlib.util.spec_from_file_location("legacy_"+name,path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def adapt(legacy, binding, directory):
    """Conserver les sondes, les horloges, la source signée et les six paquets initiaux."""
    save,offline=legacy.save,legacy.offline
    [data]=offline.records(directory/"p2.json")
    meta=data["meta"]
    meta.update(version="2.4-kind",phase="acquisition")
    ns=meta["namespace"]
    pods={offline.role(p):copy.deepcopy(p) for p in data["after"]["pods"]["items"]}
    policies=data["after"]["policies"]
    policy=next(iter(policies["items"]),None)
    base,_,_,_=binding.fixture()
    ceps={}
    for i,role in enumerate(("target","client","witness")):
        pod=pods[role]
        m=pod["metadata"]
        m.setdefault("resourceVersion",str(100+i))
        host="node-a" if pod["spec"]["nodeName"]==pods["target"]["spec"]["nodeName"] else "node-b"
        pod["status"]["hostIP"]=host
        cep=copy.deepcopy(base["cep"])
        cep["metadata"]=dict(namespace=ns,name=m["name"],uid="synthetic-cep-"+role,
            resourceVersion=str(200+i),ownerReferences=[dict(apiVersion="v1",kind="Pod",name=m["name"],uid=m["uid"])])
        status=cep["status"]
        status["id"]=10+i
        status["identity"]["id"]=100+i
        status["networking"]=dict(node=host,addressing=[dict(ipv4=pod["status"]["podIP"])])
        status["external-identifiers"]["cni-attachment-id"]="synthetic-attachment-"+role
        ceps[role]=cep
    listing=dict(metadata=dict(resourceVersion="250"),items=list(ceps.values()))
    data.update(cep_before=listing,cep_final=copy.deepcopy(listing))
    save(directory/"watch-ceps.jsonl",dict(start_ns=legacy.T-legacy.NS,end_ns=data["stop_ns"]+legacy.NS,
                                          events=[],rv="250",rc=0))
    save(directory/"p2.json",data)
    packets=[row for sample in offline.records(directory/"cilium.jsonl") for row in sample["flows"]]
    for event in packets:
        event["flow"]["source"].update(identity=101,ID=11)
        event["flow"]["destination"].update(identity=100,ID=10)
    base.update(agent=legacy.AGENT,node_ip="node-a",pod=pods["target"],client_pod=pods["client"],
                cep=ceps["target"],client_cep=ceps["client"],policy_list=policies,flows=[])
    status=base["endpoint"][0]["status"]
    status.update(copy.deepcopy(ceps["target"]["status"]))
    if policy:
        for rule in base["repository"]["policy"]:
            rule["Subject"]["matchLabels"]["k8s:io.kubernetes.pod.namespace"]=ns
            rule["Labels"]=legacy.rule(policy["metadata"])
    else:
        base["repository"]["policy"]=[]
        for part in status["policy"].values():
            part["policy-enabled"]="none"
    samples=[]
    for seconds in (2,12):
        t=legacy.T+legacy.NS*seconds
        samples.append(dict(base,start_ns=t,end_ns=t+1000,flows=packets if seconds==12 else []))
    save(directory/"cilium.jsonl",*samples)


def suite(root):
    sys.path.insert(0,str(root))
    legacy=module(root,"test_p2_live")
    binding=module(root,"test_binding24")
    if legacy.ROOT!=root or legacy.live.lab.LANE!="p2":
        raise ValueError("Répertoire privé ou voie P2 non conforme")
    initial=legacy.fixture

    def fixture(*args,**kwargs):
        path,trial=initial(*args,**kwargs)
        adapt(legacy,binding,path)
        return path,trial

    def forbidden(*args,**kwargs):
        raise AssertionError("Action réelle interdite pendant un test hors ligne")

    class Adapted(legacy.Integration):
        def setUp(self):
            tmp=tempfile.TemporaryDirectory(prefix="regression-p2-24-",dir="/tmp")
            self.addCleanup(tmp.cleanup)
            phase=Path(tmp.name)/"acquisition"
            (phase/"manifests").mkdir(parents=True)
            (phase/"tests").mkdir()
            plan="manifests/p2-plan.jsonl"
            (phase/plan).write_bytes((root/plan).read_bytes())
            self.enterContext(patch.object(legacy,"ROOT",phase))
            self.enterContext(patch.object(legacy,"fixture",fixture))
            for name in ("activate","identity","preflight","cmd","local","k","run"):
                self.enterContext(patch.object(legacy.live.lab,name,side_effect=forbidden))
            super().setUp()

    tests=unittest.defaultTestLoader.loadTestsFromTestCase(Adapted)
    if tests.countTestCases()!=11:
        raise ValueError("Nombre de tests hérités inattendu")
    return tests


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("continuation",type=Path)
    args=parser.parse_args()
    root=args.continuation.resolve(strict=True)
    if root.name=="private":
        root=root/"acquisition"
    if root.name=="acquisition":
        root=root/"trg-kind-20261228t1329z-3b4e2d1"
    if root.name!="continuation" and (root/"continuation").is_dir():
        root=root/"continuation"
    if root.name!="continuation" or os.getenv("TRG_LANE")!="p2":
        parser.error("Répertoire continuation et TRG_LANE=p2 requis")
    sys.dont_write_bytecode=True
    result=unittest.TextTestRunner(verbosity=2).run(suite(root))
    return int(not result.wasSuccessful() or result.testsRun!=11 or bool(result.skipped))


if __name__=="__main__":
    sys.exit(main())
