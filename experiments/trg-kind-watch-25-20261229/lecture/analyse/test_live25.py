#!/usr/bin/env python3
"""Réexécuter les onze scénarios historiques avec des entrées synthétiques 2.5.

Lancer hors ligne avec python3 -B analyse/test_live25.py DOSSIER_PRIVE
Dix scénarios sont inchangés. Le scénario de surveillance et de réutilisation
d’adresse porte sur quatorze segments et conserve les assertions causales.
Deux contrôles d’intégrité s’y ajoutent. Aucune mesure expérimentale n’est créée.
"""
import argparse
import copy
import hashlib
import importlib.util
import os
from pathlib import Path
import sys
import socket
import subprocess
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


def segment_watches(legacy, directory, data):
    """Répartir les événements synthétiques existants sans en ajouter ni en omettre."""
    from src import watch25
    tick = legacy.NS
    start = legacy.T - tick
    signal = data["stop_ns"]
    step = 6 * tick
    if signal - start != 13 * step:
        raise ValueError("horizon inattendu de la fixture historique")
    data.update(signal_ns=signal, watch_join_ns=signal+step+1000)
    kinds = (*legacy.offline.WATCH, "ceps")
    if len(set(kinds)) != 8:
        raise ValueError("population des surveillances")
    for kind in kinds:
        path = directory / ("watch-"+kind+".jsonl")
        [original] = legacy.offline.records(path)
        versions = original["rv"]
        buckets = [[] for _ in range(14)]
        for event in original["events"]:
            when = (data["deletion"]["end_ns"] if event["type"]=="DELETED"
                    else legacy.T + tick)
            buckets[(when-start)//step].append(event)
        parts = []
        for i, events in enumerate(buckets):
            begin = start+i*step
            last = i == len(buckets)-1
            parts.append(dict(rv=versions, rc=original["rc"], events=events, seq=i,
                              start_ns=begin, end_ns=begin+step, duration_ns=step,
                              final=last, signal_ns=signal if last else None))
            if events:
                versions = events[-1]["object"]["metadata"]["resourceVersion"]
        legacy.save(path, *parts)
    data["watch_proof"] = watch25.prove(directory, data)


def adapt(legacy, binding, directory):
    """Conserver les sondes, les horloges, la source signée et les six paquets initiaux."""
    save,offline=legacy.save,legacy.offline
    [data]=offline.records(directory/"p2.json")
    meta=data["meta"]
    meta.update(version="2.5-kind",phase="acquisition")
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
    segment_watches(legacy, directory, data)
    save(directory/"p2.json",data)


def suite(root):
    sys.path.insert(0,str(root))
    sys.path.append(str(root.parent/"runtime/deps"))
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
            tmp=tempfile.TemporaryDirectory(prefix="regression-p2-25-",dir="/tmp")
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

        def test_watch_error_and_ip_reuse(self):
            from src import watch25
            path,_ = fixture(self.root)
            [data] = legacy.offline.records(path/"p2.json")
            target = path/"watch-pods.jsonl"
            parts = legacy.offline.records(target)
            [changed] = [part for part in parts if part["events"]]
            changed["rc"] = 1
            legacy.save(target,*parts)
            with self.assertRaises(ValueError):
                watch25.prove(path,data)
            self.check_unattributed(path)
            self.assertIn("watch_integrity:ValueError", legacy.offline.replay(path)["problems"])
            changed["rc"] = 0
            changed["events"][0]["object"]["metadata"]["uid"] = "different"
            legacy.save(target,*parts)
            # Une nouvelle empreinte ne suffit pas à masquer une identité rompue.
            data["watch_proof"] = watch25.prove(path,data)
            legacy.save(path/"p2.json",data)
            self.check_unattributed(path)
            self.assertEqual(legacy.offline.replay(path)["problems"], ["lifecycle:ValueError"])

        def test_last_segment_required_on_each_stream(self):
            from src import watch25
            path,_ = fixture(self.root)
            [data] = legacy.offline.records(path/"p2.json")
            self.assertEqual(set(data["watch_proof"]), set(watch25.KEYS))
            self.assertEqual(len(watch25.KEYS),8)
            for key in watch25.KEYS:
                with self.subTest(stream=key):
                    target = path/("watch-"+key+".jsonl")
                    raw = target.read_bytes()
                    parts = legacy.offline.records(target)
                    self.assertEqual(len(parts),14)
                    try:
                        legacy.save(target,*parts[:-1])
                        with self.assertRaises(ValueError):
                            watch25.prove(path,data)
                        row = legacy.offline.replay(path)
                        self.assertIn("watch_integrity:ValueError",row["problems"])
                        self.assertEqual(row["causal"],"indeterminate")
                    finally:
                        target.write_bytes(raw)

        def test_valid_segments_different_fingerprint(self):
            from src import watch25
            path,_ = fixture(self.root)
            [data] = legacy.offline.records(path/"p2.json")
            self.assertEqual(legacy.offline.replay(path)["status"],"ok")
            target = path/"watch-ceps.jsonl"
            target.write_bytes(b" "+target.read_bytes())
            proof = watch25.prove(path,data)
            self.assertNotEqual(proof["ceps"]["sha256"],data["watch_proof"]["ceps"]["sha256"])
            self.check_unattributed(path)
            self.assertEqual(legacy.offline.replay(path)["problems"],["watch_integrity:ValueError"])

    tests=unittest.defaultTestLoader.loadTestsFromTestCase(Adapted)
    if tests.countTestCases()!=13:
        raise ValueError("Nombre de tests privés inattendu")
    return tests


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("continuation",type=Path)
    args=parser.parse_args()
    root=args.continuation.resolve(strict=True)
    if root.name=="private":
        root=root/("acquisition" if (root/"acquisition").exists() else "instrument")
    if root.name in ("acquisition","instrument"):
        root=root/"trg-kind-20261228t1329z-3b4e2d1"
    if root.name!="continuation" and (root/"continuation").is_dir():
        root=root/"continuation"
    if root.name!="continuation" or os.getenv("TRG_LANE")!="p2":
        parser.error("Répertoire continuation et TRG_LANE=p2 requis")
    sys.dont_write_bytecode=True
    tests=suite(root)
    with patch.object(subprocess, "Popen", side_effect=AssertionError("commande externe")), \
            patch.object(socket, "socket", side_effect=AssertionError("communication externe")):
        result=unittest.TextTestRunner(verbosity=2).run(tests)
    return int(not result.wasSuccessful() or result.testsRun!=13 or bool(result.skipped))


if __name__=="__main__":
    sys.exit(main())
