# SPDX-License-Identifier: Apache-2.0
"""ACR only. Render the remaining HC batches with the sealed dd23 runtime.

One digest, 19 disjoint pairs of bench paths and 19 collector paths. The two
accounts paths contain only the workload SA and its deny policy, byte-identical
to HC. No aggregate Kustomization. Only the external, single-writer runbook
may select a batch and substitute the previous, doubly verified result hash.
No launcher, storage client, signature key, status or receipt is distributed.
"""
from collections import Counter
import copy
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, "/work")
from hc import package as hc
# Imported from the already published, digest-pinned pilot image.
import arm
import multi
import plan
import run

need, encode, sha = hc.need, hc.encode, hc.sha
PREVIOUS = "$" + "{HC_PREVIOUS_SHA256}"
DRIVER = "sha256:5650c38a9c430087c26d1368da3ead40f3f3f639a9808ae5293b25b20e88c408"
REVISION = "f83d35977e26197181588467abc2880632b45f7d"
OLD_SPEC = "b6fc81d9ff4cbf1026d8d54d38e68d161cdabfcccb7843651024f744531e19f6"
BATCHES = tuple((start, min(60, start+2)) for start in range(5, 61, 3))
ACCOUNTS = {ns+"/accounts" for ns in hc.TARGETS.values()}
KINDS = {"ServiceAccount", "NetworkPolicy", "Role", "RoleBinding",
         "Deployment", "ArtifactTrustAssessment", "Pod"}


def materialize(groups):
    files = {}
    for directory, objects in groups.items():
        names = []
        for obj in objects:
            meta = obj["metadata"]
            need(meta["namespace"] == directory.split("/")[0] and obj["kind"] in KINDS
                 and re.fullmatch(r"[a-z0-9][a-z0-9-]+", meta["name"]), "object scope")
            basename = obj["kind"].lower() + "-" + meta["name"] + ".yaml"
            need(basename not in names, "collision")
            names.append(basename)
            files[directory+"/"+basename] = encode(obj)
        files[directory+"/kustomization.yaml"] = encode(dict(
            apiVersion="kustomize.config.k8s.io/v1beta1", kind="Kustomization", resources=names))
    return files


def fingerprint(files):
    return sha(encode({name:sha(content) for name, content in files.items()}))


def verify_driver():
    doc = json.loads(Path("hc/images.json").read_bytes())
    need(doc["pilot"]["run"] == "dd23" and doc["pilot"]["digest"] == DRIVER
         and doc["pilot"]["revision"] == REVISION and doc["pilot"]["repository"] == "trg/hc-pilot",
         "driver identity")
    need(run.CAMPAIGN == hc.CAMPAIGN == "trg31-hc" and run.arm is arm and hc.arm is arm
         and hc.plan is plan and hc.OUT == Path("/release/experiments/trg-3-1-aks/hc"), "imports")
    modules = {k:run.file_sha(Path("/p5")/k) for k in run.MODULES}
    pins = dict(operator_sha256=run.file_sha(run.BINARY),
                runner_sha256=run.file_sha(Path(run.__file__)),
                dual_sha256=run.file_sha(Path(run.dual.__file__)), modules=modules,
                lineage_sha256=sha(run.pack(run.lineage_pins())))
    need(pins == doc["pins"], "dd23 modules")
    # Positive control at the byte level, in memory. Do not write old paths.
    previous = doc["previous"]
    sample = hc.select(2, 4, previous)
    original = hc.parts(sample, "r02-r04", previous)
    need(fingerprint(materialize(original)) == OLD_SPEC == doc["render"]["spec"], "dd24 reference")
    print("HD_INPUT", json.dumps(dict(driver=DRIVER, revision=REVISION, hc_reference=OLD_SPEC,
          runner_sha256=pins["runner_sha256"], lineage_sha256=pins["lineage_sha256"],
          renderer_sha256=sha(Path(hc.__file__).read_bytes())), sort_keys=True), flush=True)
    return original


def check_collector(objects, tag, first, last):
    net, pod = objects
    name = "hc-" + tag
    need(net["kind"] == "NetworkPolicy" and pod["kind"] == "Pod"
         and net["metadata"]["name"] == pod["metadata"]["name"] == name, "collector identity")
    spec = pod["spec"]
    c, = spec["containers"]
    need(spec["serviceAccountName"] == "q1-collector" and spec["restartPolicy"] == "Never"
         and spec["activeDeadlineSeconds"] == 1920
         and c["image"] == "$"+"{P5_IMAGE}" and c["command"] == ["python3","-I","-B","/p5/run.py"]
         and c["volumeMounts"][-1] == dict(name="evidence",mountPath="/evidence",subPath=name+"-only"),
         "collector isolation")
    env = {e["name"]: e for e in c["env"]}
    need(len(env) == len(c["env"]) and env["HC_FIRST"]["value"] == str(first)
         and env["HC_LAST"]["value"] == str(last)
         and env["HC_PREVIOUS_SHA256"]["value"] == PREVIOUS
         and env["HC_UNTIL"]["value"] == "$"+"{HC_UNTIL}"
         and encode(objects).count(PREVIOUS.encode()) == 1, "collector substitutions")


def check_role(ns, objects, ranks):
    role, binding, *rest = objects
    expected = [f"p5-r{index:02d}-{slot}" for index in ranks for slot in hc.p5.SLOTS]
    need([role,binding] == list(hc.access(ns, expected)), "foreign permission")
    rule, = [r for r in role["rules"] if "artifacttrustassessments/status" in r["resources"]]
    need(rule["verbs"] == ["get","update"] and rule["resourceNames"] == expected
         and len(expected) <= 36 and all("delete" not in r["verbs"] for r in role["rules"]),
         "status scope")
    need([obj["kind"] for obj in rest] ==
         ["Deployment"]*12 + ["ArtifactTrustAssessment"]*len(expected)
         and [a["metadata"]["name"] for a in rest[12:]] == expected, "rank inventory")
    need(PREVIOUS.encode() not in encode(objects), "receipt substitution in bench")


def check_runtime(groups, tag, pairs, versions):
    """Call only pure configuration/lineage helpers of the sealed pilot."""
    receipts = []
    for rank, pair in pairs.items():
        need(pair == arm.main_pair(pair["pair_id"]), "arm selection")
        rows = run.lineage_rows(pair, rank)
        runtime = run.inputs(pair, rank)
        need(runtime["revision"] == REVISION and runtime["duration_s"] == 72
             and runtime["pair"] == pair, "runtime selection")
        for strategy, row in zip(pair["order"], rows, strict=True):
            versions[row["version_source"]] += 1
            ns = hc.TARGETS[strategy]
            objs = groups[ns+"/bench/"+tag]
            prefix = f"p5-r{rank:02d}-"
            atas = {a["metadata"]["labels"][hc.p5_live.APP]: a for a in objs
                    if a["kind"] == "ArtifactTrustAssessment" and a["metadata"]["name"].startswith(prefix)}
            resolved = json.loads(encode(atas).replace(hc.REGISTRY.encode(), runtime["registry"].encode()))
            generated = multi.inventory(resolved, ns, pair, strategy)
            need(generated["mode"] == "native" and generated["action"] == "audit"
                 and generated["strategy"] == strategy and generated["budgetPerMinute"] == pair["budget_cpm"]
                 and [x["image"] for x in generated["targets"]] == runtime["images"]
                 and [x["assessment"] for x in generated["targets"]] ==
                     [prefix+slot for slot in hc.p5.SLOTS], "inventory/driver mismatch")
        receipts.append(dict(rank=rank, pair=pair["pair_id"], strategy_order=pair["order"],
                             pair_sha256=sha(encode(pair)), lineage=[sha(run.pack(row)) for row in rows]))
    return receipts


def negatives(groups, tag, first, last):
    def reject(fn, *args):
        try:
            fn(*args)
        except ValueError:
            return
        raise ValueError("negative test accepted")
    ns = hc.TARGETS["Adaptive"]
    bad = copy.deepcopy(groups[ns+"/bench/"+tag])
    rule, = [r for r in bad[0]["rules"] if "resourceNames" in r]
    rule["resourceNames"][0] = "p5-r04-high-1"
    reject(check_role, ns, bad, range(first,last+1))
    bad = copy.deepcopy(groups["trg-q1/"+tag])
    env = bad[1]["spec"]["containers"][0]["env"]
    field, = [x for x in env if x["name"] == "HC_PREVIOUS_SHA256"]
    field["value"] = "0"*64
    reject(check_collector, bad, tag, first, last)
    reject(plan.batch, 5, 8)
    reject(plan.batch, 59, 61)


def main():
    need(len(BATCHES) == 19 and BATCHES[-1] == (59, 60), "batch layout")
    # Configuration-only test values. The P5 image reference and revision
    # actually used on AKS must be checked by the external controller.
    os.environ.update(REGISTRY="preflight.azurecr.io", REVISION=REVISION)
    original = verify_driver()
    out, versions, assigned = {}, Counter(), []
    for first, last in BATCHES:
        tag = f"r{first:02d}-r{last:02d}"
        ranks = range(first, last+1)
        # A future receipt cannot be supplied at build time. Bypass no
        # runtime gate: hc.run still checks both exact copies before opening.
        pairs = dict(zip(ranks, plan.batch(first,last), strict=True))
        assigned.extend(pairs)
        groups = hc.parts(pairs, tag, PREVIOUS)
        need(set(groups) == ACCOUNTS | {ns+"/bench/"+tag for ns in hc.TARGETS.values()}
             | {"trg-q1/"+tag}, "batch paths")
        for ns in hc.TARGETS.values():
            key = ns + "/accounts"
            need(encode(groups[key]) == encode(original[key]), "account drift")
            objs = groups[ns+"/bench/"+tag]
            check_role(ns, objs, ranks)
            need(encode(objs[2:14]) == encode(original[ns+"/bench/r02-r04"][2:14]), "deployment drift")
        check_collector(groups["trg-q1/"+tag], tag, first, last)
        if first == 5:
            negatives(groups, tag, first, last)
        receipt = check_runtime(groups, tag, pairs, versions)
        files = materialize(groups)
        need(len(files) == 39+24*len(ranks), "batch file count")
        for name, raw in files.items():
            if name in out:
                need(name.rsplit("/", 1)[0] in ACCOUNTS and out[name] == raw, "path overlap")
            else:
                out[name] = raw
        print("HD_BATCH", json.dumps(dict(batch=tag, first=first, last=last,
              status_names_per_namespace=12*len(ranks), spec=fingerprint(files), pairs=receipt),
              sort_keys=True, separators=(",",":")), flush=True)
    need(assigned == list(range(5,61)) and versions == {"1.0":36,"1.1":12,"2.2-kind":64}, "coverage")
    count = sum(k.endswith("/kustomization.yaml") for k in out)
    need(count == 59 and len(out) == 1977, "bundle size")
    hc.OUT.mkdir(parents=True, exist_ok=False)
    for name, raw in out.items():
        target = hc.OUT / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as f:
            f.write(raw)
    actual = {f.relative_to(hc.OUT).as_posix():f.read_bytes() for f in hc.OUT.rglob("*") if f.is_file()}
    need(actual == out, "bundle readback")
    print("HD_BUNDLE", json.dumps(dict(batches=len(BATCHES), first=5, last=60, pairs=len(assigned),
          arms=sum(versions.values()), versions=versions, directories=count, objects=len(out)-count,
          files=len(out), spec=fingerprint(out), checks="driver+role+lineage+readback", starts=0),
          sort_keys=True, separators=(",",":")), flush=True)


if __name__ == "__main__":
    main()
