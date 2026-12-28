"""Preuve d'identité d'image hors cluster. Lecture locale et simulations isolées."""
from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


sys.dont_write_bytecode=True
A=Path(__file__).resolve().parents[1]
R=A.parent/'trg-kind-20261228t1329z-3b4e2d1'
W=A/'v2.1'/R.name
TAG='kindest/node:v1.35.0'
PIN='sha256:4613778f3cfcd10e615029370f5786704559103cf27bef934597ba562b269661'
VERIFY_SHA='c23d96d48cf89462312680f54c2bda796b9c31aa132c05b3f6227d42c83d87f8'
GUARDS=[('tools/create.py','create','node pin'),
        ('src/lab.py','identity','container labels/image'),
        ('tools/images.py','node','untrusted Docker node')]


def check(ok,why):
    if not ok:
        raise ValueError(why)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def guard(path,function,message):
    tree=ast.parse(path.read_bytes())
    [f]=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==function]
    [call]=[x for x in ast.walk(f) if isinstance(x,ast.Call) and len(x.args)==2
            and isinstance(x.args[1],ast.Constant) and x.args[1].value==message]
    return ast.dump(call,include_attributes=False)


def pins():
    protocol=json.loads((R/'protocol.yaml').read_bytes())
    source={}
    for rel,fn,error in GUARDS:
        path=R/'continuation'/rel
        shadow=W/'continuation'/rel
        check(path.resolve()==path and shadow.resolve()==shadow,'linked source')
        check(sha(path)==protocol['inputs'][rel],'frozen source drift')
        tree=guard(path,fn,error)
        check('NODE_SHA' in tree and 'Image' in tree and tree==guard(shadow,fn,error),'changed image guard')
        source[rel]=dict(reference_sha256=sha(path),function=fn,guard_matches=True,
                         guard_sha256=hashlib.sha256(tree.encode()).hexdigest())
    for directory in (W,R):
        tree=ast.parse((directory/'continuation/src/lab.py').read_bytes())
        [pin]=[ast.literal_eval(s.value) for s in tree.body if isinstance(s,ast.Assign)
               and any(isinstance(t,ast.Name) and t.id=='NODE_SHA' for t in s.targets)]
        check(pin==PIN,'unexpected image pin')
    check(sha(R/'tools/oci.py')==protocol['support']['tools/oci.py']==VERIFY_SHA,'OCI verifier drift')
    return source


def kind_image():
    fmt='{{.Id}} {{.Os}} {{.Architecture}} {{json .RepoDigests}}'
    out=subprocess.run(['docker','-H','unix:///var/run/docker.sock','image','inspect','--format',fmt,TAG],
                       check=True,capture_output=True,timeout=15).stdout.decode().strip()
    image_id,system,arch,raw=out.split(' ',3)
    refs=json.loads(raw)
    match='kindest/node@'+PIN
    check(system=='linux' and arch=='amd64' and image_id==PIN and match in refs,
          'local kind image provenance mismatch')
    return dict(tag=TAG,repo_digest=match,image_id=image_id,platform=system+'/'+arch,
                pin=PIN,repo_digest_matches_id=True,inspected_locally=True)


def simulations():
    module=load(A/'tests/test_foreign_image.py','trg_checks_foreign')
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(module.Refusal)
    names=[case._testMethodName for case in suite]
    result=unittest.TextTestRunner(stream=io.StringIO()).run(suite)
    check(result.testsRun==8 and result.wasSuccessful() and not result.skipped,'fixture failure')
    return dict(passed=result.testsRun,failed=0,skipped=0,checks=names,
                live_containers_inspected=False,actions='simulated')


def oci_check():
    verifier=load(R/'tools/oci.py','trg_checks_oci')
    (source,variant,history),_=verifier.verify(R/'runtime/images.oci.tar')
    mapping=json.loads((W/'continuation/inventory/images.json').read_bytes())
    check(list(variant['mapping'].items())==list(mapping.items()),'working order mismatch')
    check(variant['variants']==variant['distinct_configs']==variant['reference_receipt_matches']==80,
          'variant population')
    check(len(history['workers'])==2 and all(r['matched']==80 for r in history['workers'].values()),
          'reference CRI coverage')
    # Comparaison en mémoire des reçus, sans recopier l'archive ni les identifiants historiques.
    for stem,doc in [('source',source),('variants',variant),('cri-reference',history)]:
        check(doc==json.loads((R/'inventory'/('oci-'+stem+'.json')).read_bytes()),'receipt drift')
    return dict(verifier_sha256=VERIFY_SHA,archive=variant['archive'],source=source,
                variants=variant['variants'],distinct_configs=variant['distinct_configs'],
                ordered_working_inventory=True,historical_oci_matches=variant['reference_receipt_matches'],
                historical_cri_matches_per_worker=[80,80],historical_receipts_identical=True,
                current_cluster_checked=False)


def audit():
    os.umask(0o077)
    temp=A/'tmp'
    check(temp.resolve()==temp and temp.is_dir() and not A.is_relative_to(R),'temporary scope')
    with tempfile.TemporaryDirectory(dir=temp,prefix='image-audit-') as name,contextlib.chdir(name):
        return dict(guards=pins(),local_kind=kind_image(),simulations=simulations(),oci=oci_check(),
                    registry_contacted=False,live_cluster_checked=False,instrument_changes=False)


def main():
    report=audit()
    path=A/'checks/images.json'
    check(path.resolve()==path,'linked output')
    if path.exists():
        check(report==json.loads(path.read_bytes()),'previous receipt differs')
    else:
        with path.open('x',encoding='utf-8') as out:
            json.dump(report,out,indent=2,ensure_ascii=False)
            out.write('\n')
    print(json.dumps(dict(node_image_match=True,guards=len(report['guards']),
                          tests=report['simulations']['passed'],variants=report['oci']['variants'],
                          current_cluster_checked=False)))


if __name__=='__main__':
    main()
