"""Vérification locale puis, sur demande explicite, préchargement dans les workers dédiés."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

BASE = Path(__file__).resolve().parents[1]
VERIFIER = BASE.parent/'tools/oci.py'
if VERIFIER.resolve(strict=True) != VERIFIER:
    raise ValueError('linked verifier')
spec = importlib.util.spec_from_file_location('trg_offline_oci',VERIFIER)
oci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oci)
check=oci.check
TARGETS={'kindnet':'trg-suite-3b4e2d1','p2':'trg-cilium-3b4e2d1'}
BUSY = oci.BASE_REPO+'@'+oci.PIN
BUSY_TAG = oci.BASE_REPO+':'+oci.BASE_TAG.split(':')[1]


def validate_target(lab,identity):
    check(lab.ROOT==BASE and lab.C==BASE.parent.name and lab.NAME==TARGETS.get(lab.LANE),
          'unexpected campaign or lane')
    workers=[lab.NAME+'-worker',lab.NAME+'-worker2']
    names=workers+[lab.NAME+'-control-plane']
    check(set(identity)==set(names)|{'system_uid'} and identity['system_uid']
          and all(re.fullmatch('[a-f0-9]{64}',identity[n]) for n in names)
          and len({identity[n] for n in names})==3,'cluster inventory mismatch')
    return workers


def node(lab,identity,name):
    check(name in validate_target(lab,identity),'outside dedicated workers')
    docker_id=identity[name]
    inspected=json.loads(lab.cmd([*oci.DOCKER,'inspect',docker_id]))[0]
    labels=inspected['Config']['Labels']
    check(inspected['Id']==docker_id and inspected['Name']=='/'+name and inspected['State']['Running']
          and inspected['Image']==lab.NODE_SHA and labels['io.x-k8s.kind.cluster']==lab.NAME
          and labels['io.x-k8s.kind.role']=='worker','untrusted Docker node')
    return docker_id


def required(refs,preload):
    check(preload in ('both','busybox','variants'),'wrong preload group')
    config_ids={}; names={}
    if preload in ('both','busybox'):
        config_ids[BUSY]=oci.CONFIG
        names[BUSY]=names[BUSY_TAG]=oci.PIN
    if preload in ('both','variants'):
        check(len(refs)==80,'incomplete variants')
        for n,(ref,ids) in enumerate(refs.items(),1):
            check(ref==oci.REPO+'@'+ids[0],'wrong expected digest')
            names[ref]=names[oci.REPO+':trg796b068-%03d'%n]=ids[0]
            config_ids[ref]=ids[1]
    return config_ids,names


def mapping(state,expected):
    found={}
    for image in state['images']:
        for name in image.get('repoDigests') or []:
            canonical='docker.io/library/'+name if name.startswith('busybox@') else name
            if canonical in expected:
                check(image['id']==expected[canonical] and canonical not in found,'unexpected CRI binding')
                found[canonical]=image['id']
    check(found==expected,'CRI missing a verified digest')
    return dict(sorted(found.items()))


def entries(raw,desired):
    listed={}
    for line in raw.decode().splitlines():
        bits=line.split()
        if bits and bits[0] in desired:
            check(len(bits)>=3 and bits[2]==desired[bits[0]] and bits[0] not in listed,
                  'name already points to another digest')
            listed[bits[0]]=bits[2]
    return listed


def deploy(lab,verified,*,preload='both',install=False):
    """Appeler sous le verrou du gestionnaire. Sans install, relire les images sans import."""
    (source,variants,_),(busybox,archive)=verified
    refs=variants['mapping']
    local_refs=BASE/'inventory/images.json'
    check(local_refs.resolve(strict=True)==local_refs and
          list(json.loads(local_refs.read_bytes()).items())==list(refs.items()),'working order mismatch')
    check(lab.NAME==TARGETS.get(lab.LANE),'unexpected lane')
    lab.check_space()
    identity=lab.identity()
    workers=validate_target(lab,identity)
    expected,desired=required(refs,preload)
    result=dict(campaign=lab.C,cluster=lab.NAME,lane=lab.LANE,preload=preload,
                api_identity_hash=oci.sha(identity['system_uid'].encode()),archive=variants['archive'],
                source=source,workers={})
    receipt=BASE/'inventory'/('oci-'+lab.NAME+'.json')
    check(receipt.resolve()==receipt,'linked receipt')
    if receipt.exists():
        previous=json.loads(receipt.read_bytes())
        check(all(previous.get(k)==v for k,v in result.items() if k!='workers'),'previous receipt differs')
    def execute(name,*args,data=None):
        lab.check_space()
        docker_id=node(lab,identity,name)
        flags=['-i'] if data is not None else []
        return lab.cmd([*oci.DOCKER,'exec',*flags,docker_id,*args],data=data,timeout=120 if data else 20)
    def read(name):
        return entries(execute(name,'ctr','-n','k8s.io','images','ls'),desired)
    # Contrôler les deux inventaires avant le premier import. Pas de renommage forcé.
    before={n:read(n) for n in workers}
    for name in workers:
        seen=before[name]
        for repo,blob in ((oci.BASE_REPO,busybox),(oci.REPO,archive)):
            missing=[ref for ref in desired if ref.startswith((repo+'@',repo+':')) and ref not in seen]
            if not missing:
                continue
            check(install,'image missing in read-only mode')
            execute(name,'ctr','-n','k8s.io','images','import','--local','--digests',
                    '--platform','linux/amd64','--base-name',repo,'-',data=blob)
            seen=read(name)
            # Une version de ctr peut conserver le tag sans créer d'alias par digest.
            if repo==oci.BASE_REPO and BUSY not in seen and seen.get(BUSY_TAG)==oci.PIN:
                execute(name,'ctr','-n','k8s.io','images','tag',BUSY_TAG,BUSY)
                seen=read(name)
        check(seen==desired,'containerd image list incomplete')
        state=json.loads(execute(name,'crictl','images','-o','json'))
        mapped=mapping(state,expected)
        result['workers'][name]=dict(id_hash=oci.sha(identity[name].encode()),mapped=mapped,
                                    containerd_names=len(seen),cri_bindings=len(mapped))
    check(lab.identity()==identity,'cluster changed during verification')
    if install:
        oci.write(receipt,result)
    if receipt.exists():
        check(json.loads(receipt.read_bytes())==result,'CRI receipt changed')
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--preload',choices=['both','variants','busybox'],default='both')
    action=parser.add_mutually_exclusive_group()
    action.add_argument('--install-dedicated-workers',action='store_true')
    action.add_argument('--verify-dedicated-workers',action='store_true')
    args=parser.parse_args()
    os.umask(0o077)
    verified=oci.verify(args.archive)
    if not (args.install_dedicated_workers or args.verify_dedicated_workers):
        print(json.dumps(dict(source=verified[0][0],variants=verified[0][1]['variants'],
                              current_cluster_checked=False)))
        return
    sys.path.insert(0,str(BASE))
    from src import lab
    with lab.activate():
        result=deploy(lab,verified,preload=args.preload,install=args.install_dedicated_workers)
    print(json.dumps(dict(cluster=result['cluster'],preload=result['preload'],
                          verified={k:r['cri_bindings'] for k,r in result['workers'].items()})))


if __name__=='__main__':
    main()
