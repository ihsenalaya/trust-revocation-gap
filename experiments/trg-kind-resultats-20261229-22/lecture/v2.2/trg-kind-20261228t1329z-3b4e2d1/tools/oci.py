"""Vérifier l'archive de référence et le BusyBox local Linux/amd64 sans registre."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile


ROOT = Path(__file__).resolve().parents[1]
PIN = 'sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662'
MANIFEST = 'sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f'
CONFIG = 'sha256:b116e155074440ffd9e449559433feb4cd2341eb3554b1da1c638c976e56451d'
LAYER = 'sha256:034d6572bf287fa79604fee9be062f0683809ae3a3685bc7b0e17bd1c48c50e8'
ARCHIVE = 'sha256:5ea7f24e0e67287a961f99007994dfc70456e0d97a957df31f733010d1fae7f6'
BASE_TAG = 'busybox:qcpu-1da5ef6'
BASE_REPO = 'docker.io/library/busybox'
REPO = 'trg.invalid/trg'
OLD = 'trg-20261227t2140z-796b068'
PLATFORM = {'architecture':'amd64','os':'linux'}
DOCKER = ('docker','-H','unix:///var/run/docker.sock')
MEDIA = 'application/vnd.oci.image.'
DG = re.compile('sha256:[0-9a-f]{64}')
SIZE_LIMIT = 12 * 1024**2


def check(ok, err):
    if not ok:
        raise ValueError(err)


def sha(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def packed(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()


def key(digest):
    check(DG.fullmatch(digest),'invalid digest')
    return 'blobs/'+digest.replace(':','/')


def unpack(blob):
    # Aucun extractall ni écriture de chemin fourni par la tar.
    check(0 < len(blob) <= SIZE_LIMIT,'archive size')
    data={}
    total=0
    with tarfile.open(fileobj=io.BytesIO(blob),mode='r:') as src:
        for member in src:
            name=member.name.removeprefix('./')
            if member.isdir() and name in ('','.', 'blobs','blobs/sha256'):
                continue
            check(member.isfile() and name not in data and len(data)<256 and
                  (name in ('oci-layout','index.json','manifest.json') or
                   re.fullmatch('blobs/sha256/[a-f0-9]{64}',name)), 'unsafe or duplicate entry')
            total+=member.size
            check(0<=member.size<=SIZE_LIMIT and total<=SIZE_LIMIT,'entry size')
            content=src.extractfile(member).read()
            check(len(content)==member.size, 'truncated blob')
            if name.startswith('blobs/'):
                check(key(sha(content))==name,'blob hash')
            data[name]=content
    check(json.loads(data['oci-layout'])=={'imageLayoutVersion':'1.0.0'}, 'OCI layout version')
    index=json.loads(data['index.json'])
    check(index['schemaVersion']==2 and index['mediaType']==MEDIA+'index.v1+json','OCI index version')
    return data,index


def descriptor(files, desc, media):
    data=files[key(desc['digest'])]
    check(desc['mediaType']==MEDIA+media and len(data)==desc['size'] and sha(data)==desc['digest'],
          'descriptor mismatch')
    return data


def local():
    # Deux opérations de lecture sur le socket local, aucune commande pull.
    inspect=subprocess.run([*DOCKER,'image','inspect','--format',
        '{{.Id}} {{.Architecture}} {{.Os}} {{json .RepoDigests}}',BASE_TAG],
        check=True,capture_output=True,timeout=12).stdout.decode().strip()
    image,arch,system,digests=inspect.split(' ',3)
    check(image==PIN and arch=='amd64' and system=='linux' and
          any(s in ('busybox@'+PIN,BASE_REPO+'@'+PIN) for s in json.loads(digests)), 'local image mismatch')
    return subprocess.run([*DOCKER,'image','save',BASE_TAG],check=True,capture_output=True,timeout=60).stdout


def source(blob, inventory):
    files,idx=unpack(blob)
    check(len(idx['manifests'])==1 and idx['manifests'][0]['digest']==PIN, 'root digest')
    index=descriptor(files,idx['manifests'][0],'index.v1+json')
    check(index==(inventory/'busybox-index.json').read_bytes(), 'index drift')
    selected=[d for d in json.loads(index)['manifests'] if d.get('platform')==PLATFORM]
    check(len(selected)==1 and selected[0]['digest']==MANIFEST, 'linux amd64 manifest')
    manifest=json.loads(descriptor(files,selected[0],'manifest.v1+json'))
    check(manifest['config']['digest']==CONFIG and len(manifest['layers'])==1
          and manifest['layers'][0]['digest']==LAYER, 'config or layer drift')
    cfg=json.loads(descriptor(files,manifest['config'],'config.v1+json'))
    layer=descriptor(files,manifest['layers'][0],'layer.v1.tar+gzip')
    expanded=gzip.decompress(layer)
    check(cfg['os']=='linux' and cfg['architecture']=='amd64' and
          cfg['rootfs']=={'type':'layers','diff_ids':[sha(expanded)]}, 'layer diff_id')
    receipt=dict(source_index=PIN,source_manifest=MANIFEST,source_config=CONFIG,layer=LAYER,
                 uncompressed_layer=sha(expanded),layer_bytes=len(layer),architecture=PLATFORM,
                 origin='local_docker_inspect_save',other_platforms_verified=False)
    return receipt,manifest,cfg,layer


def variants(archive, manifest, config, layer, inventory):
    check(sha(archive)==ARCHIVE,'wrong reference archive')
    files,idx=unpack(archive)
    check(len(idx['manifests'])==80 and len(files)==163 and files[key(LAYER)]==layer, 'archive population')
    refs,tags={},{}
    for n,desc in enumerate(idx['manifests'],1):
        tag='trg796b068-%03d'%n
        check(desc['platform']==PLATFORM and desc['annotations']=={'org.opencontainers.image.ref.name':tag},
              'variant tag or platform')
        image=json.loads(descriptor(files,desc,'manifest.v1+json'))
        cfg=descriptor(files,image['config'],'config.v1+json')
        expected=json.loads(packed(config))
        expected['config'].setdefault('Labels',{}).update({'trg.campaign/id':OLD,'trg.campaign/variant':tag})
        check(cfg==packed(expected), 'unexpected variant content')
        expect=json.loads(packed(manifest))
        expect['config'].update(size=len(cfg),digest=sha(cfg))
        check(packed(expect)==files[key(desc['digest'])], 'manifest content')
        check(descriptor(files,image['layers'][0],'layer.v1.tar+gzip')==layer, 'common layer')
        refs[REPO+'@'+desc['digest']]=[desc['digest'],sha(cfg)]
        tags[tag]=desc['digest']
    check(len(refs)==len({v[1] for v in refs.values()})==80,'variant uniqueness')
    old_refs=json.loads((inventory/'images.json').read_bytes())
    old_tags=json.loads((inventory/'acr-receipts.json').read_bytes())
    check(list(old_refs.items())==list(refs.items()) and tags==old_tags,'inventory references')
    result=dict(archive=ARCHIVE,bytes=len(archive),repository=REPO,variants=len(refs),common_layer=LAYER,
                distinct_configs=len({v[1] for v in refs.values()}),identical_order=True,
                reference_image_label=OLD,reference_receipt_matches=len(tags),mapping=refs)
    return result


def prior(inventory, refs):
    old=json.loads((inventory/'images-verified.json').read_bytes())
    check((old['source_index'],old['source_manifest'],old['source_config'],old['archive'])==
          (PIN,MANIFEST,CONFIG,ARCHIVE) and old['layers']==[key(LAYER)] and
          old['variants']==80 and old['architecture']==PLATFORM and old['repository']==REPO,'old provenance')
    verified={}
    expected={ref:ids[1] for ref,ids in refs.items()}
    for name in ('trg-796b068-worker','trg-796b068-worker2'):
        check(old[name]['mapped']==expected,'old CRI mismatch')
        verified[name]=dict(matched=len(expected),config_ids_only=True,
            bindings_sha256=sha(packed(old[name]['mapped'])))
    return dict(campaign=OLD,workers=verified,origin='historical_cri_only',current_cluster_checked=False)


def verify(path, busybox=None):
    inventory=ROOT/'baseline'/'inventory'
    check(path.is_file() and not path.is_symlink() and path.stat().st_size<=SIZE_LIMIT,'archive unavailable')
    archive=path.read_bytes()
    check(sha(archive)==ARCHIVE,'wrong archive')
    image=busybox if busybox is not None else local()
    summary,manifest,cfg,layer=source(image,inventory)
    receipt=variants(archive,manifest,cfg,layer,inventory)
    historic=prior(inventory,receipt['mapping'])
    return (summary,receipt,historic),(image,archive)


def write(path,obj):
    data=(json.dumps(obj,indent=2,ensure_ascii=False)+'\n').encode()
    check(path.resolve()==path and path.is_relative_to(ROOT) and not path.is_relative_to(ROOT/'baseline'),
          'unsafe output')
    if path.exists():
        check(path.read_bytes()==data, 'existing receipt differs')
        return
    with path.open('xb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--out',type=Path,help='Nouveau dossier de contrôle local')
    args=parser.parse_args()
    os.umask(0o077)
    data,_=verify(args.archive)
    dst=ROOT/'inventory'
    if args.out:
        dst=args.out.resolve()
        check(dst.is_relative_to(ROOT) and not dst.is_relative_to(ROOT/'baseline') and not dst.exists(),
              'new local output required')
        dst.mkdir(mode=0o700)
    for name,receipt in zip(('source','variants','cri-reference'),data):
        write(dst/('oci-'+name+'.json'),receipt)
    print(json.dumps(dict(local_busybox=PIN,verified_variants=data[1]['variants'],
                     historical_workers=len(data[2]['workers']),current_cluster_checked=False)))


if __name__=='__main__':
    main()
