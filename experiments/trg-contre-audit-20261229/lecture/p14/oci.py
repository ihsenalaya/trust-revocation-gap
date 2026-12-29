"""Prépare le service de test à partir de l'assembleur OCI de 3.0 vérifié. Aucun chargement."""
import argparse,hashlib,json,sys,tempfile
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
def sha(data):return hashlib.sha256(data).hexdigest()
def build(reference,dest,tmp):
    # La recette 3.0 est épinglée avant lecture exécutable. Les trois comportements
    # partagent un même exécutable et une même image pour bloquer le facteur image.
    source=(reference/'validite/app.c').read_bytes()
    code=(reference/'validite/build.py').read_bytes()
    if sha(source)!='768c819686cf0d30404524ee33d0f9c94a64f2f4872170a5578786915e1000f3' or \
       sha(code)!='9606798cf6c73330ee1062515ebe32a7b692cf8fd5cd68ba0227eb2a3ebda915':
        raise ValueError('version 3.0 inattendue')
    code=code.decode()
    for before,after in [("['ping','drain','descendant']","['service']"),
             ("f'-DMODE={i}',",""),("Entrypoint=['/http']","Entrypoint=['/http'],Cmd=['1','drain']")]:
        if code.count(before)!=1:raise ValueError('ancre OCI')
        code=code.replace(before,after)
    import os
    recipe=ModuleType('instrument_oci')
    recipe.__file__=str(HERE/'oci.py')
    exec(compile(code,'recipe-3.0','exec'),recipe.__dict__)
    recipe.src=HERE/'service.c'
    temp=tempfile.tempdir
    old=os.environ.get('TMPDIR')
    try:
        tempfile.tempdir=str(tmp.resolve(strict=True));os.environ['TMPDIR']=tempfile.tempdir
        return recipe.build(dest,False)
    finally:
        if old is None:os.environ.pop('TMPDIR',None)
        else:os.environ['TMPDIR']=old
        tempfile.tempdir=temp
if __name__=='__main__':
    args=argparse.ArgumentParser()
    for key in ('reference','dest','tmp'):args.add_argument(key,type=Path)
    p=args.parse_args()
    print(json.dumps(build(p.reference,p.dest,p.tmp),sort_keys=True,indent=2))
