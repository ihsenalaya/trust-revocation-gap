"""Test contradictoire du seul validateur de résumé sur 14 cas. Ne modifie aucune trace."""
import sys,json,hashlib
from pathlib import Path
from zipfile import ZipFile
from copy import deepcopy
def check(root):
    with ZipFile(root/'reference/controle-trg-kind-verification-22.zip') as archive:
        files=[f for f in archive.namelist() if f.endswith('/src/outcome.py') and f.startswith('v2.2/')]
        source=archive.read(files[0])
    sha=hashlib.sha256(source).hexdigest()
    if sha!='80d235d5e48de4c4d348d3c449d86a1c646a47a30071ea3eeb0aef3990badd5a':
        raise ValueError('validator changed')
    ns={}
    # Les fonctions P5 ne participent pas à la vérification P1/P4.
    exec(compile(source.decode().replace('from . import p5',''),'<outcome22>','exec'),ns)
    validate=ns['_p14']
    items=json.loads((root/'kindnet/preuves/d6/observations.json').read_text())
    tested=accepted=0
    for z in items:
        if z['status']!='ok' or not z['stratum'].startswith('main_'):continue
        # Schéma de résumé réduit reconstruit avec les champs exigés par _p14.
        # Les valeurs techniques sans incidence sur l'étiquette sont des fixtures.
        long=z['stratum']=='main_long'
        test=dict(exp='p1' if long else 'p4',profile=z['profile'])
        names=['api/manager','linux/1','linux/2','cri/1','cri/2']
        streams={k:dict(last=dict(event='end',state='ABSENT',bounds_ns=[3,4]),met=True) for k in names}
        obs=dict(stats={k:dict(reappearances=[]) for k in names},
                 replacement_uids=[],replacement_cids=[],reappeared=False,confirmed=True)
        for k in ('api','cri','linux'):obs[k]=dict(confirmed=[1,2])
        row=dict(long=long,profile=z['profile'],series='continuation',experiment='P1-long' if long else 'P4+P1',
                observers=obs,evidence=dict(v1=True,v2=True,reads=1,failed_reads=0,controller_v2=True),
                timing_ns=dict(t0=[0,z['width_ns']],t_state=z['state'],controller_get=z['controller'],transition_record=dict(to='REVOKED')),
                control=dict(probe='control_ok'),witnesses=[1,2],bindings={k:dict(initial=True) for k in ['a','b']},
                followup=dict(streams=streams,contract=dict(original_s=z['original_s']),covered=True,censored=False,
                              required_ns=3,cap_ns=5,legacy=dict(covered=True),unbound=[]),status='ok')
        validate(test,'main',row)
        other=deepcopy(row);other['status']='failed';tested+=1
        try:validate(test,'main',other)
        except ns['InvalidOutcome']:continue
        accepted+=1
    return dict(validation='summary_only',fixtures=tested,contradictory_label_passes=accepted,sha256=sha)
if __name__=='__main__':print(json.dumps(check(Path(sys.argv[1])),indent=2))

