"""Comparer une synthèse recalculée au lot de référence intact, depuis son registre de couverture."""
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
import sys

def load(p):
    with p.open(encoding='utf-8-sig',newline='') as f:
        return list(csv.DictReader(f))

def sha(p):
    return sha256(p.read_bytes()).hexdigest()

def validate(reference,revised,registry=None):
    if not __debug__:
        raise RuntimeError("Les assertions de contrôle doivent rester actives.")
    registry=registry or reference/'export'
    before=reference/'synthese'/'p14'
    log=load(reference/'export'/'attempts.csv')
    coverage=load(reference/'export'/'coverage.csv')
    # Seul P2 peut avancer. Toutes les lignes P1/P4 doivent rester identiques.
    for name in ('attempts.csv','coverage.csv'):
        def subset(root):
            return [x for x in load(root/name) if x['exp'] in ('p1','p4')]
        assert subset(registry)==subset(reference/'export')
    matched={}
    for c in coverage:
        if c['exp'] not in ('p1','p4') or c['lane']!='kindnet':
            continue
        members=[a for a in log if a['attempt']==c['attempt']]
        assert len(members)==1 and members[0]['status']==c['outcome']
        version='ref' if c['version'].startswith('1.') else 'main'
        group=version+('_short' if c['exp']=='p4' else '_long')
        key=(group,c['block'],c['profile'])
        assert key not in matched
        matched[key]=members[0]['status']
    assert len(matched)==100
    assert {p.name for p in before.iterdir()}=={p.name for p in revised.iterdir()}
    same={p.name:sha(p) for p in before.iterdir() if sha(p)==sha(revised/p.name)}
    changed={p.name for p in before.iterdir()}-set(same)
    assert changed=={'controle.json','essais.csv','profils.csv'}
    ctrl=json.loads((before/'controle.json').read_text())
    new=json.loads((revised/'controle.json').read_text())
    verdicts=new['inputs_sha256'].pop('verdicts')
    assert verdicts=={name:sha(registry/name) for name in ('coverage.csv','attempts.csv')}
    assert new['controls'].pop('reference_verdicts_joined')==50 and ctrl==new
    fields=Counter()
    diffs=Counter()
    all_profiles=[]
    for f,ignore in [('essais.csv','status'),('profils.csv','failed')]:
        left,right=load(before/f),load(revised/f)
        assert len(left)==len(right)
        for old,row in zip(left,right,strict=True):
            if f=='essais.csv':
                assert row.pop('included')=='1'
                key=(row['stratum'],row['block'],row['profile'])
                if key in matched:
                    assert matched[key]==row['status']
                if row['stratum'].startswith('ref_'):
                    assert old[ignore]=='retained' and row[ignore] in ('failed','ok')
                else:
                    assert row[ignore]==old[ignore]
            else:
                g,p=row['stratum'],row['profile']
                if g in ('ref_short','ref_long','main_short','main_long'):
                    raw=[status for (stratum,_,profile),status in matched.items() if
                         stratum==g and p in ('all',profile)]
                    assert len(raw)==int(row['n']) and raw.count('failed')==int(row['failed'])
                    all_profiles.append(dict(stratum=g,profile=p,n=len(raw),failed=raw.count('failed')))
                if not g.startswith(('ref_','selected_')):
                    assert row['failed']==old['failed']
            assert old.keys()==row.keys()
            d=[k for k in old if old[k]!=row[k]]
            assert set(d)<={ignore}
            fields[f]+=len(row)-1
            diffs[f]+=len(d)
    assert diffs['essais.csv']==50
    rows={name:len(load(revised/name)) for name in same if name.endswith('.csv')}
    return dict(identical_files=same,identical_rows=rows,unchanged_common_cells_outside_verdict=fields,
                changed_verdict_cells=diffs,added_included_cells=len(load(revised/'essais.csv')),
                input_hashes=verdicts,profiles=all_profiles,principal_verdicts=dict(Counter(matched.values())),
                outputs={name:sha(revised/name) for name in sorted(changed)})

if __name__=='__main__':
    print(json.dumps(validate(*map(Path,sys.argv[1:])),ensure_ascii=False,indent=2))
