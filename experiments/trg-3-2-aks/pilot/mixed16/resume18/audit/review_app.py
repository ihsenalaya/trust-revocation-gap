"""C18 fresh16 operations and paired CPU reference C17, same node and boot."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis18 as b

def same_node(d,ref,receipt):
    """Use only the bound, sealed C17 reference for the CPU delta."""
    b.need(d.name=='trg32-pilot-c-18-run' and ref.name=='trg32-pilot-c-17-run'
           and ref.parent==d.parent and not ref.is_symlink(),'C17 path')
    p=b.read(d/'prefix.json')
    b.need(receipt['attempt']=='C18' and receipt['selected_worker']==1 and
           p['prior_state_sha256']==b.sha((d/'basis.json').read_bytes()),'C18 baseline')
    prior=b.read(d/'basis.json')['previous'][-1]
    f=b.bound.loader().parts(18)
    raw=f.read(ref/'reassembled/capture.tgz',16*1024*1024)
    b.need(prior['run']=='trg32-pilot-c-17' and b.sha(raw)==prior['archive_sha256'],'C17 archive')
    old=f.unpack(raw)
    inv=f.load(old['inventory.json'])
    b.need(inv['run']==prior['run'] and inv['journal_uid']==prior['journal']['uid'] and
           all(inv[k]==p['inventory'][k] for k in ('nodes','node_uids','boots','cluster_uid',
                'namespace_uid','system_uid','controls_uid')),'node identity')
    for role in ('client','witness','target'):
        path=ref/'reassembled/capture'/(role+'.jsonl')
        b.need(not path.is_symlink() and path.read_bytes()==old[path.name],'C17 peer bytes')
    return ref

s=b.checked('review_app.py')
for a,z in (
    ("run in ('trg32-pilot-c-16','trg32-pilot-c-17')","run=='trg32-pilot-c-18'"),
    ('choices=(16,17)','choices=(18,)'),
    ("render(d,r,folder(a.n-2))","render(d,r,same_node(d,folder(17),r))"),
    ("sys.path.insert(0,str(HERE.parent/'audit'))","sys.path.insert(0,str(HERE))"),
    ("def verify_public(fp):","def verify_public(fp):\n    need(fp.name=='C18' and not fp.is_symlink(),'public scope')"),
):s=b.edit(s,a,z)
b.invoke('review_app.py',s,globals())