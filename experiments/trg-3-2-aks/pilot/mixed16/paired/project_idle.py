"""Verify the earlier and new receipts in separate interpreters before projecting the pair."""
from pathlib import Path
import sys, subprocess
sys.path.insert(0,str(Path(__file__).resolve().parent))
import common as g
from common import once, need

REFERENCE = r"""
import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import project_idle as pr
import common as g
import review as check
import deferred
n=int(sys.argv[3])
node=g.c.NODE[n]
old=g.readset(g.HERE/('inputs-'+node),sys.argv[4])
deferred_old=g.readset(g.HERE/('delivery-'+node),sys.argv[5])
s,=g.tab(old['summary.csv'])
copies=[s['source_sha256']]*2
prefix=[s['prefix_sha256']]*2
main,more,series=pr.project(Path(sys.argv[2]),n,copies,prefix)
check.check(n,main,more,series)
for k,v in dict(main,**more,**{f'C{n}-timing.csv':series}).items():
    g.need(old[k]==v,'private reference mismatch')
joins=deferred.private(Path(sys.argv[2]),node,copies,prefix,'replayed-idle.json')
g.need(joins==deferred_old['joins.csv'],'private historical joins')
print('reference-replayed')
"""


def prior(work,n):
    # Old and new loader modules use the same operation names. Keep them isolated.
    p=subprocess.run([sys.executable,'-I','-B','-c',REFERENCE,str(g.BASE),str(work),str(n),
                      g.PINS[n],g.DELIVERY[n]],capture_output=True,timeout=240)
    need(p.returncode==0 and p.stdout.strip()==b'reference-replayed','historical signed replay')
    return (*g.reference(n),g.previous(n)[1])


def adaptation():
    s=g.source('project_idle.py')
    s=once(s,'Private C11/C13 revalidation and C14/C15 export','C14/C15 revalidation and C16/C17 export')
    s=s.replace('replayed-idle.json','replayed-mixed.json')
    for pair in ("('replayed-live.json', 'replayed-mixed.json')","('replayed-mixed.json','replayed-live.json')"):
        s=once(s,pair,"('replayed-mixed.json',)")
    s=once(s,"PILOT/'idle32/audit'","PILOT/'mixed16/audit'")
    s=once(s,'import replay13 as retry\nfrom bound import live','')
    s=once(s,'reader = {11: live, 13: retry, 14: idle, 15: idle}[n]',
        "need(n in (16,17),'candidate')\n    reader=idle")
    s=once(s,"result = reader.verify(d, copies, prefix)", """result = reader.verify(d, copies, prefix)
    v=result['idle01']
    need(v['application_operation']=='SEPARATE_REPLAY' and v['runtime_identities']==8
         and set(v['application_rows'])=={'app_issue','app_result'} and
         all(type(z) is int and 0<z<=864*4 for z in v['application_rows'].values()),
         'application traces required')""")
    # Use the old signed proof and its own launcher in a fresh process, with timing and join equality.
    a=s.index('    if n in g.PINS:\n        expected =')
    b=s.index('    result = verified(',a)
    s=s[:a]+"    if n in g.PINS:\n        return prior(work,n)\n"+s[b:]
    s=once(s,"    if n in g.PINS:\n        need((entries,more) == expected, 'older aggregates mismatch')\n","")
    return s


exec(compile(adaptation(),'mixed16/private','exec'),globals())
