"""Join delayed frames and client outcomes. No assertion about application effects."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from common import source,once


def files(node,payload):
    """Keep both old and new transport counts. No inference on the old application."""
    n=PAIRS[node][0]
    archive=g.readset(g.BASE/('delivery-'+node),g.DELIVERY[n])
    need(set(archive)=={'joins.csv'},'previous fields')
    earlier=tab(archive['joins.csv'])
    old=tab(g.previous(n)[1])
    for k,r,t in zip(FLOWS,earlier,old,strict=True):
        need(k==r['flow']==t['flow'] and r['run']==t['run']==f'C{n}' and
             r['delayed']==t['received_after_reopening'] and
             r['all_echo_after_failure']==t['reply_after_client_failure'], 'prior linkage')
    public(node,payload)
    return {'joins.csv':payload,'pair.csv':emit(earlier+tab(payload))}


s=once(source('deferred.py'),"'NOT_INSTRUMENTED'","'SEPARATE_REPLAY'")
s=s.replace('replayed-idle.json','replayed-mixed.json').replace(
    "('replayed-mixed.json','replayed-live.json')","('replayed-mixed.json',)")
s=once(s,"c.seal(root,{'joins.csv':payload})","c.seal(root,files(a.node,payload))")
s=once(s,"set(bundle)=={'joins.csv'}","bundle==files(a.node,bundle['joins.csv'])")
exec(compile(s,'mixed16/deferred','exec'),globals())
