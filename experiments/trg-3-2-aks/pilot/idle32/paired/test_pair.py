"""Local read-only regressions. Stored aggregates are never inputs to private verification."""
import sys, argparse
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import review as check
from common import STEP, NS, EPS, HERE, PAIRS, c, need, reference, readset, sha, tab, emit


def reject(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('mutant accepted')


def invalid(n, main, more, extra):
    rows = tab(extra)
    reject(lambda: check.check(n, main, more, emit(rows[:-1])))
    reject(lambda: check.check(n, main, more, emit([rows[1], *rows[1:]])))
    for k,v in [('planned',481),('n',481),('issue_boundary_T0',-1),('connections',2),
                ('closed',481),('last_reply_ns',10**18)]:
        bad = [dict(x) for x in rows]
        bad[1][k]=v
        reject(lambda: check.check(n,main,more,emit(bad)))
    short = dict(more)
    short['generations.csv']=emit(tab(more['generations.csv'])[1:])
    reject(lambda: check.check(n,main,short,extra))
    malformed = dict(main)
    malformed['summary.csv']=emit([dict(tab(main['summary.csv'])[0],T4_ns=10**9)])
    reject(lambda: check.check(n,malformed,more,extra))


def windows(proj):
    # Boundary arithmetic only, no publication and no synthetic trial verdict.
    rows=[dict(seq=k,start=k*STEP,end=k*STEP+2_000_000,ok=True,
               late=False,sent=True,received=True,state='response_ok') for k in range(864)]
    high=20*NS
    assert proj.window(rows, None, 200*NS) is None
    assert proj.window(rows, high, high+120*NS+EPS) is None
    edge=proj.window(rows,high,200*NS)
    assert edge['n']==479 and edge['edge']==1 and edge['first_slot']==80
    rows[80]['start']=high+EPS
    rows[80]['end']=high+EPS+1
    assert proj.window(rows,high,200*NS)['edge']==1
    rows[80]['start']+=1
    assert proj.window(rows,high,200*NS)['n']==480
    rows[559]['end']=high+120*NS-EPS
    assert proj.window(rows,high,200*NS)['edge']==1
    rows[400]['seq']+=1
    reject(lambda: proj.window(rows,high,200*NS))


def public():
    for node, (old, new) in PAIRS.items():
        main,more=reference(old)
        root=HERE/('inputs-'+node)
        if not root.exists(): continue
        data=readset(root)
        need(check.compare(node,data)==readset(HERE/node),'published artifacts')
        invalid(old,main,more,data[f'C{old}-timing.csv'])
        wrong=dict(data)
        wrong[f'C{new}-timing.csv']=data[f'C{old}-timing.csv']
        reject(lambda:check.compare(node,wrong))
        aux=HERE/('delivery-'+node)
        if aux.exists():
            import deferred
            payload=readset(aux)['joins.csv']
            deferred.public(node,payload)
            rows=tab(payload)
            for col in ('result_ok','delayed_echo_after_failure','all_echo_after_failure'):
                modified=[dict(r) for r in rows]
                modified[1][col]=(modified[1][col] or 0)+1
                reject(lambda:deferred.public(node,emit(modified)))
        print(node,'public pair verified')


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--work',type=Path)
    p.add_argument('--windows',action='store_true')
    a=p.parse_args()
    public()
    if a.work or a.windows:
        import project_idle as pr
        windows(pr)
        if a.work:
            for n,pin in [(11,'0afb9dca06da9cc4e5a4a8f6c9129720cf86f970e060669cb1cd6353eab78999'),
                          (13,'0382643a0f114b61f159ca05c1039e8b8a72a785ec151d1420862158c516f55f')]:
                rows=pr.project(a.work,n)
                assert sha(rows[2])==pin
                q=check.check(n,*rows)
                invalid(n,*rows)
                print(q['s']['run'],'private replay and adversarial checks verified')
    print('Historical references verified')
