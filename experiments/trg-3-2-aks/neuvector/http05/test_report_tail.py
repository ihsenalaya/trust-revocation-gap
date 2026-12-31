"""Offline test of lookup isolation and H5 scope only. No campaign output."""
import argparse
import copy
from pathlib import Path
import sys
import types
sys.path.insert(0,str(Path(__file__).resolve().parent))
import report_tail as M

def refused(call):
    try:call()
    except ValueError:return
    raise AssertionError("accepted an invalid input")

def test(tools,aks):
    P,X=M.load(tools)
    P.R.reader(aks)
    need=M.need
    need(P.L.IMAGE==M.H.HTTP and P.L.CONTROL==M.H.CONTROL and X.P is P,"wrong_scope")
    scope=M.checked_tail()
    rows=P.H.positions()
    need(len(rows)==16,"positions")
    class Scoped(Exception):pass
    def stop_after_binding(*args):raise Scoped()
    stub=types.SimpleNamespace(**vars(P),P=P)
    stub.L=types.SimpleNamespace(clock_config=stop_after_binding)
    for row in rows:
        meta=dict(position=row,phase="comparison",campaign="nv32h-h5",run=row["id"])
        def call(d):
            scope(stub,[],{"render.json":P.pack(d)},[],0,[])
        if row["arm"]=="TRG32":
            try:call(meta)
            except Scoped:pass
            else:raise AssertionError("binding not reached")
        else:refused(lambda:call(meta))
        for bad in (dict(phase="qualification"),dict(campaign="other"),dict(run=row["id"]+"q")):
            refused(lambda:call(dict(meta,**bad)))
    original=[dict(record='{"Generation":1}'),dict(record='{"Generation":2}')]
    snap=copy.deepcopy(original)
    event=[dict(event="apply",generation=2)]
    def no_tail(*args):
        raise AssertionError("changed original lookup")
    table=M.records(P,{},event,original,0,no_tail)
    need(table=={1:original[0],2:original[1]} and snap==original,"unchanged_lookup")
    refused(lambda:M.records(P,{},event,original+[original[1]],0,no_tail))
    refused(lambda:M.records(P,{},event,[original[1]],0,no_tail))
    print("H5 scope 16, stale IDs rejected, 80 s lookup unchanged, duplicates rejected")

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--tools",required=True,type=Path)
    cli.add_argument("--aks",required=True,type=Path)
    o=cli.parse_args()
    test(o.tools,o.aks)