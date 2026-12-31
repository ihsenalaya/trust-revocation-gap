"""C19/C20 private transport and early-mixed reader. CLI identical to C17."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis19
import early

def instrument(text):
    before="""    diag=m.continuation_code()
    origin=plan['start_ns']
    res['agent']['read32']=diag['correlate'](diag['read_traces'](x.signed_events),x.signed_events,commits,origin,
                origin+res['timing']['T0_since_origin_ns'])"""
    after="""    origin=plan['start_ns']
    res['agent']['read32']=diagnostics(x.signed_events,x.timeline['journal'],commits,origin,
                origin+res['timing']['T0_since_origin_ns'])"""
    text=basis19.edit(text,before,after)
    return basis19.edit(text,"branch='unobservable_same_signed_stage'",
        "branch=('authenticated_g_plus_one' if 'early_mixed' in z['read32'] else 'unobservable_same_signed_stage')")

body=basis19.adapted('replay_idle.py').replace('n-16','n-19')
body=basis19.edit(body,'    original=x.v.probe_trace','    from lanes import install\n    install(x)\n    original=x.v.probe_trace')
body=basis19.edit(body,'    return s\n\n',r'''    s=change(s,'    mod=old.mod(P/','    s=instrument(s)\n    mod=old.mod(P/')
    s=change(s,'    mod.l=loader','    mod.diagnostics=diagnostics\n    mod.l=loader')
    return s

''')
body=basis19.edit(body,'adapter.mounts=mounts','adapter.mounts=mounts\nadapter.instrument=instrument\nadapter.diagnostics=early.diagnostics')
basis19.invoke('replay_idle.py',body,globals())
