"""Paired Azure stress extension. Rank labels are names only, not coverage."""
import re

BASE="2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7"
FIX="9d7301d28c171b7e59e7a93b31eac335ea7c9a5110995f68a89fea1876760715"
WINDOW="7d2a44b8f78d0a1256932889790eda97a92d886401910f6ee9ee1870ade30808"
STRAT={"U":"PeriodicUniform","A88":"Adaptive","A88B":"Adaptive"}
# First two slots are AKS object suffixes, the third is the common stimulus.
# Same 12 withdrawals including warm-up for both load levels at a given budget.
MATRIX={"n120":(59,60,45,["U","A88","A88B"]),
        "n180":(52,53,47,["A88B","A88","U"])}
FAMILY="adaptive88b-window-v1"
LIMIT=72*10**9


def need(v,reason):
    if not v: raise ValueError(reason)


def layout(block,attempt):
    first,last,stimulus,order=MATRIX[block]
    need(type(attempt) is int and 1<=attempt<=99,"attempt")
    name=f"a88b-{block}-{attempt:02}"
    items=[]
    for arm in order:
        mode="u" if arm=="U" else "a"
        rank=first if mode=="u" else first+sum(a["mode"]=="a" for a in items)
        items.append(dict(arm=arm,mode=mode,rank=rank,strategy=STRAT[arm],
                          namespace="trg31-hc-"+mode,first=first,last=first if mode=="u" else last,
                          uid=name+"-"+arm.lower(),attempt="hc"+mode+f"{rank:02d}",
                          binary={"U":BASE,"A88":FIX,"A88B":WINDOW}[arm]))
    return dict(block=block,run=name,items=items,family=FAMILY,stimulus=stimulus,
                budget=int(block[1:]),delay_ns=0)


def verify_inputs(opt):
    need(re.fullmatch("[a-z0-9]{5,50}\\.azurecr\\.io",opt.registry) and
         re.fullmatch("sha256:[0-9a-f]{64}",opt.digest) and re.fullmatch("[0-9a-f]{40}",opt.revision)
         and re.fullmatch("[a-z0-9-]{2,63}",opt.node),"input")
    return layout(opt.block,opt.attempt)
