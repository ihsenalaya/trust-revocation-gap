"""Paired Azure stress extension. Rank labels are names only, not coverage."""
import re

BASE="2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7"
FIX="9d7301d28c171b7e59e7a93b31eac335ea7c9a5110995f68a89fea1876760715"
STRAT={"U":"PeriodicUniform","HG":"Adaptive","A88":"Adaptive"}
# First two slots are AKS object suffixes, the third is the common stimulus.
# Same 12 withdrawals including warm-up for both load levels at a given budget.
MATRIX={"n120":(45,46,45,["U","HG","A88"]),
        "n180":(47,48,47,["A88","U","HG"]),
        "s120":(54,55,45,["HG","A88","U"]),
        "s180":(57,58,47,["U","A88","HG"])}
FAMILY="adaptive88-side-v1"
LIMIT=72*10**9


def need(v,reason):
    if not v: raise ValueError(reason)


def layout(block,attempt):
    first,last,stimulus,order=MATRIX[block]
    need(type(attempt) is int and 1<=attempt<=99,"attempt")
    name=f"a88-{block}-{attempt:02}"
    items=[]
    for arm in order:
        mode="u" if arm=="U" else "a"
        rank=first if mode=="u" else first+sum(a["mode"]=="a" for a in items)
        items.append(dict(arm=arm,mode=mode,rank=rank,strategy=STRAT[arm],
                          namespace="trg31-hc-"+mode,first=first,last=first if mode=="u" else last,
                          uid=name+"-"+arm.lower(),attempt="hc"+mode+f"{rank:02d}",
                          binary=FIX if arm=="A88" else BASE))
    return dict(block=block,run=name,items=items,family=FAMILY,stimulus=stimulus,
                budget=int(block[1:]),delay_ns=10**9 if block.startswith("s") else 0)


def verify_inputs(opt):
    need(re.fullmatch("[a-z0-9]{5,50}\\.azurecr\\.io",opt.registry) and
         re.fullmatch("sha256:[0-9a-f]{64}",opt.digest) and re.fullmatch("[0-9a-f]{40}",opt.revision)
         and re.fullmatch("[a-z0-9-]{2,63}",opt.node),"input")
    return layout(opt.block,opt.attempt)

