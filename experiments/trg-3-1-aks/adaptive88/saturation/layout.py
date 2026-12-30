"""Two A88B saturation pairs with a strictly paced shared source quota."""
import re

BASE="2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7"
SAT="2160795dc1788cee38cf21869fbd82cdcce884e897f92d72f1a9d976dcd1cf43"
MATRIX={"s120":(31,32,45,[1,4]),"s180":(33,34,47,[4,1])}
FAMILY="adaptive88b-saturation-v1"
LIMIT=72*10**9


def need(v,reason):
    if not v: raise ValueError(reason)


def layout(block,attempt):
    first,last,stimulus,order=MATRIX[block]
    need(type(attempt) is int and 1<=attempt<=99,"attempt")
    name=f"a88s-{block}-{attempt:02}"
    items=[]
    budget=int(block[1:])
    for rank,n in enumerate(order,first):
        arm=f"A88B-{n}"
        items.append(dict(arm=arm,workers=n,mode="a",rank=rank,strategy="Adaptive",
                          namespace="trg31-hc-a",first=first,last=last,
                          uid=name+"-"+arm.lower(),attempt=f"hca{rank:02d}",binary=SAT))
    return dict(block=block,run=name,items=items,family=FAMILY,stimulus=stimulus,
                budget=budget,delay_ns=10**9,min_spacing_ns=(60*10**9+budget-1)//budget)


def verify_inputs(opt):
    need(re.fullmatch("[a-z0-9]{5,50}\\.azurecr\\.io",opt.registry) and
         re.fullmatch("sha256:[0-9a-f]{64}",opt.digest) and re.fullmatch("[0-9a-f]{40}",opt.revision)
         and re.fullmatch("[a-z0-9-]{2,63}",opt.node),"input")
    return layout(opt.block,opt.attempt)
