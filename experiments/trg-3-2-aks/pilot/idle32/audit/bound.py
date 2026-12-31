"""C14/C15. Read the unmodified C09 and live120 instruments by SHA-256."""
from pathlib import Path
import hashlib,sys,types,re
HERE=Path(__file__).resolve().parent
P=HERE.parents[1]
DIGEST="sha256:5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b"
PINS={
'second/withdraw.py':'2edf76b18625461524c49dfff35fa6b7ec31bc8d41f42ff3771af36cedbe8216',
'second/replay.py':'bdc0cec3519e9b264c82181fe0622128d29d0d9aa24b5863ae8b923780a88468',
'second/launch.py':'4aa5061e8d56b204d9110901cdc7c58cb26e4d5284402be96a2f85ef3ee8a2e4',
'live120/build_live.py':'b2287a33e47b2fa8015824fbf05b15baa86fe18e9114ecf140ac67655cb58d35',
'live120/replay_live.py':'33d2303663f7ed15fd79089596db4ac30103bc73bb44f07d9b063d7c9363f51c',
'live120/CloseLive.ps1':'10cb47f76db164e5341e26cd7cbd372e0af5a285a9fc3a06eaa84c32eb32b3fd',
'live120/restore.sh':'0f3a59c74e7b7cda0fa82f0f7f4ec30e3ca150782469bf7aaa1ef49dd59a6eda',
'recovery/diagnose.py':'7eca436ccc790ca7e0f6bdef2dbd87ec8ebb453347f184d1ef40f6eb2b244fca',
}
def source(k):
    b=(P/k).read_bytes().replace(b'\r\n',b'\n')
    if hashlib.sha256(b).hexdigest()!=PINS[k]:raise ValueError(k)
    return b.decode()

for k in PINS:source(k)
sys.path.insert(0,str(P/'live120'))
import replay_live as live
old=live.l
one,sha,need,read=old.one,old.sha,old.need,old.read
S=10**9
EPS=live.EPS

def loader():
    sys.path.insert(0,str(HERE.parent/'launch'))
    import build_idle as b
    need(Path(b.__file__).resolve()==HERE.parent/'launch/build_idle.py','launcher')
    return b

def tag(n):
    need(type(n) is int and n in (14,15),'trial')
    return f'trg32-pilot-c-{n}'

def suffix(n):
    tag(n)
    return f'-i{n}'

def signed(n):
    # The pre-existing C09 reader already verifies native Unknown before the first grant.
    body=source('second/replay.py')
    part=body[body.index('def signatures('):body.index('def adapted(')]
    part=part.replace("target-b","target"+suffix(n)).replace("trg31-decision-b","trg31-decision"+suffix(n))
    part=one(part,"not revoked and x['Version']>version","x['Version']>version")
    part=one(part,"grants and n==len(rows) and x['Version']>version and t>issued",
             "grants and prior_state=='TRUSTED' and x['Version']>version and t>issued and revoked<2")
    part=one(part,"    binding=None","    binding=prior_state=None")
    part=one(part,"        issued=t","        issued=t\n        prior_state=x['State']")
    part=one(part,"grants>0 and revoked==1","grants>=2 and revoked==2 and prior_state=='REVOKED'")
    part=one(part,"scope='independent-second-node'","scope='fresh-idle01'")
    m=types.ModuleType("signed_idle")
    m.__dict__.update(vars(old.m))
    m.RUN=tag(n)
    exec(compile(part,'idle_signed_journal','exec'),vars(m))
    need(m.signed.RUN==tag(n),'journal_scope')
    return m

def identity(n,c,i,p,t):
    run=tag(n)
    expected=c['images']['probe']
    need(re.fullmatch(r'[a-z0-9]{5,50}\.azurecr\.io/trg/d32-probes@'+DIGEST,expected) and
         c['run']==i['run']==p['scope']==t['scope']==t['attempt']==run and
         p['inventory']==i and p['settings']==c and p['kind']=='idle32/v1' and
         t['revision']=='renewal3-idle' and t['retry_of'] is None and
         p['deployed']['target'+suffix(n)]['uid']==i['workload_uid'] and
         p['journal']['uid']==i['journal_uid']==t['journal_uid'] and
         p['journal']['data']=={'bootstrap':'trg32/v1'} and p['journal']['rv'] and
         len({c[k] for k in ('agent_public','signer_public','decision_public')})==3 and
         len(set(i['nodes']))==len(set(i['boots']))==len(set(i['node_uids']))==2 and
         i['nodes']==c['nodes'],'new scope')
    need(all(p['deployed'][name]['spec']['template']['spec']['containers'][0]['image']==expected
             for name in ('client','witness','target'+suffix(n))),'three probe images')
    return expected
