"""Contrôle croisé du journal opérateur et des deux sauvegardes P2."""
import hashlib
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import cleanup2
import read88


def check(value, code):
    if not value:
        raise ValueError(code)


def verify(a,b,unit,attempt):
    _,d,r=cleanup2.unpack(a,b,unit,attempt)
    x=read88.audit(d)
    check(x['status'] in {'ok','censored','failed'},'unverified')
    check(x=={k:v for k,v in r.items() if k not in ('raw_sha256','retry_of')},'replay')
    events=[json.loads(line) for ts,line in d['operator']]
    check(events and all(e['event']=='trg31_decision' and e['backend']=='B' and
          [e['workloadUID'],e['assessmentUID']]==d['uids'] and
          e['image']==d['plan']['ref'] and e['mono_before_ns']<=e['mono_after_ns']
          for e in events),'subject')
    # Les observations terminent avant l'arrêt de l'opérateur. Les événements
    # de sortie restent consignés et ne peuvent pas établir une restauration.
    end=d['api'][-1]['end']
    check(end>=max(q['end_mono_ns'] for q in d['client']),'incomplete')
    live=[e for e in events if e['mono_before_ns']<=end]
    check(live and all(e['state'] in ('TRUSTED','REVOKED') for e in live),'decision')
    states=[e['state'] for e in live]
    check(states[0]=='TRUSTED' and states[-1]=='TRUSTED','edges')
    check(('REVOKED' in states)==(x['arm']=='quarantine'),'quarantine')
    if x['arm']=='quarantine':
        check(any(e['state']=='REVOKED' and d['t0'][0]<=e['mono_before_ns']<=d['grant'][0]
                  for e in live),'not-revoked')
        check(any(e['state']=='TRUSTED' and d['grant'][0]<=e['mono_before_ns']<=end
                  for e in live),'not-released')
    x.update(result_sha256=hashlib.sha256(a["result.json"]).hexdigest(),raw_sha256=r['raw_sha256'],
             after_end_other=sum(e['state'] not in ('TRUSTED','REVOKED')
                                 for e in events if e['mono_before_ns']>end))
    return x
