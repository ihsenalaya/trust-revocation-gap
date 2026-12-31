"""Verify the sole signed fast-retry exception after full C18 chain verification."""
import hashlib
import json
from basis19 import P,need,edit,sha,bound

HISTORICAL='75fa87b793e3f94cce4a30d8968f5f5410a09ee6feaf67295cce040e502216c4'
RESERVE=375_000_000
WAIT=125_000_000

def data_hash(d):
    need(type(d) is dict and all(type(k) is type(v) is str for k,v in d.items()),'projection')
    text=json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False)
    for k in '<>&\u2028\u2029':
        text=text.replace(k,'\\u%04x'%ord(k))
    return hashlib.sha256(text.encode()).hexdigest()

def marker(x,journal):
    """journal is the signed native reader's tuple of decision, commit, channel and proof."""
    g=x['generation']
    need(type(g) is int and g>0 and g in journal and g+1 in journal,'early generation')
    left,right=journal[g],journal[g+1]
    d=x['read32']
    m=d['early_mixed']
    need(type(m) is dict and type(m.get('journal_generation')) is int
         and type(m.get('decision_generation')) is int,'early schema')
    prev,nxt=(json.loads(z[1]['data']['record']) for z in (left,right))
    need(left[0]['state']==right[0]['state']==prev['State']==nxt['State']=='TRUSTED'
         and prev['Generation']==g and nxt['Generation']==g+1 and prev['Binding']==nxt['Binding']
         and prev['KeyPin']==nxt['KeyPin'] and prev['Version']<nxt['Version']
         and prev['Action']==nxt['Action']=='','early trust')
    need(left[1]['record_sha256']==x['record_sha256'] and left[3]==x['proof_sha256']
         and len(left[2])==8 and left[2]['generation']==str(g)
         and left[2]['assessmentUID']==x['assessment_uid'] and left[2]['workloadUID']==x['workload_uid']
         and left[2]['backend']=='C' and left[2]['image']==x['image'],'early binding')
    record=sha(right[1]['data']['record'].encode())
    need(record==right[1]['record_sha256'] and m==dict(journal_generation=g+1,decision_generation=g,
         journal_record_sha256=record,anchor_record_sha256=record,
         decision_data_sha256=data_hash(dict(left[2],operational='applied')),
         journal_data_sha256=data_hash(right[1]['data'])),'early proof')
    need(right[1]['pre'][0]<=d['gets'][0]['after_ns'],'journal not yet committed')

def inspect(events,journal,fields):
    """A marker alone cannot permit a retry. The event must be a new, applied closure."""
    found={}
    for i,x in enumerate(events):
        d=x.get('read32',{})
        if 'early_mixed' not in d:continue
        need(i>0 and d['stage']=='channel_mixed' and 'retry_of' not in d and
             len(d['gets'])==4 and all(k['ok'] is True for k in d['gets']) and
             x['reason']=='decision_unavailable' and x['updated'] is x['applied'] is True
             and x['allow'] is x['pending'] is x['expired'] is False
             and d['end_ns']<=x['active_lo_ns']<=x['active_hi_ns']<=x['mono_hi_ns'],'early closure')
        old=events[i-1]
        need(old['allow'] is old['applied'] is True and not old['pending'] and
             all(x[k]==old[k] for k in fields),'early previous grant')
        marker(x,journal)
        found[x['seq']]=x
    return found

def diagnostics(events,journal,commits,origin,t0):
    # Keep every GET, timing, same-session, earlier lease and single-retry check.
    # Only an authenticated mixed channel may start another full read without sleeping.
    body=(P/'resume08/replay08.py').read_bytes().replace(b'\r\n',b'\n')
    need(sha(body)==HISTORICAL,'original diagnostic drift')
    src=body.decode()
    src=src[src.index('GETS='):src.index('def validate_parent')]
    src=edit(src,"set(d)-{'retry_of'}","set(d)-{'retry_of','early_mixed'}")
    src=edit(src,'wait>=125_000_000','wait>=(0 if y["seq"] in eligible else 125_000_000)')
    scope=bound.signed(19).continuation_code()
    exec(compile(src,'signed-diagnostic-c18','exec'),scope)
    eligible=scope['eligible']=inspect(events,journal,scope['SAME']+scope['LEASE'])
    diag=scope['read_traces'](events)
    spans=[]
    for seq,y in eligible.items():
        z=events[seq] if seq<len(events) else None
        retry=bool(z and z.get('read32',{}).get('retry_of')==seq)
        delay=None
        if retry:
            delay=z['read32']['start_ns']-y['mono_hi_ns']
            need(delay>=0 and y['deadline_boot_ns']-y['boot_ns']>=RESERVE and
                 y['active_hi_ns']<=z['read32']['start_ns'],'early overlap or budget')
            if z['allow']:
                g=y['generation']+1
                need(z['generation']==g and z['record_sha256']==journal[g][1]['record_sha256']
                     and z['proof_sha256']==journal[g][3] and z['applied'] is True,'early reopen')
            else:
                # An unavailable decision, rejection, or a new explicit denial all remain
                # negative evidence. Never treat a completed GET sequence as an opening.
                need(z['applied'] and z['allow'] is False,'retry failure not closed')
                if z['reason']=='decision_unavailable':
                    need(not z['pending'] and z['generation']==y['generation'],'retry error changed lease')
                if z['generation']>y['generation']:
                    epoch=z['generation']
                    need(z['updated'] and z['read32']['stage']=='verified'
                         and z['record_sha256']==journal[epoch][1]['record_sha256']
                         and z['proof_sha256']==journal[epoch][3]
                         and (z['pending'] or journal[epoch][0]['state']!='TRUSTED'),'unexplained newer denial')
        spans.append(dict(denial_seq=seq,generation=y['generation'],retry=retry,wait_ns=delay,
                          earlier_than_125ms=delay<WAIT if retry else None,
                          verified_regrant=bool(z['allow']) if retry else None))
    diag['early_mixed']=dict(episodes=spans,marked=len(spans),retries=sum(r['retry'] for r in spans),
        reopened=sum(r['verified_regrant'] is True for r in spans),
        observed='MEASURED' if any(r['retry'] for r in spans) else 'NOT_RUN')
    return scope['correlate'](diag,events,commits,origin,t0)
