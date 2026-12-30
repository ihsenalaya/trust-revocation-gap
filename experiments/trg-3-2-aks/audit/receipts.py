"""Independent offline verifier for the 3.2 signed attribution stream.

All inputs other than the two lines received from the signer come from the
independent inventory, clock and durable reader. Capture times, the end receipt
and key pins are never obtained from a producer-supplied payload.
"""
import base64
import hashlib
import json
import re
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SCHEMA = 'trg32-agent/v1'
ZERO = '0' * 64
CLOCK = 5_000_000
NS = 10**9
MAX_AGE = 2*NS
COUNTERS = [d+'_'+k for d in ('ingress','egress')
            for k in ('drops','pass','syn_drops','payload_drops','unclassified_drops')]
FIELDS = ('ClusterUID NamespaceUID Namespace Workload Image Backend JournalNamespace JournalName '
          'JournalUID PublicKeyB64 SourceKeyB64').split()


def need(cond, message):
    if not cond:
        raise ValueError(message)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def b64(s):
    v = base64.b64decode(s, validate=True)
    need(base64.b64encode(v).decode() == s, "base64")
    return v


def unique(pairs):
    d = dict(pairs)
    need(len(d) == len(pairs), "duplicate")
    return d


def unpack(body):
    need(0 < len(body) <= 65536, 'size')
    return json.loads(body, object_pairs_hook=unique, parse_constant=lambda _: need(False,'constant'))


def ns(t):
    m = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z', t)
    need(m, 'not UTC')
    base = datetime.fromisoformat(m[1]).replace(tzinfo=timezone.utc)
    return int(base.timestamp())*NS + int((m[2] or '0').ljust(9,'0'))


def scope_hash(cfg):
    raw = json.dumps({k:cfg[k] for k in FIELDS}, separators=(',',':'), ensure_ascii=False)
    need(set(cfg)==set(FIELDS) and all(type(v)==str and v.isascii() and v for v in cfg.values()),'scope')
    return sha(b'TRG32/scope/v1\n'+raw.encode())


def decision(cfg, snap, observed_ns):
    domain = scope_hash(cfg)
    need(snap['uid']==cfg['JournalUID'] and snap['rv'] and snap['data']['record']==snap['anchor'], 'snapshot')
    need(set(snap['data'])=={'record','signature'},'journal')
    raw = snap['data']['record'].encode()
    pub = Ed25519PublicKey.from_public_bytes(b64(cfg['PublicKeyB64']))
    pub.verify(b64(snap['data']['signature']), b'TRG32/decision/v1\n'+domain.encode()+b'\n'+raw)
    record = unpack(raw)
    binding = record['Binding']
    need(binding['Backend']==cfg['Backend'] and binding['Image']==cfg['Image'] and
         re.fullmatch(r'.+@sha256:[a-f0-9]{64}',cfg['Image']), 'image')
    need(type(record['Generation']) is int and record['Generation']>0 and
         type(record['Version']) is int and record['Version']>0,'generation')
    need(record['KeyPin']==sha(json.dumps(cfg['SourceKeyB64']).encode()) and
         re.fullmatch('[a-f0-9]{64}',record['Digest']), 'source-pin')
    issued, decided, expires = (ns(record[k]) for k in ('Issued','Decided','Expires'))
    need(issued<=decided<expires and decided<=observed_ns+CLOCK and expires-decided<=12*NS,'decision-clock')
    if record['State']=='TRUSTED':
        need(record['Action']=='' and expires-issued<=12*NS and observed_ns+CLOCK < expires,'expired-grant')
    else:
        need(record['State']=='REVOKED' and record['Action'] in {'quarantine','evict'}, 'not-a-revocation')
    return record, sha(raw)


def stream(cfg, identity, captures, seal):
    """One stable Pod, container, boot and UID per segment. Include all signed
    envelopes from the independent checkpoint to the independently pinned tail.
    Start another segment on each identity change, never bridge counter resets.
    """
    required = ('node boot_id assessment_uid workload_uid pod_uid image runtime_sha256 '
                'object_sha256 anchor_uid decision_uid cgroup_id app_cgroup_id').split()
    signer = b64(identity['agent_key'])
    need(signer!=b64(cfg['PublicKeyB64']) and signer!=b64(cfg['SourceKeyB64']),'key-separation')
    key = Ed25519PublicKey.from_public_bytes(signer)
    need(cfg['Backend']=='C' and identity['image']==cfg['Image'],'backend')
    need(all(identity[k] for k in required) and identity['cgroup_id']!=identity['app_cgroup_id'],'binding')
    epoch = identity['generation_floor']
    prev, index, seq, session = (identity[k] for k in ('prev_sha256','index','seq','session'))
    need(index >= 0 and ((index == 0) == (prev == ZERO)) and re.fullmatch('[a-f0-9]{64}',prev),'origin')
    head = identity['record_floor']
    before = None
    samples = []
    need(len(captures)>=2 and seal['lost']==0 and seal['restarts']==0 and seal['events']==len(captures),'coverage')
    for cap in captures:
        line = cap['line'].encode()
        envelope = unpack(line)
        need(set(envelope)=={'key_id','schema','signature','payload'} and
             envelope['schema']==SCHEMA and envelope['key_id']==sha(signer), 'envelope')
        payload = b64(envelope['payload'])
        key.verify(b64(envelope['signature']), payload)
        d = unpack(payload)
        need(d['schema']==SCHEMA and d['key_id']==sha(signer) and d['run']==identity['run']
             and d['backend']=='C' and d['scope_sha256']==scope_hash(cfg),'domain')
        need(d['prev_sha256']==prev and d['index']==index+1 and d['session']==session
             and d['seq']==seq+1,'gap')
        need(all(type(d[k])==type(identity[k]) and d[k]==identity[k] for k in required),'changed-instance')
        for k in COUNTERS+['mono_lo_ns','mono_hi_ns','mono_ns','utc_ns','active_lo_ns','active_hi_ns',
                            'boot_ns','requested_mono_ns','received_mono_ns','generation','index','seq']:
            need(type(d[k]) is int and d[k]>=0,'integer')
        need(d['mono_lo_ns']<=d['mono_hi_ns']==d['mono_ns'] and
             d['mono_hi_ns']-d['mono_lo_ns']<=CLOCK and 0<d['active_lo_ns']<=d['active_hi_ns']<=d['mono_ns'],'clock')
        need(cap['utc_lo_ns']<=cap['utc_hi_ns'] and cap['utc_hi_ns']-cap['utc_lo_ns']<=CLOCK and
             cap['utc_lo_ns']-CLOCK<=d['utc_ns']+MAX_AGE and
             -CLOCK<=cap['utc_lo_ns']-d['utc_ns'] and cap['utc_hi_ns']-d['utc_ns']<=MAX_AGE,'stale')
        rec, digest = decision(cfg, cap['snapshot'], d['utc_ns'])
        need(digest==d['record_sha256'] and rec['Generation']==d['generation']>=epoch
             and rec['Binding']['AssessmentUID']==d['assessment_uid']
             and rec['Binding']['WorkloadUID']==d['workload_uid'],'anchor')
        need(d['generation']!=epoch or digest==head, 'same-generation-change')
        need(d['applied'] is True and d['pending'] is False and type(d['allow']) is bool,'pending')
        if rec['State']=='TRUSTED':
            need(d['allow'] and d['expired'] is False and d['deadline_boot_ns']>d['boot_ns']
                 and d['deadline_boot_ns']-d['boot_ns']<=12*NS,'not-granted')
        else:
            need(not d['allow'],'revoked-allowed')
        if before:
            need(before['mono_ns']<d['mono_ns'] and before['boot_ns']<d['boot_ns']
                 and before['utc_ns']<=d['utc_ns']+CLOCK and all(d[k]>=before[k] for k in COUNTERS),'regression')
        samples.append(d)
        before, epoch, head = d, d['generation'], digest
        prev, index, seq = sha(line), index+1, seq+1
    need(index==seal['index'] and prev==seal['last_sha256'],'tail')
    need(max(d['utc_ns']-d['mono_lo_ns'] for d in samples)-
         min(d['utc_ns']-d['mono_hi_ns'] for d in samples)<=CLOCK, 'drift')
    return samples
