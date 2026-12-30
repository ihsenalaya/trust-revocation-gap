# SPDX-License-Identifier: Apache-2.0
"""Azure Automation adapter for HF only. Loaded by review.ps1, no live AKS calls.

The code of hc/independent.py, timing.py and a fixed JSON binding are embedded
at submission, never fetched from the archives by the reader. A drift in an
editing anchor is a refusal. The reader receives only a storage MSI and does
not read a mutable workflow as evidence of a past deadline.
"""
import base64
import contextlib
import hashlib
import io
import json
import re
import traceback

HC_SOURCE = "__HF_READER_B64__"
TIMING_SOURCE = "__HF_TIMING_B64__"
BINDINGS = "__HF_BIND_B64__"
ANCHOR = "074155c3b2c418cb0f7110a46e9153d97064860e86c314b760ccaf3eb75aad18"
LINEAGE = "8197bdea2f7aa38ca70995829203d70a5bddf313c8ef20df555b29498779bdae"
OLD_REV = "f83d35977e26197181588467abc2880632b45f7d"


def require(ok):
    if not ok:
        raise ValueError("hf")


def raw(text):
    return base64.b64decode(text, validate=True)


def once(source, old, new):
    require(source.count(old) == 1)
    return source.replace(old, new)


def section(source, left, right, new):
    require(source.count(left) == source.count(right) == 1)
    a, b = source.index(left), source.index(right)
    require(a < b)
    return source[:a] + new + source[b:]


STORAGE = r'''    need(PREFIX=="hf/r01" and TAG=="r01")
    if prefix==PREFIX:
        need(re.fullmatch(r"(?:opening|clock-pre|clock|result)\.json|hf[ua]01/"
                          r"(?:(?:plan|result)\.json|evidence\.json\.gz(?:\.[0-9]{3})?)",name))
    else:
        need(not optional and prefix=="hc/r04")
        need(re.fullmatch(r"(?:opening|result|hc[ua]04/result)\.json",name))
'''

BOOTSTRAP = '''def bootstrap():
    global STAGE
    STAGE="hf_anchor"
    need(FIRST==LAST==1 and PRIOR==HF_PIN)
    need(PREFIX=="hf/r01" and PAIR=="p5v3-120-07" and BUDGET==120 and DURATION==72)
    need(RUNS==[("hfa01","Adaptive","trg31-hc-a"),("hfu01","PeriodicUniform","trg31-hc-u")])
    need(PINS["lineage_sha256"]==HF_LINEAGE)
    need(BINARY!="b621001d71ef5f8763471735b34376b952d5692209dd841d9dbf73b01d9edae7")
    need(REVISION!=HF_OLD_REV)
    return previous("hc/r04",4,PRIOR)

'''

PRIOR_CHECKS = '''    prev=decode(opening)
    need(all(x["phase"]=="not_started" and x["attempted"] is False
             and x["completed"] is False for x in prev["attempts"]))
    need(r["batch"]["previous_sha256"]=="7a8b08dac5c7984dffa598dcbb3af992f84b97e670fc3d20051df46a5439811a")
    need(r["batch"]["first"]==2 and r["batch"]["last"]==4 and prefix=="hc/r04" and rank==4)
    need(prev["revision"]==HF_OLD_REV and exact(prev["batch"],r["batch"]))
    need(exact(prev["predecessor"],r["predecessor"]))
    need(r["scientific_verdict"] is None and r["pair_id"]=="p5v3-120-26")
    need(r["clock_samples"]>=481 and uint(r["span_ns"]) and r["span_ns"]<=5000000)
    need(r["predecessor"]["rank"]==3 and r["predecessor"]["prefix"]=="hc/r03")
    need(r["predecessor"]["disposition"]=="acquired" and hex64(r["predecessor"]["sha256"]))
    for previous_arm in r["attempts"]:
        key=previous_arm["key_sha256"]
        operator=previous_arm["operator_identity"]
        need(hex64(key) and key not in SESSION_KEYS and operator and operator not in SESSION_PROCESSES)
        SESSION_KEYS.add(key)
        SESSION_PROCESSES.add(operator)
    global PREVIOUS_POD
    PREVIOUS_POD=prev["identity"]["uid"]
    need(hex64(PREVIOUS_POD))
'''

# Keep HC's names for the private schema, campaign, namespace and physical
# objects. Only the HF attempt IDs and the private output prefix change.
def adapt(source):
    source = once(source, "Check one bounded HC session of one to three consecutive rank receipts.",
                  "Verify HF, a separate diagnostic control, without credit to the main series.")
    source = section(source, '    need(re.fullmatch(r"hc/r(?:0[1-9]|[1-5][0-9]|60)|h31",prefix))',
                     '    need(type(STORES) is list', STORAGE)
    source = once(source, "PREFIX='hc/'+TAG", "PREFIX='hf/'+TAG")
    source = once(source, "RUNS.append(('hc'+suffix", "RUNS.append(('hf'+suffix")
    source = section(source, "    need(all(re.fullmatch('r[0-9]{2}',k)",
                     "    need(pre['assessment_names']",
                     "    need(exact(inventory['counts'],{'r01':12,'r02':12,'r03':12,'r04':12}))\n")
    source = once(source, "def previous(prefix,rank,pin,retry=False):",
                  "def previous(prefix,rank,pin):")
    source = section(source, "    if retry:\n        need(prefix=='h31'",
                     "    need(r['completed'] is True and r['phase']=='close' and not r.get('error'))",
                     PRIOR_CHECKS)
    source = section(source, "def bootstrap():", "def audit():", BOOTSTRAP)
    source = once(source, "    identity=op['identity']",
                  "    identity=op['identity']\n    need(identity['uid']!=PREVIOUS_POD)")
    source = once(source, "pilot=False,main_series=True", "pilot=False,main_series=False")
    # Neither the reader nor the timing analysis is supplied by the workload.
    marker = "def multi_audit(files,state,plan,ctx,refs,ops,reads):"
    source = once(source, marker,
                  "exec(compile(base64.b64decode(" + repr(TIMING_SOURCE) +
                  ",validate=True),'timing.py','exec'),globals())\n\n" + marker)
    source = once(source, "    return dict(backend='B',mode='native',action='audit',inventory_sha256=pin,",
                  "    STAGE='timing'\n"
                  "    return dict(backend='B',mode='native',action='audit',inventory_sha256=pin,\n"
                  "                timing=timing(rows,ops,reads,ctx,strategy,True),")
    # Keep every proof routine and replace only HC's generic outer batch loop.
    main = "\ntry:\n    need(1<=FIRST<=LAST<=60 and LAST-FIRST<3"
    require(source.count(main) == 1)
    return source[:source.index(main)]


def public(obj, stores):
    # No raw traces or exception messages. Validate both the normal reader's
    # aggregate and the timing module output before emitting any line.
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    require(len(text) <= 384*1024 and all(s.lower() not in text.lower() for s in stores))
    require(not re.search(r'://|/subscriptions|\.azure(?:cr)?\.|\.windows\.net|bearer |authorization|'
                          r'private.key|client.secret|access.key|signing_key|pod_uid|[?&]sig=|'
                          r'\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b|'
                          r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', text, re.I))
    return text


def run(scope, cfg):
    check = scope['need']
    scope['STAGE'] = 'hf_bindings'
    check(scope['FIRST'] == scope['LAST'] == 1 and scope['PRIOR'] == ANCHOR)
    check(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', cfg['until']) and scope['utc'](cfg['until'])>0)
    check(re.fullmatch('[a-f0-9]{40}', scope['REVISION']))
    scope['QUEUE'] = scope['main_queue']()
    scope['select_rank'](1)
    scope['BLOB'] = scope['msi']("https://storage.azure.com/")
    scope['LINK'] = scope['bootstrap']()
    entry = scope['audit']()
    common = dict(hors_matrice=True, credit_420=0, main_series=False, scope='hf',
                  stimulus_rank=1, preceding_rank=4, previous=ANCHOR,
                  copies_checked=2, timing_sha256=hashlib.sha256(raw(TIMING_SOURCE)).hexdigest(),
                  hc_reader_sha256=hashlib.sha256(raw(HC_SOURCE)).hexdigest())
    entry.update(common)
    valid = entry["verdict"] == 'VERIFIED'
    if valid:
        check(entry["complete"] is True and entry["verified_arms"]==2 and entry["events"]==24)
        check([a["attempt"] for a in entry["arms"]]==["hfa01","hfu01"])
        check(all(a['verified'] and a['multi']['timing']['anchor']=='start' and
                  set(a['multi']['timing']['classes'])=={'High','Medium','Low'} for a in entry['arms']))
    summary = dict(common, first=1,last=1,until=cfg['until'],verified_ranks=[1] if valid else [],
                   verified_arms=entry.get('verified_arms',0), attempts_with_proof=entry.get('attempts_with_proof',0),
                   rank_receipts=int('sha' in entry), opened_ranks=[1] if 'opening_sha' in entry else [],
                   verdict='VERIFIED' if valid else 'INCOMPLETE', budget_equivalence='NOT_ESTABLISHED',
                   scientific_verdict=None)
    return public(entry, cfg['stores']), public(summary, cfg['stores'])


def main():
    scope = dict(__name__='hf_reader', STAGE='hf_overlay', HF_PIN=ANCHOR, HF_LINEAGE=LINEAGE, HF_OLD_REV=OLD_REV)
    try:
        # Never route stderr from the libraries, identity endpoint or archive
        # transport to job output. No path, URL or traceback in error records.
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            cfg = json.loads(raw(BINDINGS))
            require(cfg['first']==cfg['last']==1 and cfg['previous']==ANCHOR)
            require(type(cfg['stores']) is list and len(set(cfg['stores']))==len(cfg['stores'])==2)
            require(all(re.fullmatch('[a-z0-9]{3,24}', s) for s in cfg['stores']))
            source = adapt(raw(HC_SOURCE).decode('utf-8'))
            # Substitute Python values via a private namespace, never interpolate
            # credentials, identifiers or untrusted strings as Python code.
            scope['HF_INPUTS']=cfg
            for key,token in {'stores':'__LAB_STORES__','pins':'__HC_PINS__','revision':'"__HC_REVISION__"',
                              'previous':'"__HC_PREVIOUS_SHA256__"','until':'"__HC_UNTIL__"',
                              'first':'"__HC_FIRST__"','last':'"__HC_LAST__"'}.items():
                source=once(source,token,'HF_INPUTS['+repr(key)+']')
            exec(compile(source,'hc_reader.py','exec'),scope)
            entry, summary = run(scope,cfg)
        print('Q1REVIEW',entry)
        print('HF_SUMMARY',summary)
    except Exception as exc:
        frames=traceback.extract_tb(exc.__traceback__)
        line=frames[-2 if type(exc)==ValueError and len(frames)>1 else -1].lineno
        stage=scope.get('STAGE','hf')
        if not isinstance(stage,str) or not re.fullmatch('[A-Za-z0-9_]{1,96}',stage) or any(
                s in stage.lower() for s in scope.get('STORES',[])):
            stage='hf'
        print('Q1ERROR',1,stage,type(exc).__name__,line)
        raise RuntimeError('hf_reader_refused') from None


if __name__ == '__main__':
    main()
