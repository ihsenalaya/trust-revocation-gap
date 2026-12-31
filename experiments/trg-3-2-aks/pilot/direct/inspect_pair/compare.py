"""Read-only, local comparison of C04 and C05 private inventories; no API calls."""
import argparse
import hashlib
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = 'trg32-pilot-c-02'
UID = r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}'
SHA = r'[0-9a-f]{64}'
OLD = '8d3bd3e04f3da5848e79e8a7f78bd5fdcf8b44515c67a4fe2a9e20418774dca3'
NEW = '0d879be94ca25ae2a9b092fdcf1551000a3d0c07eec9c7346b2852701104eed2'
FOUR = ['trg31_counts','trg31_egress','trg31_ingress','trg31_lease']
SIX = sorted(FOUR+['trg31_egress_prog','trg31_ingress_prog'])


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(items):
    result = dict(items)
    require(len(items)==len(result),'duplicate key')
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def check(a, b, retry, inv):
    require(a['run']==b['run']==inv['run']==retry['scope']==RUN and
            retry['attempt']==b['retry']=='trg32-pilot-c-05' and
            retry['retry_of']==a['retry']=='trg32-pilot-c-04' and
            retry['journal_uid']==inv['journal_uid'] and
            a['retry_sha256']==retry['prior_retry_sha256'] and
            a['pod']==retry['prior_pod'] and
            re.fullmatch(UID, a['boot']) and a['boot']==b['boot']==inv['boots'][0] and
            a['image']==b['image'] and a['image'].endswith('@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824'),
            'lineage')
    identities = [x[k] for x in (a,b) for k in ('pod','audit_uid')]+[x['hold']['uid'] for x in (a,b)]
    require(len(set(identities))==6 and all(re.fullmatch(UID,x) for x in identities),'uid reuse')
    require(a['purpose']=='read-only-inventory-after-sync-failure' and
            b['purpose']=='after-native-retirement-refused','wrong case')
    for row, version, src, entries in [(a,1,OLD,FOUR),(b,2,NEW,SIX)]:
        p = row['probe']
        require(row['retirement']=='not-certified' and row['probe_sha256']==src and
                row['hold']['read_only_cgroup_spec'] is True and row['hold']['host_path_bound_to_target'] is True and
                p['version']=='trg32-readonly-inventory-v'+str(version) and
                p['boot_verified'] is True and p['retained_inventory_verified'] is True and
                p['first']==p['second'] and p['start_ns']<p['end_ns'] and
                p['empty_verified'] is p['programs_verified'] is p['pins_removed'] is False and
                p['links_detached']==p['cgroup_removed']=='unknown','evidence status')
        root=p['first']
        folder=root['pins']['trg32']
        leaf=folder['pod']
        require(all(obj['ro'] is obj['secure'] is True for obj in root.values()) and
                root['pins']['fs']=='bpf' and root['pins']['count']==root['state']['count']==1 and
                root['state']['durable_candidate'] is True and root['gates']['count']==version-1 and
                folder['secure'] is leaf['secure'] is True and folder['pod_uid']==row['pod'] and
                folder['count']==version and leaf['entries']==entries and leaf['count']==len(entries) and
                re.fullmatch(SHA,leaf['inventory_sha256']),'inventory')
    x,y=[d['probe']['first'] for d in (a,b)]
    u,v=x['pins']['trg32'],y['pins']['trg32']
    require(u['pod']['inventory_sha256']==retry['prior_inventory_hash'] and
            v['prior_uid']==a['pod'] and v['prior_unopened'] is True and
            y['gates']['gate_uid']==b['pod'] and y['gates']['marker_verified'] is True and
            a['probe']['end_ns']<b['probe']['start_ns'],'sequence')
    for old,new in [(x[k],y[k]) for k in ('gates','pins','state')]+[(u,v)]:
        require(all(old[k]==new[k] for k in ('device','inode','uid','mode','secure')),'root changed')
    require(u['pod']['inode']!=v['pod']['inode'],'aliased pin directory')
    return u['pod'],v['pod']


def source():
    """Adapt only the pin inventory. Host volume paths and privileges do not change."""
    old=(HERE.parent/'inspect04'/'inspect_pins.py').read_bytes().replace(b'\r\n',b'\n')
    require(digest(old)==OLD,'probe source mismatch')
    code=old.decode().split('def retained(')[0]
    code=code.replace('C04 only.', 'C04 and C05 metadata only.')
    code=code.replace('if children != [pod]', 'if children != sorted([prior, target])')
    code=code.replace('if entries!=NAMES', 'if entries!=(NAMES if pod==prior else '+repr(SIX)+')')
    code=code.replace('            if kind==\'state\':', '''            if kind=='gates':
                if names!=[target]:raise ValueError('gate uid')
                f=os.stat(target,dir_fd=fd,follow_symlinks=False)
                info['gate_uid']=target
                info['marker_verified']=bool(stat.S_ISREG(f.st_mode) and f.st_uid==0
                    and stat.S_IMODE(f.st_mode)==0o444 and f.st_nlink==1 and f.st_size==len(target)+1)
            if kind=='state':''')
    # After validating the exact four or six names, hash all of them.
    require(code.count("for name in NAMES:")==1,'pin enumeration')
    code=code.replace("for name in NAMES:", "for name in entries:")
    code+='''prior, target = os.environ['PRIOR_UID'], os.environ['TARGET_UID']
if not re.fullmatch(UID,prior) or not re.fullmatch(UID,target) or target==prior:
    raise ValueError('identity')
def sample():
    with open('/proc/sys/kernel/random/boot_id',encoding='ascii') as f:
        if f.read().strip()!=os.environ['EXPECTED_BOOT']:
            raise ValueError('boot')
    return [inspect(mounts(),uid) for uid in (prior,target)]
r=dict(version='metadata-pair-v1',boot=os.environ['EXPECTED_BOOT'],start=time.monotonic_ns())
r['first']=sample()
time.sleep(1)
r['second']=sample()
r['end']=time.monotonic_ns()
print(json.dumps(r,separators=(',',':')))
'''
    compile(code,'observer','exec')
    return code


def match(a,b,report):
    require(report['version']=='metadata-pair-v1' and report['boot']==b['boot'] and
            report['end']-report['start']>=10**9 and report['first']==report['second'] and
            len(report['first'])==2,'sample unstable')
    for row,received in zip((a,b),report['first']):
        expected=decode(json.dumps(b['probe']['first']))
        f=expected['pins']['trg32']
        del f['prior_uid'],f['prior_unopened']
        f['pod_uid']=row['pod']
        f['pod']=row['probe']['first']['pins']['trg32']['pod']
        require(received==expected,'pin metadata mismatch')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('c04',type=Path)
    parser.add_argument('c05',type=Path)
    parser.add_argument('--expected05',required=True,help='verified inventory05.json SHA-256 from the two copies')
    group=parser.add_mutually_exclusive_group()
    group.add_argument('--observer', action='store_true')
    group.add_argument('--observed',type=Path)
    opt=parser.parse_args()
    x=(opt.c04/'log-failure'/'inventory04.json').read_bytes()
    y=(opt.c05/'reassembled'/'close-c05'/'inventory05.json').read_bytes()
    raw=(opt.c05/'retry.json').read_bytes()
    a,b,retry=map(decode,(x,y,raw))
    require(digest(y)==opt.expected05 and digest(raw)==b['retry_sha256'] and digest(x)==retry['inventory_sha256'],'digest')
    inv=(opt.c05/'inventory.json').read_bytes()
    require(decode(inv)==decode((opt.c04/'inventory.json').read_bytes()),'changed environment')
    check(a,b,retry,decode(inv))
    if opt.observer:
        print(source(),end='')
        return
    if opt.observed:
        match(a,b,decode(opt.observed.read_bytes()))
    print(json.dumps(dict(archived_lineage=True,metadata_rechecked=bool(opt.observed),links_detached='unknown',
                          cgroup_removed='unknown',programs_verified=False,retirement='not-certified')))


if __name__=='__main__':
    main()
