"""Independent offline extraction from historical public data. Never touches manuscript or recomputes old manifest."""
from pathlib import Path
import os,json,statistics as st,hashlib,collections,csv,datetime as dt,base64,random,sys,math
from cryptography import x509
R=Path(__file__).resolve().parents[1]
def write(path,rows):
    fields=list(dict.fromkeys(k for row in rows for k in row))
    with path.open('x') as out:
        w=csv.DictWriter(out,fields);w.writeheader();w.writerows(rows)
def read(path):
    with path.open()as f:return list(csv.DictReader(f))
def parse(s):
    if not s:return None
    d=dt.datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
def pem(obj):
    if isinstance(obj,dict):obj=obj.values()
    if isinstance(obj,str):
        try:v=base64.b64decode(obj,validate=True)
        except Exception:return
        if b'-----BEGIN CERTIFICATE-----' in v:yield v
    elif isinstance(obj,(list,type({}.values()))):
        for v in obj:yield from pem(v)
def collect():
    repo=Path(os.environ['REPO'])
    raw=repo/'data/raw'
    def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
    d=R/'history';d.mkdir(exist_ok=True)
    m=json.loads((repo/'results/MANIFEST.json').read_text())
    manifest=[]
    for row in m['entries']:
        f=repo/row['path']
        assert f.is_relative_to(repo) and f.resolve()==f
        manifest.append(dict(path=row['path'],expected=row['sha256'],actual=sha(f) if f.is_file()else None))
    write(d/'manifest.csv',manifest)
    sample=json.loads((raw/'vuln_timestamp_sample.json').read_text())['sample']
    assert len(sample)==len(set(sample))==300
    rows=[]
    for cve in sample:
        item=dict(cve=cve)
        for k in ['osv','nvd','ghsa']:
            path=raw/k/(cve+'.json')
            matches=[p for p in (path,path.with_suffix('.notfound.json'),path.with_suffix('.error.json')) if p.exists()]
            assert len(matches)==1,(k,cve,'ambiguous lookup records')
            path=matches[0]
            j=json.loads(path.read_text())
            if k=='osv':value=j.get('published')
            if k=='nvd':value=(j.get('vulnerabilities') or [{}])[0].get('cve',{}).get('published')
            if k=='ghsa':value=(j.get('advisories')or [{}])[0].get('published_at')
            item[k]=value
            item[k+'_state']='ok' if value else 'error' if j.get('error') else 'absent' if path.name.endswith('.notfound.json') else 'no_publication'
            item[k+'_sha256']=sha(path) if path.exists() else ''
        rows.append(item)
    write(d/'timestamps.csv',rows)
    summary=json.loads((raw/'rekor/fulcio_rekor_samples.json').read_text())
    idx={x['log_index']for x in summary['entries']}
    out=[]
    for path in sorted((raw/'rekor/entries').glob('*.json')):
        if not path.stem.isdigit():continue
        for key,x in json.loads(path.read_text()).items():
            certs=list(pem(json.loads(base64.b64decode(x['body']))))
            assert int(path.stem)==x['logIndex']
            if not certs:out.append(dict(index=path.stem,sha256=sha(path),cert_not_before='',integrated_time=x['integratedTime']))
            for v in certs:
                cert=x509.load_pem_x509_certificate(v)
                out.append(dict(index=path.stem,sha256=sha(path),cert_not_before=cert.not_valid_before_utc.isoformat(),integrated_time=x['integratedTime']))
    compare=collections.Counter((x['log_index'],x['integrated_time'],parse(x['cert_not_before']))for x in summary['entries'])
    assert compare==collections.Counter((int(x['index']),x['integrated_time'],parse(x['cert_not_before']))for x in out if x['cert_not_before'])
    write(d/'rekor.csv',out)
    path=repo/'results/phase10/e2e_trials_trg-v4-final.jsonl'
    write(d/'e1.csv',[{k:x[k] for k in ['rep','run_id','status','t0','t_pub','t_available','t_state','t_external_poll_observed_revoked','t_first_no_revoked_digest_running','t_no_revoked_digest_running']} for x in map(json.loads,path.read_text().splitlines())])
    seen=[]
    for path in sorted((repo/'results').rglob('*trg-v*-*.jsonl')):
        with path.open()as f:
            for x in map(json.loads,f):
                if x.get('campaign_id') in ('trg-v4-final','trg-v5-termination'):
                    seen.append(dict(campaign=x['campaign_id'],file=str(path.relative_to(repo)),run=x.get('run_id'),exp=x.get('experiment_id')))
    write(d/'campaigns.csv',seen)
def desc(xs):
    if not xs:return dict(n=0)
    rng=random.Random(20261227)
    q=st.quantiles(xs,n=4,method='inclusive')
    draws=sorted(st.median(rng.choices(xs,k=len(xs))) for _ in range(5000))
    return dict(n=len(xs),median=st.median(xs),q1=q[0],q3=q[2],ci95=[draws[124],draws[4874]],negative=sum(x<0 for x in xs))
def analyze(dest):
    d=R/'history'
    m=read(d/'manifest.csv')
    rq=dict(manifest_entries=len(m),manifest_mismatch=[x['path']for x in m if x['expected']!=x['actual']])
    hist=read(d/'campaigns.csv');rq['historical_files']=collections.Counter(x['file']for x in hist)
    rq['historical_run_ids']={k:len({x['run']for x in hist if x['campaign']==k})for k in ('trg-v4-final','trg-v5-termination')}
    r=read(d/'rekor.csv')
    rq['rekor_indices']=len({x['index']for x in r})
    rq['without_cert']=sum(not x['cert_not_before'] for x in r)
    rq['rekor_s']=desc([int(x['integrated_time'])-parse(x['cert_not_before']).timestamp()for x in r if x['cert_not_before']])
    t=read(d/'timestamps.csv')
    rq['source_status']={k:collections.Counter(x[k+'_state'] for x in t)for k in ['osv','nvd','ghsa']}
    pairs=[]
    for x in t:
        y={'cve':x['cve'],'exclude_may_2022':x['ghsa'].startswith('2022-05')}
        for k in ['nvd','ghsa']:
            y[k]=(parse(x[k])-parse(x['osv'])).total_seconds()if x[k]and x['osv']else None
        pairs.append(y)
    write(dest/'rq1-pairs.csv',pairs)
    for k in ['nvd','ghsa']:
        rq[k+'_minus_osv_s']=desc([x[k]for x in pairs if x[k]is not None])
    rq['ghsa_no_may_s']=desc([x['ghsa']for x in pairs if x['ghsa']is not None and not x['exclude_may_2022']])
    rq['ghsa_may_only_s']=desc([x['ghsa']for x in pairs if x['ghsa']is not None and x['exclude_may_2022']])
    e1=[]
    for x in read(d/'e1.csv'):
        t0,mark,det,done=[parse(x[k])for k in ('t0','t_state','t_external_poll_observed_revoked','t_no_revoked_digest_running')]
        full=(done-t0).total_seconds()
        e1.append(dict(rep=x['rep'],run=x['run_id'],t0_to_api_s=full,marker_to_api_s=(done-mark).total_seconds(),marker_ratio_pct=100*(done-mark).total_seconds()/full,
             marker_minus_t0_s=(mark-t0).total_seconds(),post_write_lower_s=max(0,(done-det).total_seconds()),post_write_upper_s=full))
    write(dest/'rq2-e1.csv',e1)
    rq['e1']={k:desc([x[k]for x in e1])for k in ('t0_to_api_s','marker_ratio_pct','post_write_lower_s','post_write_upper_s')}
    rq['e1']['marker_outside']=[x for x in e1 if x['marker_ratio_pct']>100]
    with (dest/'historical.json').open('x')as f:json.dump(rq,f,indent=2,sort_keys=True)
    print('historical',rq['historical_run_ids'],rq['manifest_entries'],len(rq['manifest_mismatch']))
if __name__=='__main__':
    if '--extract'in sys.argv:collect()
    analyze(R/'derived')
