"""Projection des fenêtres de diagnostic. Les PID, arguments, pointeurs et horloges de démarrage restent privés."""
import hashlib,sys,csv,json,re,collections
from pathlib import Path
def check(ok):
    if not ok:raise ValueError("Source diagnostique incohérente")
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def load(p):return json.loads(p.read_bytes())
def export(src,out,expected):
    check(not out.exists() and (src/'retire').read_text().strip()=='cleared')
    rows=[list(map(int,x))for x in list(csv.reader((src/'trace.csv').open()))[1:]]
    check(len(rows)==expected)
    out.mkdir()
    t0,u0,b0,p0,c0,r0,boot0=rows[0]
    with (out/'lectures.csv').open('x')as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(('index','mono_before_ns','utc_ns','mono_after_ns','phc_ns','mono_phc_after_ns','raw_ns','boot_ns'))
        for i,(a,u,b,p,c,r,boot)in enumerate(rows):
            check(a<=b<=c and p>0)
            w.writerow([i,a-t0,u,b-t0,p,c-t0,r-r0,boot-boot0])
    data=(src/'events').read_text()
    n,total=map(int,re.search(r'entries-in-buffer/entries-written: (\d+)/(\d+)',data).groups())
    lines=[x for x in data.splitlines() if x.strip() and not x.startswith('#')]
    check(n==total==len(lines))
    ids={}
    with (out/'appels.csv').open('x')as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(['mono_ns','task','thread','event','mode','result'])
        for line in lines:
            m=re.fullmatch(r'\s*(.*?)-(\d+)\s+\[\d+\]\s+\S+\s+(\d+)\.(\d+): (.*)',line)
            check(m)
            task,pid,a,b,body=m.groups()
            t=int(a)*10**9+int(b.ljust(9,'0'))-t0
            name=re.split(r'[ :(]',body)[0]
            who=task if task in ('chronyd','systemd-timesyn','initd') else 'other'
            mode=result=''
            if name=='modes':
                mode=int(re.search(r'modes=(0x[0-9a-f]+)',body)[1],16)
            if name.startswith('sys_'):
                if ' -> 'in body:
                    name+='_exit'
                    result=int(body.split(' -> ')[-1],0)
                else:name+='_enter'
            if name=='timesync_onchannelcallback':who='hyperv'
            check(name in ('do_settimeofday64','hv_set_host_time','timekeeping_inject_offset','timesync_onchannelcallback','do_adjtimex','modes','timekeeping_inject_sleeptime64') or re.fullmatch('sys_(clock_adjtime|adjtimex|clock_settime|settimeofday)_(enter|exit)',name))
            w.writerow([t,who,ids.setdefault((who,pid),len(ids)+1),name,mode,result])
    def state(file):
        d=load(src/file)
        return dict(source=d['source'],implicit=d['hyperv_timesync_implicit'],sync=d['sync'],cpu=d['cpu'],
                    load=d['loadavg'],journal=d['journal'],available_kib=d['available_KiB'])
    meta=dict(rows=expected,events=n,before=state('before.json'),after=state('after.json'),removed=True,
              private={k:digest(src/k) for k in ('events','trace.csv','retire','before.json','after.json')},
              public={k:digest(out/k) for k in ('lectures.csv','appels.csv')})
    with (out/'recu.json').open('x')as f:json.dump(meta,f,indent=2,sort_keys=True)
if __name__=='__main__':export(Path(sys.argv[1]),Path(sys.argv[2]),int(sys.argv[3]))
