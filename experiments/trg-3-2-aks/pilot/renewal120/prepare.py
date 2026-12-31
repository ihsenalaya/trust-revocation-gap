"""Private overlay. Refuses any altered activation source or prior successful launch."""
from pathlib import Path
import base64, hashlib, json, re, sys, tarfile
HERE=Path(__file__).resolve().parent
RUN='trg32-pilot-c-09'
START='c822a05f89a7e9da7a5d5c6fbed0c2f567eb021f2c54c7a222e4b26f1295db40'
ORIGIN='a0058d952728ef5aed6efece0eca931bb8f944c333b705ca02de102babd606d4'
sha=lambda b:hashlib.sha256(b).hexdigest()
def need(x,reason):
    if not x: raise ValueError(reason)
def pinned(p,h):
    b=p.read_bytes()
    need(sha(b)==h,p.name)
    return b.decode()
def incident(d):
    i=d/'log-start'
    body=(i/'capture.tar').read_bytes()
    need(sha(body)==ORIGIN,'earlier start receipt')
    with tarfile.open(i/'capture.tar','r:') as t:
        values={m.name.removeprefix('./'):t.extractfile(m).read() for m in t if m.isreg()}
    need(all((i/file).read_bytes()==v for file,v in values.items()),'unpacked receipt')
    j=lambda key:json.loads(values[key+'.json'])
    need(j('status')==dict(run=RUN,stage='source-grant',exit=3),'not a pre-acquisition failure')
    return dict(trial='renewal120-b01',incident=j('status'),incident_sha256=ORIGIN,
                **{k:j(k) for k in ('staged','source','webhook','guard')})
def resume(d):
    s=pinned(d/'start.sh',START).splitlines(keepends=True)
    take=lambda a,b:''.join(s[a-1:b])
    add=lambda name:(HERE/(name+'.sh')).read_text()
    out=(take(1,62)+'[[ $prior == validatingwebhookconfiguration.admissionregistration.k8s.io/trg31-guard ]]\n'
         +take(64,81)+' if [[ $space != trg31-system ]];then\n'+take(82,82)+' fi\n'+take(83,111)
         +add('check-unknown')+take(138,157)+take(170,203)
         +'RESUME_GUARD_UID=$(jq -er .guard.uid resume-input.json)\n'+take(207,248)+take(255,258)
         +add('before-grant')+take(259,len(s)))
    need(out.count('issue trusted')==1 and 'activate controller' not in out and 'activate source' not in out,'resume scope')
    return out
def variant(d):
    driver=pinned(d/'drive.sh','2f7bf6d0a6357f92f48e56b842470443bd94f40b39f6cea036edc42aab32d592')
    cap=pinned(d/'capture.sh','1ced381f1c7cf1acbf03fafdef93b4ba0f656d73e42963bb027ea52e80827ee0')
    return {'drive120.sh':driver.replace('duration_s:80','duration_s:192').replace('sleep_until 10\n','sleep_until 122\n').replace('timeout=110s','timeout=135s'),
            'capture120.sh':cap.replace('duration_s"]==80','duration_s"]==192').replace('1e-9+85','1e-9+197')}
def files(d):
    inputs=incident(d)
    extras={'resume.sh':resume(d),'resume-input.json':json.dumps(inputs,separators=(',',':'))+'\n',**variant(d)}
    ps=pinned(d.parent/'Steps09.ps1','b9c54ee7b05d1bdc6d84b69683ecc249320de0e45cbe4eb02f6a06b7cc60b692')
    ps=ps.replace('Trg09','Trg120').replace("'log-start'","'log-resume'").replace("'log-drive'","'log-drive120'")
    ps=ps.replace("'bash start.sh'","'bash resume.sh'\n        $extra+=@((Join-Path $d 'resume.sh'),(Join-Path $d 'resume-input.json'))")
    for k in ['drive','capture']:
        ps=ps.replace(k+'.sh',k+'120.sh')
    chk='\n'.join("    if ((Get-FileHash -LiteralPath (Join-Path $d '"+n+"') -Algorithm SHA256).Hash -ne '"+sha(v.encode())+"') {throw 'Renewal120 changed input'}" for n,v in extras.items())
    ps=ps.replace('    $assertion | &',chk+'\n    $assertion | &')
    return {**extras,'Steps120.ps1':ps}
if __name__=='__main__':
    d=Path(sys.argv[1]).resolve()
    need(d.name==RUN+'-run','private scope')
    out=files(d)
    if sys.argv[2:]==['--write']:
        need(not any((d/k).exists() for k in (*out,'log-resume','log-drive120','parts','reassembled')),'already attempted')
        for k,v in out.items():
            with (d/k).open('xb') as f:f.write(v.encode())
    else:
        need(len(sys.argv)==2,'options')
    for k,v in out.items():print(sha(v.encode()),k)
