"""Pilotage du banc local. Aucun appel Kubernetes, aucune route externe."""
import os
import secrets
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import spec as s

def prepare(root):
    root.mkdir(mode=0o700)
    # Certificat local éphémère. Le secret reste dans ce seul répertoire privé.
    os.umask(0o077)
    subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
      '-sha256','-nodes','-days','2','-subj','/CN='+s.HOST,
      '-addext','subjectAltName=DNS:'+s.HOST,'-addext','basicConstraints=critical,CA:FALSE',
      '-addext','extendedKeyUsage=serverAuth','-addext','keyUsage=critical,digitalSignature',
      '-keyout',str(root/'tls.key'),'-out',str(root/'tls.crt')],check=True,
      stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
    with (root/'ingress-ca.crt').open('xb')as f:f.write((root/'tls.crt').read_bytes())
    s.ssl_server(root)
    s.ssl_client(root)

def command(root,run,seq,action):
    s.run_id(run)
    s.check(type(seq)is int and 1<=seq<=3 and s.COMMANDS[seq-1][0]==action,'order')
    s.publish(root/'commands'/('%06d.json'%seq),dict(run=run,seq=seq,action=action))

def run(tls,out,mode,external):
    s.check(mode in s.MODES and(not external or mode=='switch'),'mode')
    s.check(shutil.disk_usage(out.parent).free>=64*1024**2,'space')
    out.mkdir(mode=0o700)
    (out/'commands').mkdir()
    (out/'acks').mkdir()
    run='local-'+secrets.token_hex(8)
    start=time.monotonic_ns()+4*s.NS
    spec=dict(scope=s.LOCAL,mode=mode,run=run,start_ns=start,duration_s=s.seconds(mode),external=external)
    s.write(out/'plan.json',spec)
    j=s.Journal('bench',run,s.LOCAL,out/'bench.jsonl')
    procs={}
    cmd=[sys.executable,'-I','-B','-S']
    code=0
    try:
        for role in s.PORTS:
            with (out/(role+'.stderr')).open('xb')as errors:
                procs[role]=subprocess.Popen(cmd+[str(Path(__file__).with_name('serve.py')),'local',role,str(out),str(tls)],
                            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=errors)
        while not all((out/('ready-'+k)).exists()for k in s.PORTS):
            s.check(time.monotonic_ns()<start-s.NS and all(t.poll()is None for t in procs.values()),'startup')
            time.sleep(.025)
        with (out/'generator.stderr').open('xb')as errors:
            g=subprocess.Popen(cmd+[str(Path(__file__).with_name('generator.py')),str(out),str(tls)],
                               stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=errors)
        procs['generator']=g
        j.event('ready')
        if not external and mode=='switch':
            for i,(action,due)in enumerate(s.COMMANDS,1):
                s.wait_until(start+due*s.NS)
                s.check(all(t.poll()is None for t in procs.values()),'process_ended')
                j.event('intent',seq=i,action=action)
                command(out,run,i,action)
        budget=(start+s.seconds(mode)*s.NS-time.monotonic_ns())/s.NS+5
        s.check(g.wait(timeout=budget)==0,'generator')
    except BaseException as exc:
        j.event('error',cause=s.cause(exc))
        code=3
    finally:
        s.write(out/'stop',dict(run=run))
        for role,t in procs.items():
            try:rc=t.wait(timeout=3)
            except subprocess.TimeoutExpired:
                t.terminate()
                try:rc=t.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    t.kill()
                    rc=t.wait()
            j.event('exit',name=role,code=rc)
            if rc:code=3
        j.close()
        files={}
        for path in sorted(out.rglob('*')):
            if path.is_file()and not path.is_symlink():files[path.relative_to(out).as_posix()]=s.sha(path.read_bytes())
        s.write(out/'pins.json',files)
        print('pins_sha256',s.sha((out/'pins.json').read_bytes()),flush=True)
    return code

if __name__=='__main__':
    os.umask(0o077)
    action=sys.argv[1]
    if action=='prepare'and len(sys.argv)==3:
        prepare(Path(sys.argv[2]))
    elif action=='command'and len(sys.argv)==6:
        command(Path(sys.argv[2]),sys.argv[3],int(sys.argv[4]),sys.argv[5])
    elif action in ('run','external')and len(sys.argv)==5:
        sys.exit(run(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4],action=='external'))
    else:
        sys.exit(3)

