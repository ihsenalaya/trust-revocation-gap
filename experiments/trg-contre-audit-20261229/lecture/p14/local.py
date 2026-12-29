"""Test local optionnel. Écoute limitée au loopback éphémère, sans Docker ni cluster."""
import json,os,socket,subprocess,sys,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import probe

def exercise(binary,mode):
    uid='fedcba98-7654-4321-9abc-000000000001'
    p=subprocess.Popen([str(binary),str(mode),'drain','local'],stdout=subprocess.PIPE,env={'POD_UID':uid})
    observations=[]
    try:
        port=int(p.stdout.readline())
        with socket.create_connection(('127.0.0.1',port),timeout=2) as sock:
            for i in range(1,3 if mode==2 else 2):
                r=probe.ask(sock,uid,mode,'session-1',i)
                probe.need(r['ok'] and r['result']['ticks']>0,'failed probe')
                if mode==3:probe.need(r['result']['parent']==p.pid and r['result']['pid']!=p.pid,'missing child')
                else:probe.need(r['result']['pid']==p.pid,'wrong server')
                observations.append(r['result']['cpu_ns'])
            if mode==2:probe.need(len(observations)==2 and not r['close'],'lost keepalive')
        # Réponse d'un autre UID. Le résultat ne doit jamais être compté.
        with socket.create_connection(('127.0.0.1',port),timeout=2) as sock:
            wrong=probe.ask(sock,uid[:-1]+'2',mode,'session-2',1)
        probe.need(wrong['error']=='ValueError','foreign UID accepted')
        with socket.create_connection(('127.0.0.1',port),timeout=2) as sock:
            sock.sendall(b'GET /unexpected HTTP/1.1\r\nHost: lab\r\n\r\n')
            probe.need(not sock.recv(256),'unexpected path')
    finally:
        p.terminate()
        try:p.wait(timeout=2)
        except subprocess.TimeoutExpired:p.kill();p.wait();raise
        p.stdout.close()
    return dict(mode=mode,verified=len(observations),positive_cpu=sum(x>0 for x in observations),
                foreign_uid_rejected=True,unexpected_path_rejected=True)
def main(tmp):
    with tempfile.TemporaryDirectory(dir=tmp) as d:
        path=Path(d)/'app'
        subprocess.run(['cc','-Wall','-Wextra','-Werror','-O2','-static','-s','-Wl,--build-id=none',
                        str(HERE/'service.c'),'-o',str(path)],check=True,env=dict(os.environ,TMPDIR=d))
        import hashlib
        print(json.dumps(dict(context='local-loopback-only',source=hashlib.sha256((HERE/'service.c').read_bytes()).hexdigest(),
                 executable=hashlib.sha256(path.read_bytes()).hexdigest(),tests=[exercise(path,i) for i in (1,2,3)]),indent=2))
if __name__=='__main__':main(sys.argv[1])
