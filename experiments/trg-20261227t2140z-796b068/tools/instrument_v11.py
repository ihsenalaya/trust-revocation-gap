"""One-time, auditable measurement amendment. Applies to a quiescent v1.0 session only."""
import sys,json,hashlib,difflib
from pathlib import Path
C=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(C))
from src import lab
from src.lab import ok
initial='1e2da9ff8bfb803388e8a11055b2a68ebee89d2959298f4f29e5233265fddfb3'
def sha(data):return hashlib.sha256(data).hexdigest()
def save(f,data):
    p=C/f
    ok(p.resolve()==p and p.is_relative_to(C),'path')
    with p.open('xb') as file:file.write(data)
def run():
    lease=lab.activate()
    lab.preflight()
    lab.verify_inputs()
    events=list(map(json.loads,lab.J.read_text().splitlines()))
    ok(events[-1]['tag']=='clean','cleanup')
    attempts=[r for r in events if r['tag']=='start' and r['stage']=='main']
    ok(all(x['protocol']==initial for x in attempts),'version')
    prev=C/'protocol.yaml'
    old=prev.read_bytes()
    ok(sha(old)==initial,'original SHA')
    plan=json.loads(old)
    src=C/'src/p3.py'
    raw=src.read_bytes()
    changes=[(b'"--request-timeout=8s",',b'("--request-timeout=20s" if self.size==80 else "--request-timeout=8s"),'),(b'cp=subprocess.run(cmd,capture_output=True,timeout=11)',b'cp=subprocess.run(cmd,capture_output=True,timeout=(23 if self.size==80 else 11))')]
    correction=raw
    for a,b in changes:
        ok(correction.count(a)==1,'ambiguous patch')
        correction=correction.replace(a,b)
    compile(correction,'src/p3.py','exec')
    patch=''.join(difflib.unified_diff(raw.decode().splitlines(True),correction.decode().splitlines(True),fromfile='a/src/p3.py',tofile='b/src/p3.py'))
    save('inventory/protocol-v1.0.yaml',old)
    save('diff/p3-v1.0.py.txt',raw)
    save('diff/p3-stats.patch',patch.encode())
    save('inventory/main-v1.0.json',json.dumps([r['attempt'] for r in attempts],indent=1).encode())
    plan.update(version='1.1-kind',amendment=dict(previous_sha256=initial,effective_utc=lab.stamp()['utc'],
        main_attempts_before=len(attempts),registry_sha256=sha((C/'inventory/main-v1.0.json').read_bytes()),
        reason='Deux tentatives successives de p3-04-80-4 invalidées après trois expirations des statistiques CPU et mémoire du kubelet. Cinq tentatives de 80 affectées au total.',
        change='P3, taille 80 exclusivement. Lecture indépendante CPU et mémoire du kubelet, délai kubectl 8 → 20 s et coupe-circuit du sous-processus 11 → 23 s. Même nombre de reprises et même intervalle demandé entre lectures sans chevauchement.',
        analysis='Séparer les périodes pour la disponibilité des statistiques et les latences à 80. Première tentative inchangée pour les taux, conserver les relances séparément. Ni ordre, ni critères, ni horizon des observations, ni code TRG modifiés.'))
    plan['inputs']['src/p3.py']=sha(correction)
    doc=(json.dumps(plan,ensure_ascii=False,indent=2)+'\n').encode()
    src.write_bytes(correction)
    prev.write_bytes(doc)
    (C/'inventory/protocol.sha256').write_text(sha(doc)+'\n')
    lab.verify_inputs()
    print(len(attempts),sha(doc))
if __name__=='__main__':run()
