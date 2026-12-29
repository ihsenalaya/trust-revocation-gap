"""Reprise unique d’un incident technique après admission de session et avant la tranche native."""
import sys,os,time,hashlib,json,subprocess
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from src import lab,runner,p2_replay,gate24
def require(v,why):
    if not v:raise ValueError(why)
def digest(f):
    with f.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def main():
    init=int(sys.argv[1])
    limit=43200-(int(time.time())-init)
    require(480<limit<=43200,'time')
    root=lab.ROOT;path=Path(__file__).resolve().parents[1]
    lease=lab.activate()
    lab.verify_inputs()
    gate24.admitted()
    journal='77a9c94f7e929480d31e2d7628a308609c210683c1b926ac2ad930f619e3b5ae'
    receipt=json.loads((path/'checks/incident-27.json').read_bytes())
    require(path.parent/'private/acquisition'/lab.C/'continuation'==root==Path.cwd() and
       digest(root/'protocol.yaml')==receipt['protocol']=='a64ff735b0e19d05f5fb336a542ac5acad5503c2163419f211b333e0ff6fab01','contract')
    saved=path.parent/'private/incident-27'
    require(digest(saved/'SHA256SUMS')==receipt['manifest']=='488925e1700cb453a2bada07ddb58bed210b8c757a1b5e0704635f0b1eff8892','review')
    subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],check=True,cwd=saved)
    require(journal==receipt['journal']==digest(lab.J)==digest(saved/'logs/attempts.jsonl') and
       receipt['qualified_for_technical_retry'] and not receipt['private_result'],'journal or receipt')
    for line in (saved/'SHA256SUMS').read_text().splitlines():
        h,k=line.split('  ',1)
        if k.startswith(('pilots/','raw/','logs/pilot-','logs/main-')):
            require(digest(root/k)==h,'earlier evidence changed')
    reg=runner.journal();done,pending=runner.validate(reg)
    start,owned,end,clean,error=reg[-5:]
    require(not pending and len(done)==28 and [o['tag']for o in reg[-5:]]==['start','owned','end','clean','incident']and
       owned['uid']==clean['uid'] and start['stage']=='main'and start['trial']=='p2-plan-27' and end['status']=='invalid' and
       end['error']==error['error']=='JSONDecodeError'and hashlib.sha256(start['attempt'].encode()).hexdigest()==receipt['attempt_sha256'],'incident')
    plan=json.loads((root/'protocol.yaml').read_bytes())['p2']
    require(plan[26]==start['plan'] and list(done)==[('pilot',plan[i]['id']) for i in [0,3]]+[('main',t['id']) for t in plan[:26]],'order')
    p2_replay.require_admission('main',plan[26])
    runner.launch('main',[plan[26]],43200-(int(time.time())-init))
    tail=runner.journal()[-5:]
    require(tail[0]['retry_of']==start['attempt'] and tail[4]['tag']=='replayed' and tail[2]['status'] in runner.TERMINAL,'technical retry not closed')
if __name__=='__main__':main()
