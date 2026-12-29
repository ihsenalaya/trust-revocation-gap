from pathlib import Path
import hashlib,json,os
from .p2 import require
def sha(f):
    require(f.resolve()==f,'linked receipt')
    return hashlib.sha256(f.read_bytes()).hexdigest()
def qualify(frozen):
    from . import lab
    pin=frozen['amendment']['instrumental_gate']
    path=lab.ROOT.parent/'plans/qualified-instrument.json'
    require(pin==sha(path),'unsealed calibration')
    d=json.loads(path.read_bytes())
    base=lab.ROOT.parent.parent.parent/'instrument'
    require(d['instrument']==sha(base/lab.C/'protocol.yaml') and
            d['journal']==sha(base/lab.C/'continuation/logs/attempts.jsonl') and d['qualified'] is True
            and d['observed']=='POLICY_BLOCK_OBSERVED' and d['recovery'] is True
            and d['negative_checks']>=10 and d['public_match'] is True and d['verdicts']==5 and d['eight_watches']==8 and d['active_verified'] is True,
            'instrumental control not qualified')
def admitted():
    from . import lab
    f=Path(os.environ['TRG_CLOCK_RECEIPT'])
    require(f.parent==lab.ROOT.parent/'tmp' and f.resolve()==f,'clock receipt root')
    d=json.loads(f.read_bytes())
    from tools.admission24 import measure
    require(d['protocol']==sha(lab.ROOT/'protocol.yaml') and d['accepted'] is True
         and d['clock']=='tsc' and d['stable'] and d['cadence']
         and measure(d['readings'])==d['span_ns']<=5_000_000,'missing admission')
    import time,fcntl
    lock=Path('/proc/self/fd/8')
    require(lock.resolve()==lab.ROOT/'tmp/session.lock' and
            Path('/proc/self/fd/9').resolve()==lab.D6/'continuation/tmp/lock','wrong session locks')
    for n in (8,9):fcntl.flock(n,fcntl.LOCK_EX|fcntl.LOCK_NB)
    require(0<=time.time_ns()-d['readings'][-1][0]<43200*10**9,'expired clock')
    require(any(hashlib.sha256(lab.J.read_bytes()[:i]).hexdigest()==d['journal'] for i in
            [int(os.environ['TRG_SESSION_BYTES'])]),'journal drift after admission')

