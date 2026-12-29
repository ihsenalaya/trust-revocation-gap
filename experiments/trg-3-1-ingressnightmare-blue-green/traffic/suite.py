"""Une exécution par condition dans l'ordre annoncé. Ne relance jamais une condition."""
import os
import subprocess
import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import spec as s

ORDER=('blue','green','fault','switch')
def main(root):
    root.mkdir(mode=0o700)
    private=root/'private'
    raw=root/'logs'
    derived=root/'results'
    raw.mkdir()
    derived.mkdir()
    def task(name,*args):
        return subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).with_name(name+'.py')),*map(str,args)],
                              stdin=subprocess.DEVNULL,check=False).returncode
    if task('bench','prepare',private):return 3
    total=0
    with (root/'sequence.jsonl').open('xb')as log:
        def record(**data):
            data.update(mono_ns=time.monotonic_ns(),scope=s.LOCAL)
            log.write(s.packed(data)+b'\n')
            log.flush()
            os.fsync(log.fileno())
        for mode in ORDER:
            print(mode,flush=True)
            record(mode=mode,event='start')
            here=raw/mode
            status=task('bench','run',private,here,mode)
            seal=s.sha((here/'pins.json').read_bytes())if (here/'pins.json').is_file()else None
            record(mode=mode,event='end',status=status,seal=seal)
            replay=task('verify',here,derived/mode,'--seal',seal or'missing')
            record(mode=mode,event='replay',status=replay)
            total=max(total,status,replay)
            if status:break
    return total

if __name__=='__main__':
    os.umask(0o077)
    sys.exit(main(Path(sys.argv[1])))

