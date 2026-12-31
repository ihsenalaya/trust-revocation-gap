"""Apply to a disposable sync21 build output. Do not edit the baseline."""
from pathlib import Path
import sys,shutil
D=Path(__file__).resolve().parent
sys.path.insert(0,str(D.parent))
from patch import one

def patch(where):
    f=where/'publication23.go'
    s=one(f.read_text(),'func (p *publication23) begin(root string) error {',
          '''func (p *publication23) begin(root string, renewal ...bool) error {
    var advisory *os.File
    if len(renewal)==1 && renewal[0] {advisory=p.live}''')
    f.write_text(one(s,'lock23(d) != nil','lockRenewal(d, advisory) != nil'))
    shutil.copy(D/'drain.go',where/'drain.go')
    f=where/('main.go' if (where/'main.go').exists() else 'writer.go')
    f.write_text(one(f.read_text(),'s.publication23.begin(permitDir)',
                     's.publication23.begin(permitDir, old.Grant != 0 && next.Generation > old.Generation)'))

if __name__=='__main__':
    root=Path(sys.argv[1])
    patch(root/'agent/agent32')
    patch(root/'driver')
    shutil.copy(D/'drain_test.go',root/'agent/agent32/drain_test.go')
    shutil.copy(D/'hold.py',root/'image/hold.py')
