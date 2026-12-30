"""Historic P5 instruments. Azure build only."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from fetch import fetch,write

PREFIX = "experiments/controle-trg-20261228t1721z-5862ed5/lecture/v2.1/trg-kind-20261228t1329z-3b4e2d1/continuation/src/"
PINS = {
    "src/p5_live.py": "b6d4113a2a79213dd526162065713bf8b0bc91ec08603c784976a52c1d66a862",
    "src/p5_source.py": "474432c6d29b958d8bb11c595c9bf76568f5d766be97d11574238b770e0a5ef9",
    "src/p5_accounting.py": "de82f7cf4caaf32fa43a361f2bcba9055c247fc35c111623962e6686e0542789",
    "src/p5.py": "4f137ec634156563f6aca675d302735709318cbbedca0b3023159246b0abca2e",
    "work/scripts/phase10/evidence_source.py": "b9afc7df4540c9e06fd6031045ae924a9547689885bdbfb77aa20b0b50374bd0",
}
if __name__=="__main__":
    for dest,pin in PINS.items():
        name=PREFIX+Path(dest).name if dest.startswith("src/") else dest[5:]
        write("/p5/"+dest,fetch((name,pin))[1])
        print(pin,dest)
