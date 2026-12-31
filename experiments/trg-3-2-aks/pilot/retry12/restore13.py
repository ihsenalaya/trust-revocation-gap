"""Only after a verified withdrawal, prepare the same signed end record as the B control."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import build13 as b

if __name__=='__main__':
    src=b.LIVE/'restore.py'
    m=b.old.mod(src,b.pin(src,'6868d968ac81b46e519fdd794fc8b6af42f2b0b1fa6f10a1a95cb5c3061865d0').decode())
    m.l=b
    m.prepare(Path(sys.argv[1]))
