"""Rebuild Fresh-3 changing only its accepted run ID to 04."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import pinned as p

def assemble(dst):
    for name in p.PIN:p.text(name)
    p.C.assemble(dst)
    leaf=dst/'leaf.go'
    data=p.one(leaf.read_text(),'^trg32-fresh-[au]-03$','^trg32-fresh-[au]-04$')
    leaf.write_bytes(data.encode())
    print('fresh-4',p.C.module('context.py').seal(dst))

if __name__=='__main__':assemble(Path(sys.argv[1]))
