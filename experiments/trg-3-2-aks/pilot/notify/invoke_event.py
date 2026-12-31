"""Pin the private H05 edition and disambiguate its two modules named relay."""
import argparse
from pathlib import Path
import runpy
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import review_event
TOOLS={'render':'render.py','combined':'combined/build.py',
       'replay':'replay.py','review':'combined/review_combined.py'}

if __name__=='__main__':
    cli=argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('--root',required=True,type=Path,help='private directory with notify.lock.json')
    cli.add_argument('action',choices=TOOLS)
    cli.add_argument('arguments',nargs=argparse.REMAINDER)
    opt=cli.parse_args()
    base=opt.root.resolve()
    review_event.bind(base)
    script=base/'edition/pilot/contribution'/TOOLS[opt.action]
    sys.argv=[str(script),*opt.arguments]
    runpy.run_path(str(script),run_name='__main__')
