"""C18 restores the six previous templates after a verified withdrawal."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis18
basis18.invoke("restore.py",basis18.adapted("restore.py"),globals())