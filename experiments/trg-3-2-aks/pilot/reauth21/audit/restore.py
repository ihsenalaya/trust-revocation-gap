"""C21/C22 restore the six previous templates after a verified withdrawal."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis21
basis21.invoke("restore.py",basis21.adapted("restore.py"),globals())
