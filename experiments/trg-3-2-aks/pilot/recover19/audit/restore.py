"""C19/C20 restore the six previous templates after a verified withdrawal."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis19
basis19.invoke("restore.py",basis19.adapted("restore.py"),globals())
