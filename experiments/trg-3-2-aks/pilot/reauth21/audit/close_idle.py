"""C21/C22 only. Require every earlier scope vacant."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis21
basis21.invoke("close_idle.py",basis21.adapted("close_idle.py"),globals())
