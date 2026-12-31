"""C19/C20 only. Require every earlier scope vacant."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis19
basis19.invoke("close_idle.py",basis19.adapted("close_idle.py"),globals())
