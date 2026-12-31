"""C18 closure only. Require vacant predecessors C02, C09, C14 through C17."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis18
basis18.invoke("close_idle.py",basis18.adapted("close_idle.py"),globals())