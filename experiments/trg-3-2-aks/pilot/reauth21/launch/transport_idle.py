from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pins
exec(compile(pins.change(pins.read("launch/transport_idle.py"),"b'(16, 17)'","b'(21, 22)'"),'C21-22/transport','exec'),globals())
