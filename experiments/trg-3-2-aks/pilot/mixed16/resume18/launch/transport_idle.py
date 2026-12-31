"""Preserve transport checks, accepting only C18."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pins18 as pins
text=pins.change(pins.read('launch/transport_idle.py'),'parents[2]','parents[3]')
text=pins.change(text,"b'(16, 17)'","b'(18,)'")
text=pins.change(text,'exec(compile(body.replace(','''exec(compile(body.replace(b'parents[2]',b'parents[3]').replace(''')
exec(compile(text,'C18/transport','exec'),globals())
