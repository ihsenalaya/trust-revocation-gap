"""One extra read on the collector's monotonic clock. The final snapshot stays."""
from pathlib import Path
import hashlib

BASE = "fda1bab49923ead831f6ca79da07ee19ea16b2621992676ec45645d5ab5bd577"
OPERATOR = "312c5427903c5733e4c2fb5e5dca2b21068f1da258717305ac69489c45bbba80"


def instrument(text):
    before = """            end=None
            next_owner=next_metrics=0
            while True:
                due=now()"""
    after = """            end=None
            next_owner=next_metrics=0
            deadline_read=now()+58*S+S//2
            while True:
                due=now()
                if deadline_read and due>=deadline_read:
                    lease.snapshot(self,"deadline32")
                    deadline_read=None"""
    if text.count(before)!=1 or "deadline32" in text or text.count("self.snapshot()")!=1 or text.index("self.snapshot()")<text.index(before):
        raise ValueError("unexpected sampling loop")
    out=text.replace(before,after)
    compile(out, "wave.py", "exec")
    return out


if __name__=="__main__":
    path=Path("/p5/wave.py")
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=BASE or hashlib.sha256(Path("/trg-p3").read_bytes()).hexdigest()!=OPERATOR:
        raise ValueError("unexpected parent")
    path.write_text(instrument(raw.decode()))
    print("TRG32_WAVE_PIN",hashlib.sha256(path.read_bytes()).hexdigest(),OPERATOR)
