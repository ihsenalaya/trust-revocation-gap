"""Only G Medium 6050 -> 6025. No direct or indirect stimulus input."""
from fractions import Fraction
from pathlib import Path

def rate(periods):
    return sum(Fraction(240000, t) for t in periods)

def minimum():
    cap = rate((4550, 6840, 8610))
    gaps = (4810, 6010, 8600)
    for width, limit in ((60000, 120), (72000, 144)):
        if sum(4 * ((width + g - 1) // g) for g in gaps) != limit:
            raise ValueError("rolling budget")
    return next(t for t in range(gaps[1] + 1, 9000) if rate((5000, t, 8610)) <= cap)

def apply():
    if minimum() != 6025:
        raise ValueError("minimum")
    for file, old, new in (
        ("limits.go", "6050, 6010", "6025, 6010"),
        ("advance_test.go", "TestAdaptive88GPeriods", "TestAdaptive88HPeriods"),
        ("advance_test.go", "{5000, 6050, 8610}", "{5000, 6025, 8610}"),
    ):
        f = Path("internal/fleet") / file
        src = f.read_bytes().decode()
        if src.count(old) != 1:
            raise ValueError("G source drift")
        f.write_bytes(src.replace(old, new).encode())

if __name__ == "__main__":
    apply()
