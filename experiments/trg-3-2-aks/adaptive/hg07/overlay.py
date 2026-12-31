"""Adaptive88G. Fixed conservative per-slot rates for the 120/min workload only."""
from pathlib import Path
src=Path('internal/fleet')
def change(name,a,b):
    f=src/name
    t=f.read_bytes().decode()
    if t.count(a)!=1: raise ValueError('parent mismatch '+a)
    f.write_bytes(t.replace(a,b).encode())
change('limits.go','4550, 4510','5000, 4810')
change('limits.go','6840, 6700','6050, 6010')
# Compare the new periods to E rather than D. All other tests remain in force.
change('advance_test.go','TestAdaptive88EPeriods','TestAdaptive88GPeriods')
change('advance_test.go','{4550, 6750, 8750}, [3]int{4550, 6840, 8610}, [3]int{4510, 6700, 8600}',
       '{4550, 6840, 8610}, [3]int{5000, 6050, 8610}, [3]int{4810, 6010, 8600}')
