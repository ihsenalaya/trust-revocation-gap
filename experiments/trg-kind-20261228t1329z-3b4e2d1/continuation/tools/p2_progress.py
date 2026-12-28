"""Offline verified readiness and per-slot counters. No writes or cluster access."""
import argparse
import json
from src.p2_replay import ROOT, progress, replay
from src.p5_source import checked_id
if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempt",type=checked_id)
    args = parser.parse_args()
    if args.attempt:
        directory = "pilots" if args.attempt.startswith("pilot-") else "raw"
        result = replay(ROOT/directory/args.attempt)
    else:
        result = progress()
    print(json.dumps(result,sort_keys=True,allow_nan=False))
