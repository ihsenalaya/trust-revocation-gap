"""ACR packaging check, never opens a Kubernetes session or counts a trial."""
import hashlib
import sys
import platform
from pathlib import Path
sys.path.insert(0,"/p5")
import cryptography
from arm import pilot_pair, TARGETS
from images import verify,variants
from src import p5,p5_live

def check(ok):
    if not ok:
        raise ValueError("P5 pin")
check(platform.python_version()=="3.12.16" and cryptography.__version__=="48.0.1")
check(hashlib.sha256(Path("/trg-p5").read_bytes()).hexdigest()=="51bff04106e34dcea56fe8e4c0c5f3092e4553190b3b6b5cd9f0430172872e29")
check(verify(Path("/payload"))["receipt_sha256"]=="sha256:65a16f49f60735302d70b37f80020877946308a7ebf062df7073599c9a38655c")
pair=pilot_pair()
duration, events=p5_live.schedule(pair, True, False)
check(duration==30 and len(events)==12 and pair["pair_id"]=="p5-120-08")
check([v["slot"] for v in variants()]==list(p5.SLOTS) and set(TARGETS)==set(p5.STRATEGIES))
print("P5_COLLECTOR_READY", pair["pair_id"], duration, len(events), "NOT_RUN")
