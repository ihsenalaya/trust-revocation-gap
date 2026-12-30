"""Independent HTTP amendment. The earlier TCP proposal is immutable."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import plan as old

# P2 direct88 01..08. Same placement and stimulus. Three orders in each
# direction for withdrawal, one order in each direction without withdrawal.
BASELINE="7c8c6bdc29769a72f96e5c4a59902abcf61ae673ea18166de3d3960f98ed0990"
READER="b24d4004ea2ea134ecab171e5bfd2ee82efd995009bdece06eb2aa41ddd749f7"
PROFILE=dict(protocol="nv32-http-2",connection="close",method="GET",port=8080,
             flows=["target","witness","target_health","witness_health"],
             before_s=5,window_s=60,after_s=15,period_ms=250,timeout_ms=180,
             tolerance_ms=50,stable_min=5,recovery_min=5,clock_ns=old.EPS,
             clock_preflight_s=120,clock_step_ms=250,offset_count_per_side=12,
             observer_period_ms=500,cost_period_ms=1000,target_namespace=old.TARGET_NS,
             controls_namespace=old.PEER_NS,reader_sha256=READER,previous_sha256=BASELINE,
             origin="signal",concurrent_filters=False)


def positions():
    out=[]
    for n in range(1,9):
        same=n in (2,4,7,8)
        target=int(n in (2,3,6,7))
        arms=old.ENGINES if n in (1,4,5,7) else old.ENGINES[::-1]
        for j,arm in enumerate(arms,1):
            out.append(dict(id=f"nv32h-{n:02d}-{j}",source=f"p2-plan-{n:02d}",
                pair=n,order=j,arm=arm,stimulus="control" if n in (4,6) else "quarantine",
                placement="intra" if same else "inter",target_node=target,witness_node=target,
                client_node=target if same else 1-target))
    return out


def plan():
    old.require(old.sha(old.pack(old.plan()))==BASELINE and
                old.decode((old.HERE/"plan.json").read_bytes())==old.plan(),"tcp_drift")
    return dict(profile=PROFILE,positions=positions())


if __name__=="__main__":
    sys.stdout.buffer.write(old.pack(plan())+b"\n")
