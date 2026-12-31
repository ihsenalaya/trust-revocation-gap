"""Only the warmup start phase changes. No change to source ticks or grants."""
from pathlib import Path
import sys
OLD=' epoch=$(($(date +%s)+162))'
NEW=OLD+"""
 local origin
 origin=$(jq -er '.container.state.running.startedAt | sub("\\\\.[0-9]+Z$";"Z") | fromdateiso8601' "$run/source.start.json")
 [[ $origin =~ ^[0-9]{10}$ && $origin -le $epoch && $((epoch-origin)) -lt 240 ]]
 epoch=$((epoch+(4-(epoch-origin)%4)%4))"""

def align(script):
    if script.count(OLD)!=1 or NEW in script or script.index("waitpod \"$sys\" \"$run-source\"")>script.index("\nprepare_timers\n"):
        raise ValueError("unexpected source launch")
    return script.replace(OLD,NEW)

def test():
    for origin in range(1000000000,1000000008):
        for age in range(162,230):
            epoch=origin+age
            first=epoch+(4-(epoch-origin)%4)%4
            assert 0<=first-epoch<=3 and (first+65-origin)%4==1
    s=align(series.runner())
    assert s.replace(NEW,OLD)==series.runner()
    try:align(s)
    except ValueError:pass
    else:raise ValueError("duplicate")
    print("phase alignment and immutable window checks passed")

if __name__=="__main__":
    sys.path.insert(0,str(Path(__file__).resolve().parent/"live"))
    import series
    if sys.argv[1:]==["--test"]:
        test()
    else:
        script=align(series.runner())
        series.arm.runner=lambda:script
        series.arm.HOST_TELEMETRY=True
        series.arm.main()
