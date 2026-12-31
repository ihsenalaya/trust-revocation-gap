"""Produce a sibling rendering from h05-named without changing the signed parent."""
import argparse
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import report as H
from build import need,sha,replace

PARENT="0fa437e15abb4809aa7f4135d8f231edb2eedc55e9b4e48b5479f837e8462427"
def transport():
    raw=(HERE/"transport.sh").read_bytes().replace(b"\r\n",b"\n")
    return sha(raw),replace(raw.decode(),"VERSION_HERE",sha(raw))
def script(tools):
    live=H.lock(tools)
    sys.path.insert(0,str(live))
    import series,handoff05
    for m in (series,series.arm,series.comparison,handoff05):
        need(Path(m.__file__).resolve().parent==live,"shadow")
    s=handoff05.runner(series.runner())
    need(sha(s.encode())==PARENT,"parent_script")
    s=replace(s,'[[ $phase == comparison || $phase == qualification ]]',
             '[[ $phase == comparison && $campaign == nv32h-h5 ]]')
    s=replace(s,"scope\nfor x in bash kubectl",r'''[[ "$(curl --disable --version)" == *UnixSockets* ]]
pool_help=$(kubectl proxy --help)
for pool_opt in unix-socket accept-paths accept-hosts reject-methods disable-filter;do
 [[ $pool_help == *"--$pool_opt"* ]]
done
pool_sha=$(sha256sum "$0"|awk '{print $1}')
[[ $pool_sha =~ ^[0-9a-f]{64}$ ]]
scope
for x in bash kubectl''')
    s=replace(s,'seal(){',transport()[1]+'\nseal(){')
    s=replace(s,' trap - EXIT\n set +e',' trap - EXIT\n set +e\n pool_close || rc=3')
    s=replace(s,'inventory initial\nopen_broker\nbridge probe TRUSTED',
              'inventory initial\npool_start\nopen_broker\nbridge probe TRUSTED')
    s=replace(s,'kubectl --request-timeout=3s get --raw "$path" > "$dest/read-$slot.json" || return 4',
                'pool_get "$path" "$dest/read-$slot.json" || return 4')
    # Fresh reads at the admission fence, with the same comparison and deadlines.
    for prefix,path in [('exec 8< <(', '$ns/configmaps/trg31-anchor'),
                        ('channel=$(', '$ns/configmaps/trg31-decision'),
                        ('b=$(', '$sys/configmaps/$run')]:
        url='"/api/v1/namespaces/'+path+'")'
        s=replace(s,prefix+'k get --raw '+url,prefix+'pool_read '+url)
    return s,series.arm

if __name__=="__main__":
    cli=argparse.ArgumentParser(add_help=False,allow_abbrev=False)
    cli.add_argument("--tools",type=Path,required=True)
    opt,rest=cli.parse_known_args()
    text,arm=script(opt.tools)
    sys.argv[1:]=rest
    arm.runner=lambda:text
    arm.HOST_TELEMETRY=True
    arm.main()
