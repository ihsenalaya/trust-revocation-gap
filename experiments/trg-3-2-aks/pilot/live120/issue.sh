# In-band authorization test. The Pod already exists behind its admission gate.
stage=temporary-withdrawal
check_source
sleep_until 8
sys exec "$source" -c source -- /admission32 issue revoked 2> "$work/initial-withdrawal.log"
stage=withdrawal-observation
deny=no
for _ in {1..18};do
 if pro get cm CHANNEL -o json|jq -ce --slurpfile i "$inv" --argjson floor "$gen" '
   select(.data.state=="REVOKED" and .data.operational=="applied" and (.data.generation|tonumber)>$floor and
    .data.assessmentUID==$i[0].assessment_uid and .data.workloadUID==$i[0].workload_uid)|
    {uid:.metadata.uid,rv:.metadata.resourceVersion,data}' > "$work/denied.json";then deny=yes;break;fi
 sleep .25
done
[[ $deny == yes ]] || exit 3
check_source
# Predict the phase from the last automatic signature, without assuming the clock of the command host.
tick=$(sys logs "$source" -c source --tail=40 |jq -Rscer '[split("\n")[]|select(contains(" committed trusted "))|capture("utc_ns=(?<t>[0-9]{19})").t]|last')
[[ $tick =~ ^[0-9]{19}$ ]]
stage=restore
kubectl --request-timeout=19s -n trg31-system exec "$obs" -c observer -- python3 -I -B -S -c '
import time,json,sys
origin=json.load(open("/plan/plan.json"))["start_ns"]
tick=int(sys.argv[1])
start=origin+18*10**9
assert origin-10**10<tick<start
target=start+((tick+300000000-start)%(4*10**9))
assert time.time_ns()<=target
time.sleep(max(0,(target-time.time_ns())*1e-9))
print(json.dumps({"tick":tick,"scheduled":target,"actual":time.time_ns()}))' "$tick" > "$work/restore-clock.json"
sys exec "$source" -c source -- /admission32 issue trusted 2> "$work/restore.log"
# The final withdrawal is unconditional after the single grant. Missing recovery stays observable.
stage=withdrawal
sleep_until 146
check_source
sys exec "$source" -c source -- /admission32 issue revoked >&2
stage=issued
