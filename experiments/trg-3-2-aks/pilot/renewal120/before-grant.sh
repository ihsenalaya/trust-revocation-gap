jq -e --slurpfile g "$work/guard.json" --slurpfile s "$work/source.json" --slurpfile w "$work/webhook.json" '
  .guard==$g[0] and .source==$s[0] and .webhook==$w[0]' resume-input.json >/dev/null
unknown|jq -e --slurpfile a "$work/unknown.json" '.==$a[0]' >/dev/null
# One explicit grant, never replay the old one. Wait for an observed signing tick
# with the next controller GET likely inside its four-second validity of intent.
tick(){
 sys logs "$source" -c source --tail=20 | jq -Rscer '
   [split("\n")[]|select(test(" (committed trusted|read) ") and contains("utc_ns="))|
    {write:contains(" committed trusted "),ok:contains(" ok=true "),ns:capture("utc_ns=(?<t>[0-9]{19})").t}] as $e |
   $e[-1] as $last|[$e[]|select(.write)]|last as $n|
   [$e[]|select(.ok and .ns<$n.ns)]|last as $g|
   select($n.ns!=null)|{write:$n.ns,read:$g.ns,valid:($last.write==true and $g.ns!=null and
    ((($n.ns[0:13]|tonumber)-($g.ns[0:13]|tonumber)) as $diff | ($diff>=1000 and $diff<=3000)))}'
}
seen=$(tick|jq -er .write)
ok=no
for _ in {1..180};do
 latest=$(tick)
 if jq -e --arg seen "$seen" '.write!=$seen and .valid==true' <<<"$latest" >/dev/null;then
  echo "$latest" > "$work/phase.json";ok=yes;break
 fi
 sleep .2
done
[[ $ok == yes ]] || exit 3
