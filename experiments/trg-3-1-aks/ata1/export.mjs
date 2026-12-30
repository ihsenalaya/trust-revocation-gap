// Render published, redacted summaries only. Does not replace the two-copy Azure replay.
function render(reg,recv,replay,edges) {
  function check(v,k){ if (!v) throw new Error(k) }
  const flows=['in_new','in_keep','out_new','out_keep','win_new','win_keep','wout_new','wout_keep']
  check(reg.run_id==='p2c01' && !reg.retry_of && replay.persistence.events.length===6 && recv.run===reg.run_id && recv.sealed===2 && recv.open===2,'identity')
  check(recv.sha===replay.sha && recv.opening_sha===replay.opening_sha && recv.sha===edges.sha
    && replay.copies===2 && replay.fully_sealed && replay.complete && recv.complete && recv.restore && recv.block,'receipts')
  check(replay.independent_signature_check && replay.decisions===replay.verified_signatures && replay.states.includes('REVOKED')
    && replay.events===recv.events && replay.parts===recv.parts && replay.marks===recv.marks,'authentication')
  check(reg.revision==='40bdfae90296a13d3b589f6957e139257f6b3693' && replay.scheduled===3040
    && replay.primary===2560 && replay.after===480 && replay.attribution==='not_established','scope')
  for (const z of [recv,replay,edges]) check(Object.keys(z.flows).sort().join()===flows.slice().sort().join(),'flows')
  check(JSON.stringify(replay.decision_to_patch)===JSON.stringify(edges.decision_to_patch),'patch')
  const rows=flows.map(name=>{
    const f=replay.flows[name], e=edges.flows[name], c=recv.flows[name], local=name.includes('in_')
    check(e.local_sender===local && e.patch_to_restore_n===f.active && f.n===380 && f.n===c.n,'rows')
    check(e.grant_window_n<=f.post_decision && e.patch_to_grant_n<=f.active && e.grant_window_ok<=f.post_decision_ok,'window')
    check(Object.values(e.server_receipt).reduce((a,v)=>a+v,0)===f.active,'peer totals')
    const row={run_id:reg.run_id,retry_of:reg.retry_of,revision:reg.revision,oci:reg.artifacts.digest,sha256:recv.sha,
      flow:name,clock:f.clock,n:f.n,attempted:c.attempted,ok:f.ok,primary_ok:f.primary_ok,timeout:c.timeout,
      initial_n:f.initial_n,initial_ok:f.initial,decision_to_grant_n:e.grant_window_n,decision_to_grant_ok:e.grant_window_ok,
      decision_to_patch_n:e.before_patch_n,decision_to_patch_ok:e.before_patch_ok,overlap_patch_ok:e.overlap_patch_ok,
      patch_to_grant_n:e.patch_to_grant_n,patch_to_grant_ok:e.patch_to_grant_ok,decision_to_restore_n:f.post_decision,
      decision_to_restore_ok:f.post_decision_ok,patch_to_restore_n:f.active,patch_to_restore_ok:f.active_ok,
      patch_to_restore_timeout:f.active_timeout,timeout_connect:e.timeout_phase.connect||0,timeout_send:e.timeout_phase.send||0,
      timeout_response:e.timeout_phase.response||0,sent:e.sent,receiver_clock:e.peer_clock,received_before_restore:e.server_receipt.before_restore||0,
      received_at_restore:e.server_receipt.at_restore||0,received_after_restore:e.server_receipt.after_restore||0,
      not_seen_at_receiver:e.server_receipt.not_seen||0,late_total:f.late_total,late_from_active:f.late_from_active,
      late_before_restore:f.late_before_return,late_at_restore:e.async_reply.at_restore||0,late_after_restore:f.late_after_return,
      last_ok_before_grant_id:e.last_reply_number,first5_tick:f.first5,replies_after_five:f.replies_after_five,
      recovery_n:f.post,recovery_ok:f.post_ok,recovery_five:f.returned,recovery_first_tick:f.recovery_tick,
      recovery_failures:f.recovery_failures,answered_connections:f.sessions_with_reply,issues:f.issues,
      witness_all:replay.witness,native:c.status,independent:f.status,agreement:replay.agreement,overall:replay.verdict,
      attribution:replay.attribution}
    const times={decision_to_patch:edges.decision_to_patch,decision_to_grant:edges.decision_to_grant,
      patch_to_restore:edges.patch_to_restore,decision_to_last_ok_before_grant:e.last_reply_d,
      patch_to_last_ok_before_grant:e.last_reply_p,decision_to_first5:f.first5_d,patch_to_first5:f.first5_p,
      decision_to_confirmation:f.confirm_d,restore_to_first_recovered:e.first_recovered_from_restore,
      restore_to_confirmed_recovery:e.recovery_confirmed_from_restore}
    for(const [k,v] of Object.entries(times)){
      if(v)check(v.length===2 && v.every(Number.isSafeInteger) && v[0]<=v[1],'interval '+k)
      row[k+'_lo_ns']=v?.[0]
      row[k+'_hi_ns']=v?.[1]
    }
    return row
  })
  const fields=Object.keys(rows[0])
  return [fields.join(','),...rows.map(r=>fields.map(k=>{
    const val=String(r[k]??'')
    check(!/[,\r\n"]/.test(val),'csv')
    return val
  }).join(','))].join('\n')+'\n'
}
import {readFileSync} from 'node:fs'
const root=new URL('../',import.meta.url)
const read=f=>JSON.parse(readFileSync(new URL(f,root),'utf8'))
const r=f=>read('runs/p2c01-20261230/'+f+'.json')
process.stdout.write(render(read('evidence/p2c01-armed.json'),r('collector'),r('independent'),r('windows')))
