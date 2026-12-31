"""Bounded reauthorization in a disposable copy of the integrated revoke36 agent."""
from pathlib import Path


def edit(name, *changes):
    p = Path(name)
    src = p.read_text()
    for before, after in changes:
        if src.count(before) != 1:
            raise ValueError((p, before))
        src = src.replace(before, after)
    p.write_text(src)


if Path.cwd().name != 'isolated' or 'regrant38' not in Path.cwd().parts:
    raise ValueError('only the disposable regrant38 build is supported')

edit('watch.go',
     ('var observed uint64', 'var observed, denied uint64'),
     ('wake, &observed)', 'wake, &observed, &denied)'),
     ('observed *uint64) bool', 'observed *uint64, denied *uint64) bool'),
     ('cfg, wake, observed)', 'cfg, wake, observed, denied)'),
     ('observed *uint64) {', 'observed *uint64, denied ...*uint64) {'),
     ('if rec.State != "REVOKED" || ctx.Err() != nil {', '''// Only schedule a read. No rights flow from watch data.
        recheck := false
        if len(denied) == 1 {
            recheck = rec.State == "TRUSTED" && *denied[0] != 0 &&
                rec.Generation == *denied[0]+1 && rec.Expires.After(time.Now())
            *denied[0] = 0
            if rec.State == "REVOKED" { *denied[0] = rec.Generation }
        }
        if (rec.State != "REVOKED" && !recheck) || ctx.Err() != nil {'''))

edit('native.go',
     ('s.select36(ctx, hint != 0)', 's.select36(ctx, hint != 0 && current.Grant == 1)'),
     ('if e == nil {\n\t\t\t\tbreak', '''// During reauthorization only, stay denied until the entire signed
            // chain and the operational state agree. Never extend the old lease.
            if first == 0 && current.Grant == 0 && current.Generation > 0 &&
                (e != nil || (r.Data["state"] == "TRUSTED" &&
                (r.Data["operational"] != "applied" || !applied(ata,r.Data["generation"])))) {
                trace("retry38", map[string]any{"attempt":i+1, "stage":log.Stage, "gets":log.Gets, "op":r.Data["operational"]})
                e = reject
                if i < 7 && ctx.Err() == nil { time.Sleep(4*time.Millisecond); continue }
                break
            }
            if e == nil {
                break'''),
     ('checkRV(*current == next && current.Grant == 1)', '''checkRV(*current == next && ((current.Grant == 1 && r.Data["state"] == "TRUSTED") ||
                (current.Grant == 0 && r.Data["state"] == "REVOKED")))'''),
     ('next.Grant == 1 && current.Generation == 0 && r.Data["state"] == "TRUSTED"', '''next.Grant == 1 && (current.Generation == 0 ||
            (current.Generation > 0 && current.Grant == 0 && current.Pending == 0 &&
             next.Generation == current.Generation+1 && next.Issued > current.Issued && next.Deadline > bootTime())) &&
            r.Data["state"] == "TRUSTED"'''),
     ('trace("activation", map[string]any{', '''var readback lease
        must(q.policy.Lookup(uint32(0), &readback))
        checkRV(readback == active)
        trace("activation", map[string]any{"readback":true,'''))

edit('exercise.go',
     ('end := started + 7800000000', 'end := started + 10800000000'),
     ('checkRV(current.Generation >= 2 && current.Grant == 0)', '''checkRV(current.Generation >= 2 && current.Grant == 0)
    denied38 := current.Generation
    for current.Grant == 0 && mono() < end {
        tick := time.NewTimer(time.Until(due))
        select {
        case <-tick.C:
            due = advanceSlot32(due, time.Now())
            cycle(0)
        case stamp := <-wake:
            tick.Stop()
            cycle(stamp)
        }
    }
    checkRV(current.Generation == denied38+1 && current.Grant == 1 && current.Deadline > bootTime())'''))
