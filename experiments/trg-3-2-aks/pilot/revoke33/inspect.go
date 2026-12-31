// The observer only queries direct attachments on the disposable Pod cgroup.
// Do not open link/program descriptors: they could prolong their own lifetime.
package main

import (
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

type rvHook struct {
	Hook    string         `json:"hook"`
	Program ebpf.ProgramID `json:"program"`
	Link    link.ID        `json:"link"`
}
type rvHooks [2]rvHook

func directRV(cg cgroup) rvHooks {
	var sample rvHooks
	for i, hook := range hooks {
		sample[i].Hook = names[i]
		q, err := link.QueryPrograms(link.QueryOptions{Target: int(cg.file.Fd()), Attach: hook})
		if err != nil {
			trace("query_error", map[string]any{"hook": names[i], "error": err.Error()})
			panic(err)
		}
		checkRV(len(q.Programs) <= 1)
		if len(q.Programs) == 1 {
			p := q.Programs[0]
			checkRV(p.ID != 0)
			sample[i].Program = p.ID
			// Some kernels return program IDs only for cgroup queries.
			// In that case the signed-off join must use the agent's link.Info.
			sample[i].Link, _ = p.LinkID()
		}
	}
	return sample
}

type rvWatch struct {
	observed rvHooks
	gone     [2]bool
	active   bool
	empty    int
}

func (w *rvWatch) observe(now rvHooks) (string, error) {
	total := 0
	for i, x := range now {
		old := w.observed[i]
		if x.Hook != names[i] || (x.Program == 0 && x.Link != 0) {
			return "", fmt.Errorf("unexpected hook or link")
		}
		if x.Program == 0 {
			if old.Program != 0 {
				if !w.active {
					return "", fmt.Errorf("partial attachment disappeared")
				}
				w.gone[i] = true
			}
			continue
		}
		if w.gone[i] || (old.Program != 0 && x != old) {
			return "", fmt.Errorf("attachment changed: %s", names[i])
		}
		w.observed[i] = x
		total++
	}
	if total == 2 && !w.active {
		if now[0].Program == now[1].Program || (now[0].Link != 0 && now[0].Link == now[1].Link) {
			return "", fmt.Errorf("ambiguous attachment")
		}
		w.active = true
		return "attached", nil
	}
	if total == 0 && w.active {
		w.empty++
		if w.empty == 3 {
			return "detached", nil
		}
	}
	return "", nil
}

func inspectRV() {
	pod, cid := env("TRG32_TARGET_POD_UID"), "containerd://"+env("CID")
	cg, err := resolve(pod, cid)
	must(err)
	defer cg.file.Close()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	deadline := time.Now().Add(150 * time.Second)
	var state rvWatch
	for n := 0; time.Now().Before(deadline); n++ {
		lo := mono()
		v := directRV(cg)
		hi := mono()
		label, err := state.observe(v)
		must(err)
		if n == 0 {
			checkRV(v[0].Program == 0 && v[1].Program == 0)
			label = "baseline"
		}
		if label != "" {
			// Prove the same target container is still populated at each boundary.
			again, e := resolve(pod, cid)
			must(e)
			must(again.file.Close())
			checkRV(again.parent == cg.parent && again.child == cg.child)
			trace(label, map[string]any{"lo": lo, "hi": hi, "hooks": v, "parent": cg.parent,
				"child": cg.child, "sample": n, "empty_after": state.empty})
			if label == "detached" {
				return
			}
		}
		<-tick.C
	}
	panic("observer timeout before complete attachment and detachment")
}
