// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"reflect"
	"time"

	core "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/fence32"
)

type state32 struct {
	config  fence32.Config
	private ed25519.PrivateKey
}

func (c *control31) init32() error {
	cfg, e := fence32.FromEnv(c.ns, c.work, c.image, c.backend)
	if e != nil {
		return e
	}
	raw, e := os.ReadFile("/trg32-decision/seed")
	if e != nil || len(raw) != ed25519.SeedSize {
		return fence32.Err
	}
	private := ed25519.NewKeyFromSeed(raw)
	c.store = state32{cfg, private}
	return nil
}

// Reads always go to the API. No informer cache, no create or delete on the
// external journal. A lost or replaced journal is an incident, not bootstrap.
func (c *control31) snapshot32(ctx context.Context) (core.ConfigMap, error) {
	cfg := c.store.config
	var cm core.ConfigMap
	err := c.Get(ctx, client.ObjectKey{Namespace: cfg.JournalNamespace, Name: cfg.JournalName}, &cm)
	if err != nil {
		return cm, err
	}
	if cm.ResourceVersion == "" || string(cm.UID) != cfg.JournalUID || len(cm.OwnerReferences) != 0 ||
		cm.DeletionTimestamp != nil || len(cm.BinaryData) > 0 || cm.Immutable != nil && *cm.Immutable {
		return cm, fence32.Err
	}
	return cm, nil
}

func (c *control31) recover32(ctx context.Context, f *frame31) (bool, error) {
	j, e := c.snapshot32(ctx)
	if e != nil {
		return false, e
	}
	f.journal = j
	local := f.before
	if len(j.Data) == 1 && j.Data["bootstrap"] == "trg32/v1" {
		if local.Generation != 0 || f.anchor.ResourceVersion != "" || f.public.ResourceVersion != "" {
			return false, fence32.Err
		}
		return false, nil
	}
	r, e := c.store.config.Open(string(j.UID), j.Data, c.clock())
	if e != nil {
		return false, e
	}
	var prior record31
	if json.Unmarshal([]byte(j.Data["record"]), &prior) != nil || !prior.valid() || prior.Generation != r.Generation ||
		prior.Generation < local.Generation || (prior.Generation == local.Generation &&
		(!reflect.DeepEqual(local, prior) || f.anchor.Data["record"] != j.Data["record"])) {
		return false, fence32.Err
	}
	// The 3.1 bootstrap check still requires a quiescent deployment without
	// published state. Do not copy any old permission onto a new identity.
	if prior.Binding != local.Binding {
		if local.Generation != 0 {
			return false, fence32.Err
		}
		f.before = prior
		prior.Binding = local.Binding
		prior.Generation++
		prior.Decided = c.clock().UTC()
		prior.Expires = prior.Decided.Add(lease31)
		if prior.State == v.TrustStateRevoked {
			prior.Action = f.ata.Spec.EnforcementPolicy.OnRevoked
		} else {
			prior.State = v.TrustStateUnknown
			prior.Action = v.ActionQuarantine
		}
		f.desired = prior
		return true, nil
	}
	// A crash between journal CAS and local publication must never move the
	// floor backwards. Appraisal below still requires current signed evidence.
	f.before = prior
	return false, nil
}

func sample32() [3]int64 {
	var lo, hi unix.Timespec
	left := unix.ClockGettime(unix.CLOCK_MONOTONIC, &lo)
	now := time.Now().UnixNano()
	right := unix.ClockGettime(unix.CLOCK_MONOTONIC, &hi)
	if left != nil || right != nil || hi.Nano() < lo.Nano() {
		failedTrace31.Inc()
		return [3]int64{}
	}
	return [3]int64{lo.Nano(), now, hi.Nano()}
}

func (c *control31) commit32(ctx context.Context, f *frame31) error {
	x, old := f.desired, f.before
	if !x.valid() || x.Generation == 0 || x.Binding.AssessmentUID != string(f.ata.UID) ||
		x.Binding.WorkloadUID != string(f.dep.UID) || x.Binding.Image != c.image || x.Binding.Backend != c.backend {
		return fence32.Err
	}
	b, err := json.Marshal(x)
	if err != nil {
		return err
	}
	raw := string(b)
	if x.Generation != old.Generation {
		if x.Generation != old.Generation+1 || x.Version < old.Version ||
			(old.State == v.TrustStateRevoked && x.State != v.TrustStateRevoked && x.State != v.TrustStateTrusted) ||
			(x.State == v.TrustStateTrusted && (x.Version <= old.Version || !x.Issued.After(old.Issued) || !x.Expires.After(c.clock().Add(5*time.Millisecond)))) {
			return fence32.Err
		}
		data, e := c.store.config.Seal(raw, c.store.private, c.clock())
		if e != nil {
			return e
		}
		// Preserve the label set and RV. A conflicting writer never wins by retrying
		// a stale update. The 3.1 worker reloads both anchors on its next iteration.
		next := f.journal.DeepCopy()
		next.Data = data
		t031(c.backend, &f.ata, string(f.dep.UID), x.Generation, x.State)
		pre := sample32()
		if e = c.Update(ctx, next); e != nil {
			return e
		}
		if next.ResourceVersion == "" || next.ResourceVersion == f.journal.ResourceVersion || next.UID != f.journal.UID || !reflect.DeepEqual(next.Data, data) {
			return fence32.Err
		}
		post := sample32()
		if e = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"event": "trg32_journal_commit", "scope_sha256": c.store.config.ScopeHash(),
			"generation": x.Generation, "record_sha256": fence32.SHA(raw), "data": data,
			"previous_rv": f.journal.ResourceVersion, "rv": next.ResourceVersion, "uid": next.UID, "pre": pre, "post": post,
		}); e != nil {
			failedTrace31.Inc()
		}
		f.journal = *next
	}
	if f.journal.Data["record"] != raw {
		return fence32.Err
	}
	if err = c.confirm32(ctx, f); err != nil {
		return err
	}
	if err = c.save(ctx, f, &f.anchor, anchor31, map[string]string{"record": raw}); err != nil {
		return err
	}
	return nil
}

func (c *control31) confirm32(ctx context.Context, f *frame31) error {
	j, e := c.snapshot32(ctx)
	if e != nil {
		return e
	}
	if f.journal.ResourceVersion != j.ResourceVersion || j.UID != f.journal.UID || !reflect.DeepEqual(j.Data, f.journal.Data) {
		return errors.New("TRG32 concurrent decision")
	}
	b, _ := json.Marshal(f.desired)
	r, e := c.store.config.VerifyDecision(string(j.UID), j.Data, string(b), c.clock())
	if e != nil || r.Generation != f.desired.Generation {
		return fmt.Errorf("TRG32 stale or invalid decision")
	}
	return nil
}
