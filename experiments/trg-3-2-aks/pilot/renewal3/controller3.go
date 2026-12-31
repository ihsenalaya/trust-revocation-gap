// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// An advisory phase for the next successful service loop. Never wait before
// processing a collected event. Errors preserve the existing backoff exactly.
func slotDelay32(backend string, err error, usual time.Duration, now time.Time) time.Duration {
	if backend != "C" || err != nil || usual != time.Second {
		return usual
	}
	return time.Second - time.Duration(now.Nanosecond())
}

// A renewal can omit ONLY the intermediate pending channel write. The
// independently signed CAS and new anchor already invalidate the old channel.
// A reader seeing a split still denies; enforcement, policy mutation guards,
// confirm32, the final channel and the ATA condition are all mandatory.
func (c *control31) continuous32(f *frame31, now time.Time) bool {
	a, b := f.before, f.desired
	if c.backend != "C" || a.Binding.Backend != "C" || a.Binding != b.Binding ||
		a.State != v.TrustStateTrusted || b.State != v.TrustStateTrusted ||
		!a.valid() || !b.valid() || a.Decided.After(now) || b.Decided.After(now) ||
		a.Generation == 0 || b.Generation == 0 || b.Generation != a.Generation+1 ||
		b.Version <= a.Version || !b.Issued.After(a.Issued) || !b.Decided.After(a.Decided) ||
		a.KeyPin != b.KeyPin || !a.Expires.After(now.Add(5*time.Millisecond)) ||
		!b.Expires.After(now.Add(5*time.Millisecond)) ||
		f.public.UID == "" || f.anchor.UID == "" || f.public.UID == f.anchor.UID ||
		f.public.ResourceVersion == "" || f.anchor.ResourceVersion == "" ||
		len(f.anchor.Data) != 1 || !reflect.DeepEqual(f.public.Data, a.data("applied")) ||
		f.ata.Generation <= 0 || f.ata.Status.ObservedGeneration != f.ata.Generation ||
		f.dep.Generation != f.ata.Status.LastWorkloadGeneration ||
		f.ata.Status.TrustState != v.TrustStateTrusted || f.ata.Status.CurrentEnforcementAction != "" {
		return false
	}
	raw, e := json.Marshal(a)
	if e != nil || string(raw) != f.anchor.Data["record"] {
		return false
	}
	receipt, e := c.store.config.Verify(string(f.journal.UID), f.journal.Data, string(raw), now)
	if e != nil || receipt.Generation != a.Generation {
		return false
	}
	found := false
	for _, cond := range f.ata.Status.Conditions {
		if cond.Type != "TRG31Applied" {
			continue
		}
		if found || cond.Status != m.ConditionTrue || cond.ObservedGeneration != f.ata.Generation ||
			cond.Message != fmt.Sprintf("generation=%d operational=applied", a.Generation) {
			return false
		}
		found = true
	}
	return found
}
