// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"sync"
	"time"

	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/fleet"
)

var serialTrace88 sync.Mutex

// Preserve A88B scheduling, including its nonuniform periods. Only source
// authorizations share a pace. Kubernetes traffic has its own existing limit.
func sourceGap88(p fleet.Plan) (time.Duration, bool) {
	if len(p.Targets) != 12 || p.Strategy != "Adaptive" || p.Mode != fleet.Native ||
		p.Action != "audit" || (p.Budget != 120 && p.Budget != 180) ||
		p.Tau != 1080/p.Budget || p.Targets[0].Namespace != "trg31-hc-a" ||
		p.Targets[0].HCRank() == "" {
		return p.Gap(), false
	}
	n := time.Duration(p.Budget)
	return (time.Minute + n - 1) / n, true
}
