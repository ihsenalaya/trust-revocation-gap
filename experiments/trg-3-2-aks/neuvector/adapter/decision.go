// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"errors"
	"os"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	core "k8s.io/api/core/v1"
)

// Installed only in the isolated HTTP comparison binary. The generated plan map
// binds each journal name to exactly one external actuator before it is signed.
var nvInvalid = errors.New("HTTP comparison scope or actuator mismatch")

func (c *control31) nvScope() error {
	j := c.store.config
	e, ok := nvEngines[j.JournalName]
	if !ok || e != os.Getenv("TRG32_NV_ENGINE") || c.backend != "C" || j.Backend != c.backend ||
		c.cilium || os.Getenv("TRG31_CILIUM") != "0" || c.ns != "trg31-hc-a" ||
		j.Namespace != c.ns || j.JournalNamespace != "trg31-hc-u" ||
		c.name != "assessment" || c.work != "target" || j.Workload != c.work || j.Image != c.image {
		return nvInvalid
	}
	return nil
}

func (c *control31) nvMember(labels map[string]string, spec core.PodSpec) bool {
	run := c.store.config.JournalName
	if !c.podSpec(spec) || spec.HostNetwork || spec.HostPID ||
		spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken ||
		labels[target31] != c.work || labels["trg32.io/trial"] != run || labels["trg32.io/role"] != "target" {
		return false
	}
	switch nvEngines[run] {
	case "NeuVector":
		return len(spec.InitContainers) == 0
	case "TRG32":
		return len(spec.InitContainers) == 1 && spec.InitContainers[0].Name == "trg31-gate"
	}
	return false
}

func (c *control31) nvSubject(f *frame31) error {
	t := f.dep.Spec.Template
	if c.nvScope() != nil || f.ata.Spec.EnforcementPolicy.OnRevoked != v.ActionQuarantine ||
		f.dep.Spec.Replicas == nil || *f.dep.Spec.Replicas < 0 || *f.dep.Spec.Replicas > 1 ||
		!c.nvMember(t.Labels, t.Spec) {
		return nvInvalid
	}
	return nil
}

func (c *control31) nvDecision(f *frame31, pods []core.Pod) error {
	if c.nvSubject(f) != nil || len(pods) > 1 {
		return nvInvalid
	}
	for _, p := range pods {
		if p.DeletionTimestamp != nil || !c.nvMember(p.Labels, p.Spec) {
			return nvInvalid
		}
	}
	if f.desired.State == v.TrustStateTrusted {
		if f.desired.Action != "" {
			return nvInvalid
		}
	} else if f.desired.Action != v.ActionQuarantine {
		return nvInvalid
	}
	// A grant can predate pod creation. Withdrawals remain signed even if the
	// target has since disappeared, and never constitute an applied verdict.
	return nil
}
