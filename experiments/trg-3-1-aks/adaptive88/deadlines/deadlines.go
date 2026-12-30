// SPDX-License-Identifier: Apache-2.0
package fleet

import (
	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"time"
)

// Eligibility is not an entitlement to a GET. The outer calendar allocates
// every start slot to a class, and rotates within each class. The existing
// source pacer still holds the ultimate grant, including for retries.
const order88C = "MMLMHLHMHLHMLHMHLMHLMHMLHHLH"

type calendar88C struct {
	indices [len(order88C) * 4]int
	pos     int
}

func (p Plan) Deadline88C() bool {
	if len(p.Targets) != 12 || p.Strategy != "Adaptive" || p.Mode != Native || p.Action != "audit" ||
		p.Targets[0].Namespace != "trg31-hc-a" {
		return false
	}
	rank := p.Targets[0].HCRank()
	var high, med, low int
	for _, t := range p.Targets {
		if t.HCRank() != rank || t.Namespace != "trg31-hc-a" {
			return false
		}
		switch t.Class {
		case v.CriticalityHigh:
			high++
		case v.CriticalityMedium:
			med++
		case v.CriticalityLow:
			low++
		default:
			return false
		}
	}
	if high != 4 || med != 4 || low != 4 {
		return false
	}
	return (rank == "r35" && p.Budget == 120 && p.Tau == 9) || (rank == "r36" && p.Budget == 180 && p.Tau == 6)
}

func tick88C(p Plan) time.Duration {
	n := time.Duration(p.Budget)
	return (time.Minute + n - 1) / n
}

func eligibility88C(p Plan, i int) time.Duration {
	// At least one slot of tolerance to an internal post-dispatch API read.
	n := map[v.Criticality]time.Duration{v.CriticalityHigh: 8, v.CriticalityMedium: 10, v.CriticalityLow: 13}
	return n[p.Targets[i].Class] * tick88C(p)
}

func newCalendar88C(p Plan) *calendar88C {
	var c calendar88C
	classes := map[byte][]int{}
	for i, t := range p.Targets {
		first := string(t.Class)[0]
		classes[first] = append(classes[first], i)
	}
	seen := map[byte]int{}
	for j := range c.indices {
		which := order88C[j%len(order88C)]
		if len(classes[which]) != 4 {
			panic("invalid class count in validated plan")
		}
		c.indices[j] = classes[which][seen[which]%4]
		seen[which]++
	}
	return &c
}

func (c *calendar88C) next() int { return c.indices[c.pos] }
func (c *calendar88C) advance()  { c.pos = (c.pos + 1) % len(c.indices) }
