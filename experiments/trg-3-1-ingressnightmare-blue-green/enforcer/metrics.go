//go:build linux

package main

import (
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

// Per-process accounting; never attach a UID, tag, IP or digest to a series.
type telemetry struct {
	watched           bool
	phases            map[uint64]lease
	samples           map[uint64][24]counters
	totals            [24][3]uint64
	lastDelay         uint64
	mu                sync.Mutex
	last, depth       uint64
	invalid           bool
	active            map[uint64]uint64
	previous          map[uint64][2]counters
	deny, allow, fail uint64
	packets, drops    [2]uint64
}

func (m *telemetry) begin(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.invalid = false
	m.depth = uint64(n)
	m.active = map[uint64]uint64{}
	m.phases = map[uint64]lease{}
	if m.samples == nil {
		m.samples = map[uint64][24]counters{}
	}
	if m.previous == nil {
		m.previous = map[uint64][2]counters{}
	}
}
func (m *telemetry) err() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail++
	m.invalid = true
}
func (m *telemetry) progress() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.depth > 0 {
		m.depth--
	}
}
func (m *telemetry) end() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.invalid && m.depth == 0 {
		m.last = bootTime()
	} else {
		m.last = 0
	}
}
func (m *telemetry) record(l lease, v [2]counters, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.previous == nil {
		return
	}
	if reason == "trusted" || reason == "denied" || reason == "gate_deny" || reason == "withdrawal" || reason == "drain_check" || reason == "isolated" {
		m.active[l.Parent] = 0
		if l.Grant == 1 {
			m.active[l.Parent] = l.Deadline
		}
	} else if reason != "absent" && reason != "startup" && reason != "shutdown" {
		m.fail++
		m.invalid = true
	}
	if l.Grant == 1 && l.Deadline > bootTime() {
		m.allow++
	} else {
		m.deny++
	}
	if old, ok := m.previous[l.Parent]; ok {
		for i, s := range v {
			if s.Drops < old[i].Drops || s.Pass < old[i].Pass {
				m.fail++
				m.invalid = true
				continue
			}
			m.drops[i] += s.Drops - old[i].Drops
			m.packets[i] += s.Pass - old[i].Pass + s.Drops - old[i].Drops
		}
	}
	m.previous[l.Parent] = v
}
func (m *telemetry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" || r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	m.mu.Lock()
	now := bootTime()
	up, n, min := 0, 0, uint64(0)
	if m.last != 0 && !m.invalid && now >= m.last && now-m.last <= uint64(3*time.Second) {
		up = 1
	}
	for _, d := range m.active {
		if d > now {
			n++
			if min == 0 || d-now < min {
				min = d - now
			}
		}
	}
	s := fmt.Sprintf("trg31_agent_up %d\ntrg31_agent_bound_pods %d\ntrg31_agent_allowed_pods %d\ntrg31_agent_lease_seconds %.9f\ntrg31_agent_queue_depth %d\n", up, len(m.active), n, float64(min)/1e9, m.depth)
	s += fmt.Sprintf("trg31_agent_events_total{result=\"allow\"} %d\ntrg31_agent_events_total{result=\"deny\"} %d\ntrg31_agent_events_total{result=\"error\"} %d\n", m.allow, m.deny, m.fail)
	for i, k := range []string{"ingress", "egress"} {
		s += fmt.Sprintf("trg31_agent_packets_total{direction=%q} %d\ntrg31_agent_drops_total{direction=%q} %d\n", k, m.packets[i], k, m.drops[i])
	}
	s += m.expose(now)
	m.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprint(w, s)
}

func (m *telemetry) listen() (*http.Server, error) {
	l, e := net.Listen("tcp", ":9090")
	if e != nil {
		return nil, e
	}
	h := &http.Server{Handler: m, ReadTimeout: time.Second, ReadHeaderTimeout: time.Second,
		WriteTimeout: time.Second, IdleTimeout: 3 * time.Second, MaxHeaderBytes: 4096}
	go func() {
		if err := h.Serve(l); err != nil && err != http.ErrServerClosed {
			m.err()
		}
	}()
	return h, nil
}

var phases = [3]string{"initial", "selective", "isolated"}
var directions = [2]string{"ingress", "egress"}
var pathsBG = [4]string{"other", "webhook", "proxy", "backend"}
var outcomes = [3]string{"passed", "dropped", "would_drop"}

func (m *telemetry) watch(healthy bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.watched = healthy
}
func (m *telemetry) path(l lease, v [24]counters, hi uint64, reason string, updated bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.samples == nil {
		return
	}
	if reason != "absent" && reason != "startup" && reason != "shutdown" {
		if v[0].Frozen != 0 {
			l = l.deny()
		}
		m.phases[l.Parent] = l
	}
	if reason == "withdrawal" && updated && l.Received != 0 && hi >= l.Received {
		m.lastDelay = hi - l.Received
	}
	if previous, ok := m.samples[l.Parent]; ok {
		for i, s := range v {
			old := previous[i]
			if s.Pass < old.Pass || s.Drops < old.Drops || s.Simulated < old.Simulated {
				m.fail++
				m.invalid = true
				continue
			}
			m.totals[i][0] += s.Pass - old.Pass
			m.totals[i][1] += s.Drops - old.Drops
			m.totals[i][2] += s.Simulated - old.Simulated
		}
	}
	m.samples[l.Parent] = v
}
func (m *telemetry) expose(now uint64) string {
	var watched int
	if m.watched {
		watched = 1
	}
	var s string
	s += fmt.Sprintf("trg31_bg_watch_up %d\n", watched)
	if m.lastDelay > 0 {
		s += fmt.Sprintf("trg31_bg_channel_to_activation_seconds %.9f\n", float64(m.lastDelay)/1e9)
	}
	n := map[string]int{}
	for _, l := range m.phases {
		n[phaseName(l, now)]++
	}
	for _, phase := range phases {
		s += fmt.Sprintf("trg31_bg_pods{phase=%q} %d\n", phase, n[phase])
	}
	for k, values := range m.totals {
		for i, value := range values {
			s += fmt.Sprintf("trg31_bg_packets_total{direction=%q,path=%q,phase=%q,outcome=%q} %d\n", directions[(k/4)%2], pathsBG[k%4], phases[k/8], outcomes[i], value)
		}
	}
	return s
}
