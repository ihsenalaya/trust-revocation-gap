// SPDX-License-Identifier: Apache-2.0
package main

import (
	"net"
	"syscall"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Set once before the target's single health goroutine is started.
var healthPorts *ebpf.Map

type healthProbe struct {
	port     uint32
	deadline uint64
}

func (p *healthProbe) bind(src, dst, flow, id string, row data) func(string, string, syscall.RawConn) error {
	bind := bindPort(src, row)
	return func(network, address string, rc syscall.RawConn) error {
		if err := bind(network, address, rc); err != nil {
			return err
		}
		if healthPorts == nil {
			return nil
		}
		if role != "target" || flow != "target_health" || id != pod || id == "" ||
			src != "127.0.0.1" || dst != src || network != "tcp4" ||
			address != net.JoinHostPort(src, "8080") || p.port != 0 {
			return bad
		}
		port, ok := row["source_port"].(int)
		if !ok || port < 1024 || port > 65535 || port == 8080 ||
			p.deadline <= uint64(nano(unix.CLOCK_BOOTTIME)) {
			return bad
		}
		if err := healthPorts.Update(uint32(port), p.deadline, ebpf.UpdateNoExist); err != nil {
			return err
		}
		p.port = uint32(port)
		return nil
	}
}

func (p *healthProbe) retire(row data) {
	if p.port != 0 {
		if err := healthPorts.Delete(p.port); err != nil {
			row["rc"], row["status"], row["error"] = 1, "PROBE_ERROR", "health cleanup"
			log("error", data{"cause": "health cleanup"})
		}
	}
}
