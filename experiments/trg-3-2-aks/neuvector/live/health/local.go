// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// A refusal-only fixture. No TRUSTED grant, API, host path, or remote listener.
func localChecks(c *ebpf.Collection, group uint64, results map[string]any) error {
	const endpoint = "127.0.0.1:8080"
	var deny [58]uint64
	deny[0], deny[1], deny[2], deny[3] = 31, group, group, 1
	leases, ports := c.Maps["trg31_lease"], c.Maps["trg32_health"]
	if err := leases.Update(uint32(0), deny, ebpf.UpdateNoExist); err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", endpoint)
	if err != nil {
		return err
	}
	defer listener.Close()
	go func() {
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(time.Second))
			for i := 0; i < 2; i++ {
				var b [2]byte
				if _, e := io.ReadFull(conn, b[:]); e != nil {
					break
				}
				if _, e := conn.Write(b[:]); e != nil {
					break
				}
			}
			conn.Close()
		}
	}()
	drops := func() (uint64, error) {
		var counters [5]uint64
		err := c.Maps["trg31_counts"].Lookup(uint32(1), &counters)
		return counters[0], err
	}
	blocked := func(err error) bool {
		timed, ok := err.(net.Error)
		return (ok && timed.Timeout()) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)
	}
	negative := func(key string) error {
		before, e := drops()
		if e != nil {
			return e
		}
		conn, e := net.DialTimeout("tcp4", endpoint, 180*time.Millisecond)
		if conn != nil {
			conn.Close()
		}
		after, readErr := drops()
		results[key] = blocked(e) && readErr == nil && after > before
		if results[key] != true {
			return fmt.Errorf("unapproved loopback probe %s: %v, drops %d -> %d", key, e, before, after)
		}
		return nil
	}
	if err = negative("local_blocked"); err != nil {
		return err
	}
	var port uint32
	d := net.Dialer{Timeout: 180 * time.Millisecond}
	d.Control = func(_, _ string, rc syscall.RawConn) error {
		var e error
		err := rc.Control(func(fd uintptr) {
			addr := &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
			e = unix.Bind(int(fd), addr)
			if e != nil {
				return
			}
			local, err := unix.Getsockname(int(fd))
			if err != nil {
				e = err
				return
			}
			port = uint32(local.(*unix.SockaddrInet4).Port)
			var now unix.Timespec
			if e = unix.ClockGettime(unix.CLOCK_BOOTTIME, &now); e != nil {
				return
			}
			e = ports.Update(port, uint64(now.Nano()+180000000), ebpf.UpdateNoExist)
		})
		if err != nil {
			return err
		}
		return e
	}
	conn, err := d.Dial("tcp4", endpoint)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(180 * time.Millisecond))
	if _, err = conn.Write([]byte("ok")); err != nil {
		return err
	}
	var buf [2]byte
	if _, err = io.ReadFull(conn, buf[:]); err != nil {
		return err
	}
	if string(buf[:]) != "ok" {
		return fmt.Errorf("wrong loopback reply")
	}
	results["health_ok"] = true
	if err = negative("other_port_blocked"); err != nil {
		return err
	}
	time.Sleep(185 * time.Millisecond)
	before, err := drops()
	if err != nil {
		return err
	}
	if err = conn.SetDeadline(time.Now().Add(180 * time.Millisecond)); err != nil {
		return err
	}
	if _, err = conn.Write([]byte("no")); err == nil {
		_, err = io.ReadFull(conn, buf[:])
	}
	after, readErr := drops()
	results["stale_blocked"] = blocked(err) && readErr == nil && after > before
	if results["stale_blocked"] != true {
		return fmt.Errorf("expired loopback probe: %v, drops %d -> %d", err, before, after)
	}
	return ports.Delete(port)
}
