// SPDX-License-Identifier: Apache-2.0
// HTTP05 local negative qualification. No map access, payload, retry, listener or extra PID.
package main

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"time"
)

type localJob struct {
	seq, port    int
	allowedUntil uint64
	registered   int64
	retired      chan int64
}
type localCollector struct {
	work chan localJob
	done chan struct{}
}

var local *localCollector

func qualification(name, campaign, namespace, kind, uid string) bool {
	return namespace == "trg31-hc-a" && kind == "target" && uidRE.MatchString(uid) &&
		((name == "nv32h-01-1-h5q" && (campaign == "contrast-h05-event" || campaign == "contrast-h05-event-c")) ||
			(name == "nv32h-01-2-h5q" && campaign == "contrast-h05-event"))
}

func startLocal() {
	if !qualification(run, env("CAMPAIGN"), ns, role, pod) {
		return
	}
	local = &localCollector{make(chan localJob, 80), make(chan struct{})}
	go func(c *localCollector) {
		defer close(c.done)
		for job := range c.work {
			row := localConnect(job)
			// Timestamp belongs to the health goroutine, before map deletion.
			row["retire_ns"] = <-job.retired
			printMu.Lock()
			err := stdout.Encode(map[string]data{"local_negative": row})
			printMu.Unlock()
			if err != nil {
				os.Exit(3)
			}
		}
	}(local)
}
func finishLocal() {
	if local != nil {
		close(local.work)
		<-local.done
	}
}

// The health worker does not wait for this readout. A missing row invalidates coverage.
func (p *healthProbe) notifyLocal(row data) {
	if local == nil || row["flow"] != "target_health" {
		return
	}
	n, ok := row["seq"].(int)
	port, valid := row["source_port"].(int)
	if !ok || !valid || n < 0 || n >= 320 || n%4 != 0 {
		return
	}
	p.retired = make(chan int64, 1)
	local.work <- localJob{n, port, p.deadline, mono(), p.retired}
}
func localConnect(job localJob) data {
	r := data{"run": run, "uid": pod, "boot": boot, "seq": job.seq / 4, "health_seq": job.seq,
		"health_port": job.port, "deadline_boot_ns": job.allowedUntil, "registered_ns": job.registered,
		"status": "error", "generation": generation.Load()}
	fd, e := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return r
	}
	defer unix.Close(fd)
	addr := &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
	if unix.Bind(fd, addr) != nil {
		return r
	}
	bound, e := unix.Getsockname(fd)
	src, ok := bound.(*unix.SockaddrInet4)
	if e != nil || !ok || src.Port == 8080 || src.Port < 1024 || src.Port == job.port {
		return r
	}
	r["port"] = src.Port
	addr.Port = 8080
	before := stamp()
	r["before"] = before
	until := before["lo"].(int64) + timeout
	e = unix.Connect(fd, addr)
	r["issued"] = stamp()
	r["issued_boot_ns"] = nano(unix.CLOCK_BOOTTIME)
	if errors.Is(e, unix.EINPROGRESS) {
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		for {
			left := until - mono()
			if left <= 0 {
				e = unix.ETIMEDOUT
				break
			}
			n, err := unix.Poll(p, int((left+int64(time.Millisecond)-1)/int64(time.Millisecond)))
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				e = err
				break
			}
			if n == 0 {
				continue
			}
			code, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
			if err != nil {
				e = err
				break
			}
			if code != 0 {
				e = unix.Errno(code)
				break
			}
			if p[0].Revents&unix.POLLOUT != 0 {
				e = nil
			}
			break
		}
	}
	r["after"] = stamp()
	r["status"] = localStatus(e)
	return r
}
func localStatus(e error) string {
	switch {
	case e == nil:
		return "connected"
	case errors.Is(e, unix.EACCES), errors.Is(e, unix.EPERM):
		return "denied"
	case errors.Is(e, unix.ETIMEDOUT):
		return "timeout"
	case errors.Is(e, unix.ECONNREFUSED):
		return "refused"
	}
	return "error"
}
