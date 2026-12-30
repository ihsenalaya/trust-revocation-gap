// SPDX-License-Identifier: Apache-2.0
// Capability qualification only. No host paths, no links outside this container.
// Links die with their only file descriptors. Never a production agent.
package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

//go:embed trg31.o
var elf []byte

func main() {
	step := "self"
	receipt := map[string]any{"object_sha256": fmt.Sprintf("%x", sha256.Sum256(elf)), "run": os.Getenv("RUN"), "pod": os.Getenv("POD_UID"), "time": time.Now().UTC()}
	fail := func(err error) {
		if err != nil {
			receipt["stage"] = step
			receipt["observed"] = false
			receipt["error"] = err.Error()
			json.NewEncoder(os.Stdout).Encode(receipt)
			os.Exit(1)
		}
	}
	if os.Getenv("NS") != "trg31-hc-a" || os.Getpid() != 1 || os.Getenv("POD_UID") == "" || os.Getenv("RUN") == "" {
		fail(fmt.Errorf("wrong scope"))
	}
	self, e := os.ReadFile("/proc/self/cgroup")
	fail(e)
	if strings.TrimSpace(string(self)) != "0::/" {
		fail(fmt.Errorf("expected a private cgroup v2 namespace"))
	}
	root, e := os.Open("/sys/fs/cgroup")
	fail(e)
	defer root.Close()
	var st unix.Stat_t
	fail(unix.Fstat(int(root.Fd()), &st))
	var fs unix.Statfs_t
	fail(unix.Fstatfs(int(root.Fd()), &fs))
	if fs.Type != unix.CGROUP2_SUPER_MAGIC || st.Ino <= 1 {
		fail(fmt.Errorf("not a container leaf"))
	}
	tasks, e := os.ReadFile("/sys/fs/cgroup/cgroup.procs")
	fail(e)
	if strings.TrimSpace(string(tasks)) != "1" {
		fail(fmt.Errorf("shared process scope"))
	}
	entries, e := os.ReadDir("/sys/fs/cgroup")
	fail(e)
	for _, f := range entries {
		if f.IsDir() {
			fail(fmt.Errorf("non-leaf cgroup"))
		}
	}
	receipt["self_cgroup"] = st.Ino
	_, e = os.Stat("/sys/kernel/btf/vmlinux")
	receipt["btf_visible"] = e == nil
	step = "ELF"
	spec, e := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(elf))
	fail(e)
	if len(spec.Maps) != 2 || len(spec.Programs) != 2 || spec.Maps["trg31_lease"] == nil || spec.Maps["trg31_counts"] == nil || spec.Maps["trg31_lease"].ValueSize != 464 {
		fail(fmt.Errorf("unexpected ABI"))
	}
	step = "load"
	c, e := ebpf.NewCollection(spec)
	fail(e)
	defer c.Close()
	for i, name := range []string{"trg31_ingress", "trg31_egress"} {
		step = name
		typ := []ebpf.AttachType{ebpf.AttachCGroupInetIngress, ebpf.AttachCGroupInetEgress}[i]
		p := c.Programs[name]
		if p == nil || spec.Programs[name].AttachType != typ || p.Type() != ebpf.CGroupSKB {
			fail(fmt.Errorf("unexpected hook"))
		}
		l, err := attachTyped(link.RawLinkOptions{Target: int(root.Fd()), Program: p, Attach: typ})
		fail(err)
		defer l.Close()
		info, err := l.Info()
		fail(err)
		if info.Cgroup() == nil || info.Cgroup().CgroupId != st.Ino {
			fail(fmt.Errorf("wrong attachment"))
		}
		receipt[name] = true
	}
	receipt["stage"] = "attached_self_only"
	receipt["observed"] = true
	json.NewEncoder(os.Stdout).Encode(receipt)
}

// RawLink.Info only returns the generic fields in cilium/ebpf v0.22.0.
// Read the type-specific metadata through the very same kernel link, without
// a lookup by ID or a fallback to a different attachment mechanism.
func attachTyped(options link.RawLinkOptions) (link.Link, error) {
	raw, err := link.AttachRawLink(options)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	original, err := raw.Info()
	if err != nil {
		return nil, err
	}
	fd, err := unix.FcntlInt(uintptr(raw.FD()), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	typed, err := link.NewFromFD(fd) // takes ownership of the duplicate
	if err != nil {
		return nil, err
	}
	info, err := typed.Info()
	if err != nil {
		typed.Close()
		return nil, err
	}
	if info.ID == 0 || info.Program == 0 || info.Type != link.CgroupType ||
		info.ID != original.ID || info.Program != original.Program ||
		info.Cgroup() == nil || ebpf.AttachType(info.Cgroup().AttachType) != options.Attach {
		typed.Close()
		return nil, unix.EINVAL
	}
	return typed, nil
}
