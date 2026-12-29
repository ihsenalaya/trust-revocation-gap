//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

const bpffs = "/sys/fs/bpf"
const pinBase = bpffs + "/trg31bg"
const objectFile = "/trg31.o"
const grantName = "trg31_lease"
const countName = "trg31_counts"

var objectSHA, observerSHA string
var names = [2]string{"trg31_ingress", "trg31_egress"}
var hooks = [2]ebpf.AttachType{ebpf.AttachCGroupInetIngress, ebpf.AttachCGroupInetEgress}

func object(path, expected string) (*ebpf.CollectionSpec, error) {
	raw, e := os.ReadFile(path)
	h := sha256.Sum256(raw)
	if e != nil || hex.EncodeToString(h[:]) != expected {
		return nil, reject
	}
	spec, e := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
	if e != nil {
		return nil, e
	}
	d, c := spec.Maps[grantName], spec.Maps[countName]
	if len(spec.Maps) != 2 || len(spec.Programs) != 2 || d == nil || c == nil ||
		d.Type != ebpf.Hash || d.KeySize != 4 || d.ValueSize != 624 || d.MaxEntries != 1 || d.Flags != 128 ||
		c.Type != ebpf.Array || c.KeySize != 4 || c.ValueSize != 72 || c.MaxEntries != 24 || c.Flags != 8 {
		return nil, reject
	}
	for i, n := range names {
		p := spec.Programs[n]
		if p == nil || p.Type != ebpf.CGroupSKB || p.AttachType != hooks[i] {
			return nil, reject
		}
	}
	return spec, nil
}

func secureDir(path string) error {
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
		return reject
	}
	return nil
}

func checkFS(path string, magic int64) error {
	var st unix.Statfs_t
	if unix.Statfs(path, &st) != nil || st.Type != magic {
		return reject
	}
	return nil
}

type pins struct {
	spec           *ebpf.CollectionSpec
	dir            string
	policy, counts *ebpf.Map
	readOnly       bool
}

func (q *pins) close() {
	if q.policy != nil {
		q.policy.Close()
	}
	if q.counts != nil {
		q.counts.Close()
	}
}

func validateLink(spec *ebpf.ProgramSpec, dir string, name string, parent uint64, hook ebpf.AttachType, a, b ebpf.MapID) error {
	f, e := link.LoadPinnedLink(filepath.Join(dir, name), nil)
	if e != nil {
		return e
	}
	defer f.Close()
	inf, e := f.Info()
	if e != nil {
		return e
	}
	cg := inf.Cgroup()
	if cg == nil || cg.CgroupId != parent || ebpf.AttachType(cg.AttachType) != hook {
		return reject
	}
	prog, e := ebpf.NewProgramFromID(inf.Program)
	if e != nil {
		return e
	}
	defer prog.Close()
	pi, e := prog.Info()
	if e != nil {
		return e
	}
	if pi.Type != ebpf.CGroupSKB || pi.Name != name || spec.Compatible(pi) != nil {
		return reject
	}
	ids, ok := pi.MapIDs()
	if !ok || len(ids) != 2 || !(ids[0] == a && ids[1] == b || ids[0] == b && ids[1] == a) {
		return reject
	}
	return nil
}

func (q *pins) validate(parent uint64) error {
	var ids [2]ebpf.MapID
	for i, m := range []*ebpf.Map{q.policy, q.counts} {
		inf, e := m.Info()
		if e != nil {
			return e
		}
		id, ok := inf.ID()
		if !ok || id == 0 {
			return reject
		}
		ids[i] = id
	}
	for i, n := range names {
		if e := validateLink(q.spec.Programs[n], q.dir, n, parent, hooks[i], ids[0], ids[1]); e != nil {
			return e
		}
	}
	return nil
}

func acquire(spec *ebpf.CollectionSpec, c config, pod string, readOnly bool) (*pins, lease, error) {
	return acquireMode(spec, c, pod, readOnly, false)
}
func acquireMode(spec *ebpf.CollectionSpec, c config, pod string, readOnly, retire bool) (*pins, lease, error) {
	var l lease
	if !uid.MatchString(pod) || secureDir(pinBase) != nil {
		return nil, l, reject
	}
	dir := filepath.Join(pinBase, pod)
	if secureDir(dir) != nil || checkFS(dir, unix.BPF_FS_MAGIC) != nil {
		return nil, l, reject
	}
	q := &pins{spec: spec, dir: dir, readOnly: readOnly}
	ok := false
	defer func() {
		if !ok {
			q.close()
		}
	}()
	for i, n := range []string{grantName, countName} {
		m, e := ebpf.LoadPinnedMap(filepath.Join(dir, n), &ebpf.LoadPinOptions{ReadOnly: readOnly || i == 1})
		if e != nil {
			return nil, l, e
		}
		if i == 0 {
			q.policy = m
		} else {
			q.counts = m
		}
		expected := spec.Maps[n].Copy()
		// Linux drops per-descriptor BPF_F_RDONLY during map creation.
		expected.Flags &^= 8
		if e = expected.Compatible(m); e != nil {
			return nil, l, e
		}
	}
	if e := q.policy.Lookup(uint32(0), &l); e != nil {
		return nil, l, e
	}
	if !l.owns(c, pod, l.Parent) {
		return nil, l, reject
	}
	expectedParent := l.Parent
	if retire {
		expectedParent = 0
	}
	if e := q.validate(expectedParent); e != nil {
		return nil, l, e
	}
	ok = true
	return q, l, nil
}

// Require native BPF links. A partial failure never publishes a gate marker.
// Pins are left for explicit recovery; never detach or replace an existing link.
func attach(spec *ebpf.CollectionSpec, c config, pod string, parent *os.File, number uint64) error {
	if !uid.MatchString(pod) || number == 0 || secureDir(pinBase) != nil {
		return reject
	}
	dir := filepath.Join(pinBase, pod)
	if e := os.Mkdir(dir, 0700); e != nil {
		return e
	}
	coll, e := ebpf.NewCollection(spec.Copy())
	if e != nil {
		return e
	}
	defer coll.Close()
	l := initial(c, pod, number)
	l.ActiveLo = mono()
	if e = coll.Maps[grantName].Update(uint32(0), &l, ebpf.UpdateNoExist); e != nil {
		return e
	}
	for _, n := range []string{grantName, countName} {
		if e = coll.Maps[n].Pin(filepath.Join(dir, n)); e != nil {
			return e
		}
	}
	for i, n := range names {
		f, e := link.AttachRawLink(link.RawLinkOptions{Target: int(parent.Fd()), Program: coll.Programs[n], Attach: hooks[i]})
		if e != nil {
			return e
		}
		e = f.Pin(filepath.Join(dir, n))
		f.Close()
		if e != nil {
			return e
		}
	}
	return nil
}

func (q *pins) replace(next lease) (lease, uint64, error) {
	if q.readOnly {
		return lease{}, 0, reject
	}
	next.ActiveLo = mono()
	if e := q.policy.Update(uint32(0), &next, ebpf.UpdateExist); e != nil {
		return lease{}, 0, e
	}
	var v lease
	if q.policy.Lookup(uint32(0), &v) != nil || v != next {
		return lease{}, 0, fmt.Errorf("readback mismatch")
	}
	return v, mono(), nil
}
