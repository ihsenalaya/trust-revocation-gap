//go:build linux

package main

import (
	"context"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func emptyEvidence(ns, pod string, resource metadata, pods []podRecord) bool {
	if !uid.MatchString(ns) || !uid.MatchString(pod) || resource.UID != ns || resource.DeletionTimestamp != nil {
		return false
	}
	for _, p := range pods {
		if !uid.MatchString(p.Metadata.UID) || p.Metadata.UID == pod {
			return false
		}
	}
	return true
}

type podRecord struct{ Metadata metadata }

// Retire never removes a live attachment. A missing resource, namespace or
// permission is not a successful namespace-scoped GET and complete list.
func (s *service) retire(ctx context.Context, key, ns string) error {
	if !uid.MatchString(key) || !uid.MatchString(ns) || secureDir(gates) != nil || checkFS(cgRoot, unix.CGROUP2_SUPER_MAGIC) != nil {
		return reject
	}
	root, e := os.Open(gates)
	if e != nil {
		return e
	}
	defer root.Close()
	if unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return reject
	}
	api, e := newAPI(s.cfg)
	if e != nil {
		return e
	}
	var meta struct{ Metadata metadata }
	var list struct {
		Items    []podRecord
		Metadata struct{ Continue, ResourceVersion string }
	}
	if _, _, e = api.get(ctx, "/api/v1/namespaces/"+s.cfg.Namespace, &meta); e != nil || meta.Metadata.Name != s.cfg.Namespace {
		return reject
	}
	if _, _, e = api.get(ctx, api.base()+"pods", &list); e != nil || list.Metadata.ResourceVersion == "" || list.Metadata.Continue != "" ||
		!emptyEvidence(ns, key, meta.Metadata, list.Items) {
		return reject
	}
	cg, e := os.Open(cgRoot)
	if e != nil {
		return e
	}
	defer cg.Close()
	for _, p := range paths(key, "containerd://"+strings.Repeat("0", 64)) {
		f, err := openBelow(cg, p.parent, unix.O_DIRECTORY)
		if f != nil {
			f.Close()
		}
		if err != unix.ENOENT {
			return reject
		}
	}
	q, l, e := acquireMode(s.spec, s.cfg, key, true, true)
	if e != nil {
		return e
	}
	defer q.close()
	if l.Grant != 0 && l.Deadline > bootTime() {
		return reject
	}
	entries, e := os.ReadDir(q.dir)
	if e != nil || len(entries) != 4 {
		return reject
	}
	for _, p := range entries {
		if !(p.Name() == grantName || p.Name() == countName || p.Name() == names[0] || p.Name() == names[1]) || !p.Type().IsRegular() {
			return reject
		}
	}
	f, e := openBelow(root, key, unix.O_RDONLY)
	if e != nil {
		return e
	}
	defer f.Close()
	var st unix.Stat_t
	b, e := io.ReadAll(io.LimitReader(f, 64))
	if e != nil || unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 ||
		st.Mode&0777 != 0444 || st.Nlink != 1 || string(b) != key+"\n" || ctx.Err() != nil {
		return reject
	}
	// Only the two detached, exact-tag links and their exclusively owned pins.
	if e = unix.Unlinkat(int(root.Fd()), key, 0); e != nil {
		return e
	}
	if e = root.Sync(); e != nil {
		return e
	}
	for _, name := range []string{names[0], names[1], countName, grantName} {
		if e = unix.Unlink(filepath.Join(q.dir, name)); e != nil {
			return e
		}
	}
	return unix.Rmdir(q.dir)
}
