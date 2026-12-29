//go:build linux

package main

import (
	"bytes"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"strings"
)

const cgRoot = "/host/cgroup"
const gates = "/gates"

func openBelow(root *os.File, relative string, flags int) (*os.File, error) {
	how := &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV}
	fd, e := unix.Openat2(int(root.Fd()), relative, how)
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), relative), nil
}

type cgPath struct{ parent, child string }

func paths(pod, run string) []cgPath {
	if !uid.MatchString(pod) || !runtimeRE.MatchString(run) {
		return nil
	}
	cid := strings.TrimPrefix(run, "containerd://")
	out := []cgPath{}
	for _, q := range []string{"", "burstable", "besteffort"} {
		dir, prefix, raw := "kubepods.slice/", "kubepods", "kubepods/"
		if q != "" {
			prefix += "-" + q
			dir += prefix + ".slice/"
			raw += q + "/"
		}
		out = append(out, cgPath{dir + prefix + "-pod" + strings.ReplaceAll(pod, "-", "_") + ".slice", "cri-containerd-" + cid + ".scope"},
			cgPath{raw + "pod" + pod, cid})
	}
	return out
}

func inode(f *os.File) uint64 {
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return 0
	}
	return st.Ino
}

type cgroup struct {
	file          *os.File
	parent, child uint64
}

func resolve(pod, run string) (cgroup, error) {
	var found cgroup
	if checkFS(cgRoot, unix.CGROUP2_SUPER_MAGIC) != nil {
		return found, reject
	}
	base, e := os.Open(cgRoot)
	if e != nil {
		return found, e
	}
	defer base.Close()
	for _, p := range paths(pod, run) {
		par, e := openBelow(base, p.parent, unix.O_DIRECTORY)
		if e == unix.ENOENT {
			continue
		}
		if e != nil || found.file != nil {
			if par != nil {
				par.Close()
			}
			if found.file != nil {
				found.file.Close()
			}
			return cgroup{}, reject
		}
		sub, e := openBelow(par, p.child, unix.O_DIRECTORY)
		if e != nil {
			par.Close()
			return cgroup{}, reject
		}
		a, b := inode(par), inode(sub)
		f, e := openBelow(sub, "cgroup.events", unix.O_RDONLY)
		sub.Close()
		if e != nil {
			par.Close()
			return cgroup{}, reject
		}
		data, e := io.ReadAll(io.LimitReader(f, 4096))
		f.Close()
		if e != nil || a == 0 || b == 0 || a == b || !bytes.Contains(append([]byte{'\n'}, data...), []byte("\npopulated 1\n")) {
			par.Close()
			return cgroup{}, reject
		}
		found = cgroup{par, a, b}
	}
	if found.file == nil {
		return cgroup{}, reject
	}
	return found, nil
}

// Only the agent writes this root-owned dedicated directory. A previous marker
// does not authorize anything. The init also checks freshness against its start.
func publish(root *os.File, pod string, session string) error {
	if !uid.MatchString(pod) || !uid.MatchString(session) {
		return reject
	}
	var st unix.Stat_t
	fd := int(root.Fd())
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
		return reject
	}
	if e := unix.Fstatat(fd, pod, &st, unix.AT_SYMLINK_NOFOLLOW); e == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0444 || st.Uid != 0 || st.Nlink != 1 || st.Size != int64(len(pod)+1) {
			return reject
		}
		prev, e := openBelow(root, pod, unix.O_RDONLY)
		if e != nil {
			return e
		}
		original, e := io.ReadAll(io.LimitReader(prev, 64))
		prev.Close()
		if e != nil || string(original) != pod+"\n" {
			return reject
		}
	} else if e != unix.ENOENT {
		return e
	}
	tmp := ".pending-" + session
	n, e := unix.Openat(fd, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	defer unix.Unlinkat(fd, tmp, 0)
	f := os.NewFile(uintptr(n), tmp)
	_, e = io.WriteString(f, pod+"\n")
	if e == nil {
		e = f.Chmod(0444)
	}
	if e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = unix.Renameat(fd, tmp, fd, pod); e != nil {
		return e
	}
	return root.Sync()
}
