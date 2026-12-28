// Passive kind node observer. No network listener, no privilege escalation.
// A dedicated, bounded process owns the streams for exactly one attempt.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type obj = map[string]any

var (
	ns, attempt, host, boot string
	origin                  = time.Now()
	enc                     = json.NewEncoder(os.Stdout)
	out                     sync.Mutex
	seq                     atomic.Uint64
	bound                   sync.RWMutex
	targets                 = map[string]*target{}
	known                   = map[string]bool{}
	idRE                    = regexp.MustCompile("^[a-f0-9]{64}$")
	uidRE                   = regexp.MustCompile("^[a-f0-9]{8}-([a-f0-9]{4}-){3}[a-f0-9]{12}$")
	shaRE                   = regexp.MustCompile("sha256:[a-f0-9]{64}$")
)

func must(ok bool, why string) {
	if !ok {
		panic(why)
	}
}
func read(path string) string {
	b, err := os.ReadFile(path)
	must(err == nil, "read_"+filepath.Base(path))
	return strings.TrimSpace(string(b))
}
func ino(path string) uint64 {
	s, err := os.Stat(path)
	must(err == nil, "stat_cgroup")
	return s.Sys().(*syscall.Stat_t).Ino
}
func pos(s string) int {
	n, err := strconv.Atoi(s)
	must(err == nil && n > 0, "invalid_number")
	return n
}
func stamp(m obj, prefix string) {
	t := time.Now()
	m[prefix+"_ns"] = t.Sub(origin).Nanoseconds()
	m[prefix+"_utc_ns"] = t.UnixNano()
}
func emit(m obj) {
	out.Lock()
	defer out.Unlock()
	m["host"] = host
	m["boot"] = boot
	m["attempt"] = attempt
	m["scope"] = ns
	if m["probe"] == "cri" || m["probe"] == "linux" {
		m["interval_ns"] = (250 * time.Millisecond).Nanoseconds()
	}
	m["resolution_s"] = obj{"time": 1e-9, "monotonic": 1e-9}
	m["event"] = fmt.Sprintf("%s/%s/%d", attempt, host, seq.Add(1))
	if enc.Encode(m) != nil {
		os.Exit(3)
	}
}

type container struct {
	ID, State, ImageRef, ImageId string
	Labels                       map[string]string
	Metadata                     struct{ Name string }
	Image                        struct{ Image string }
}

func knownDigest(s string) bool { return known[shaRE.FindString(s)] }
func (c container) uid() string { return c.Labels["io.kubernetes.pod.uid"] }
func (c container) check() bool {
	must(c.Labels["io.kubernetes.pod.namespace"] == ns && c.State == "CONTAINER_RUNNING", "cri_scope")
	if !knownDigest(c.ImageRef) && !knownDigest(c.ImageId) {
		must(c.Metadata.Name != "app" && !knownDigest(c.Image.Image), "cri_digest")
		return false
	}
	must(idRE.MatchString(c.ID) && uidRE.MatchString(c.uid()) && c.Metadata.Name == "app", "cri_identity")
	return true
}
func (c container) item() obj {
	return obj{"uid": c.uid(), "cid": c.ID, "pod": c.Labels["io.kubernetes.pod.name"], "image": c.Image.Image,
		"image_ref": c.ImageRef, "image_id": c.ImageId, "name": c.Metadata.Name, "running": true}
}
func cri(m obj, dst any, args ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "crictl", append([]string{"--runtime-endpoint", "unix:///run/containerd/containerd.sock"}, args...)...)
	data, err := cmd.Output()
	if cmd.ProcessState != nil {
		m["rc"] = cmd.ProcessState.ExitCode()
	}
	m["bytes"] = len(data)
	must(ctx.Err() == nil, "cri_timeout")
	must(err == nil, "cri_process")
	must(json.Unmarshal(data, dst) == nil, "cri_invalid_json")
}

type target struct {
	c     container
	pid   int
	ticks string
	dir   string
	inode uint64
	old   map[int]string
}

func stat(pid int) (string, string, string) {
	text := read("/proc/" + strconv.Itoa(pid) + "/stat")
	i := strings.LastIndex(text, ")")
	must(i > 0 && strings.HasPrefix(text, strconv.Itoa(pid)+" ("), "stat_identity")
	fields := strings.Fields(text[i+1:])
	must(len(fields) >= 20, "stat_short")
	return fields[0], fields[1], fields[19]
}
func proc(pid int) obj {
	base := "/proc/" + strconv.Itoa(pid)
	state, ppid, ticks := stat(pid)
	group := ""
	for _, line := range strings.Split(read(base+"/cgroup"), "\n") {
		if strings.HasPrefix(line, "0::/") {
			group = strings.TrimPrefix(line, "0::")
		}
	}
	must(group != "" && filepath.Clean(group) == group && group != "/", "cgroup_v2_path")
	var ids []int
	for _, line := range strings.Split(read(base+"/status"), "\n") {
		if strings.HasPrefix(line, "NSpid:") {
			for _, field := range strings.Fields(line)[1:] {
				ids = append(ids, pos(field))
			}
		}
	}
	must(len(ids) >= 2 && ids[0] == pid, "pid_namespace")
	_, _, after := stat(pid)
	must(after == ticks, "pid_reuse")
	return obj{"pid": pid, "state": state, "ppid": ppid, "start_ticks": ticks, "nspid": ids, "cgroup": group}
}

const cg = "/sys/fs/cgroup"

func bind(m obj, c container) *target {
	var r struct {
		Status container
		Info   struct{ PID int }
	}
	cri(m, &r, "inspect", "-o", "json", c.ID)
	must(r.Status.check() && r.Status.ID == c.ID && r.Status.uid() == c.uid() && r.Info.PID > 0, "bind_identity")
	p := proc(r.Info.PID)
	ids := p["nspid"].([]int)
	must(ids[len(ids)-1] == 1, "not_pid_one")
	group := p["cgroup"].(string)
	must(strings.Contains(strings.ReplaceAll(group, "_", "-"), "pod"+c.uid()) &&
		strings.Contains(filepath.Base(group), c.ID), "wrong_cgroup")
	dir := cg + group
	real, err := filepath.EvalSymlinks(dir)
	must(err == nil && real == dir, "unsafe_cgroup")
	return &target{c, r.Info.PID, p["start_ticks"].(string), dir, ino(dir), map[int]string{r.Info.PID: p["start_ticks"].(string)}}
}
func (t *target) sample() obj {
	item := t.c.item()
	item["init_pid"] = t.pid
	item["init_ticks"] = t.ticks
	item["cgroup"] = strings.TrimPrefix(t.dir, cg)
	item["inode"] = t.inode
	processes := []obj{}
	alive := map[int]string{}
	_, err := os.Stat(t.dir)
	item["cgroup_removed"] = os.IsNotExist(err)
	if !os.IsNotExist(err) {
		must(ino(t.dir) == t.inode, "inode_changed")
		pending := []string{t.dir}
		for len(pending) > 0 {
			dir := pending[0]
			pending = pending[1:]
			entries, err := os.ReadDir(dir)
			must(err == nil, "cgroup_list")
			for _, f := range entries {
				if f.IsDir() {
					pending = append(pending, dir+"/"+f.Name())
				}
			}
			for _, s := range strings.Fields(read(dir + "/cgroup.procs")) {
				pid := pos(s)
				p := proc(pid)
				must(cg+p["cgroup"].(string) == dir && p["state"] != "Z" && p["state"] != "X", "process_transition")
				ticks := p["start_ticks"].(string)
				if pid == t.pid && ticks == t.ticks {
					p["role"] = "pid1"
				} else {
					p["role"] = "member"
				}
				alive[pid] = ticks
				processes = append(processes, p)
			}
		}
		pop := "populated 0"
		if len(alive) > 0 {
			pop = "populated 1"
		}
		must(strings.Contains("\n"+read(t.dir+"/cgroup.events")+"\n", "\n"+pop+"\n") && ino(t.dir) == t.inode, "populated_mismatch")
	}
	for pid, ticks := range t.old {
		if current, same := alive[pid]; same {
			must(current == ticks, "pid_reused_in_group")
			continue
		}
		_, err := os.Stat("/proc/" + strconv.Itoa(pid) + "/stat")
		if os.IsNotExist(err) {
			continue
		}
		state, _, now := stat(pid)
		must(now != ticks || state == "Z" || state == "X", "lost_process")
	}
	item["processes"] = processes
	item["running"] = len(alive) > 0
	t.old = alive
	return item
}
func sample(kind string, fn func(obj) []obj) (ok bool) {
	m := obj{"probe": kind, "state": "UNKNOWN", "rc": nil, "error": nil}
	stamp(m, "start")
	defer func() {
		if e := recover(); e != nil {
			if why, safe := e.(string); safe {
				m["error"] = why
			} else {
				m["error"] = "observer_error"
			}
		}
		stamp(m, "end")
		emit(m)
	}()
	items := fn(m)
	m["items"] = items
	m["rc"] = 0
	m["state"] = "ABSENT"
	for _, item := range items {
		if item["running"] == true {
			m["state"] = "PRESENT"
		}
	}
	return true
}
// This bounded child runs in the observer namespace. It has no application
// cgroup. Use the same /proc stat parser and monotonic clock as for app PIDs.
func witness() {
	ok := sample("witness", func(m obj) []obj {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sleep", "1")
		stamp(m, "launch")
		must(cmd.Start() == nil, "witness_start")
		stamp(m, "started")
		defer func() {
			cancel()
			if cmd.ProcessState == nil {
				cmd.Wait()
			}
		}()
		pid := cmd.Process.Pid
		m["pid"], m["requested_ns"], m["role"] = pid, time.Second.Nanoseconds(), "technical"
		var points []obj
		var identity string
		for {
			pt := obj{}
			stamp(pt, "start")
			state, ppid, ticks := stat(pid)
			stamp(pt, "end")
			if identity == "" {
				identity = ticks
				m["start_ticks"] = identity
			}
			must(ppid == strconv.Itoa(os.Getpid()) && identity == ticks, "witness_pid_reuse")
			pt["state"], pt["start_ticks"] = state, ticks
			points = append(points, pt)
			m["points"] = points
			if state == "Z" || state == "X" {
				break
			}
			must(ctx.Err() == nil, "witness_timeout")
			time.Sleep(50 * time.Millisecond)
		}
		must(cmd.Wait() == nil && len(points) >= 2, "witness_exit")
		stamp(m, "wait")
		_, err := os.Stat("/proc/" + strconv.Itoa(pid) + "/stat")
		must(os.IsNotExist(err), "witness_lingering")
		return []obj{}
	})
	must(ok, "witness_failure")
}

func pollCRI() {
	var found []container
	ok := sample("cri", func(m obj) []obj {
		var r struct {
			Containers              []container
			Continue, NextPageToken string
		}
		cri(m, &r, "ps", "--label", "io.kubernetes.pod.namespace="+ns, "-o", "json")
		must(r.Containers != nil && r.Continue == "" && r.NextPageToken == "", "cri_incomplete")
		items := []obj{}
		for _, c := range r.Containers {
			if c.check() {
				items = append(items, c.item())
				found = append(found, c)
			}
		}
		return items
	})
	if !ok {
		return
	}
	for _, c := range found {
		bound.RLock()
		_, seen := targets[c.ID]
		bound.RUnlock()
		if !seen {
			sample("bind", func(m obj) []obj {
				m["target"] = c.item()
				t := bind(m, c)
				item := t.sample()
				must(item["running"] == true, "inactive_binding")
				bound.Lock()
				targets[c.ID] = t
				bound.Unlock()
				return []obj{item}
			})
		}
	}
}
func pollLinux() {
	sample("linux", func(m obj) []obj {
		read(cg + "/cgroup.controllers")
		read("/proc/self/stat")
		bound.RLock()
		defer bound.RUnlock()
		items := []obj{}
		for _, t := range targets {
			items = append(items, t.sample())
		}
		return items
	})
}
func main() {
	if len(os.Args) != 6 {
		os.Exit(2)
	}
	ns, attempt, host = os.Args[1], os.Args[2], os.Args[3]
	real, err := os.Hostname()
	must(err == nil && real == host && strings.HasPrefix(host, "trg-"), "node_mismatch")
	duration := pos(os.Args[4])
	must(duration <= 600 && strings.HasPrefix(ns, "trg-"), "scope")
	for _, d := range strings.Split(os.Args[5], ",") {
		must(len(d) == 71 && shaRE.MatchString(d), "digest")
		known[d] = true
	}
	boot = read("/proc/sys/kernel/random/boot_id")
	witness()
	stop := make(chan struct{})
	go func() {
		defer close(stop)
		scan := bufio.NewScanner(os.Stdin)
		for scan.Scan() {
			if scan.Text() == "stop" {
				return
			}
			if strings.HasPrefix(scan.Text(), "sync-") {
				m := obj{"probe": "sync", "key": scan.Text(), "rc": 0, "error": nil, "state": "OK"}
				stamp(m, "start")
				stamp(m, "end")
				emit(m)
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, fn := range []func(){pollCRI, pollLinux} {
		wg.Add(1)
		go func(run func()) {
			defer wg.Done()
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			for {
				run()
				select {
				case <-ticker.C:
				case <-stop:
					return
				case <-ctx.Done():
					return
				}
			}
		}(fn)
	}
	wg.Wait()
	if ctx.Err() != nil {
		os.Exit(4)
	}
}
