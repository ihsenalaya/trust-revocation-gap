//go:build ignore

// Diagnostic du 31 décembre 2026 : rejoue les étapes privilégiées de l agent et affiche chaque erreur.
// Construit avec go.mod et go.sum de enforcer/ (cilium/ebpf v0.22.0). Hors de la construction du dépôt.

package main

import (
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Diagnostic only: replays each privileged step of the agent and prints its error.
func main() {
	spec, e := ebpf.LoadCollectionSpec("/tmp/trg31.o")
	fmt.Println("spec:", e)
	if e != nil {
		os.Exit(1)
	}
	coll, e := ebpf.NewCollection(spec)
	fmt.Printf("collection: %+v\n", e)
	if e != nil {
		os.Exit(1)
	}
	defer coll.Close()
	dir := "/sys/fs/bpf/trgdiag"
	fmt.Println("mkdir:", os.Mkdir(dir, 0700))
	defer os.RemoveAll(dir)
	for n, m := range coll.Maps {
		fmt.Println("pin map", n, m.Pin(dir+"/"+n))
	}
	cg, e := os.Open("/sys/fs/cgroup")
	fmt.Println("open cgroup:", e)
	self := os.Args[1]
	own, e := os.Open(self)
	fmt.Println("open own cgroup:", e)
	_ = cg
	l, e := link.AttachRawLink(link.RawLinkOptions{Target: int(own.Fd()), Program: coll.Programs["trg31_egress"], Attach: ebpf.AttachCGroupInetEgress})
	fmt.Println("attach:", e)
	if e != nil {
		return
	}
	defer l.Close()
	fmt.Println("pin link:", l.Pin(dir+"/link"))
	inf, e := l.Info()
	fmt.Println("link info:", e)
	if e == nil {
		p, e := ebpf.NewProgramFromID(inf.Program)
		fmt.Println("program from id:", e)
		if e == nil {
			p.Close()
		}
	}
}
