//go:build linux

package main

import (
 "os"
 "time"

 "golang.org/x/sys/unix"
)

// The agent has one writer. Readers share this directory inode read-only.
// An OFD write lock on the signed file is a separate, revocable liveness
// veto. No reader can acquire it through the read-only mount.
type publication23 struct {
 held *os.File
 live *os.File
}

func (p *publication23) forget() {
 if p.live!=nil {p.live.Close();p.live=nil}
}
func (p *publication23) release() {
 if p.held!=nil {p.held.Close();p.held=nil}
}

func lock23(dir *os.File) error {
 stop:=time.Now().Add(10*time.Millisecond)
 for {
  e:=unix.Flock(int(dir.Fd()),unix.LOCK_EX|unix.LOCK_NB)
  if e==nil {return nil}
  if e!=unix.EWOULDBLOCK || !time.Now().Before(stop){return e}
  time.Sleep(250*time.Microsecond)
 }
}

func (p *publication23) begin(root string)error{
 if p.held!=nil{return reject}
 d,e:=os.Open(root)
 if e!=nil{return e}
 var meta unix.Stat_t
 if unix.Fstat(int(d.Fd()),&meta)!=nil || meta.Mode&unix.S_IFMT!=unix.S_IFDIR || meta.Uid!=0 || meta.Mode&0777!=0755 || lock23(d)!=nil {
  d.Close();return reject
 }
 p.held=d
 return nil
}

// Issued only after the rename has been synced. The old file loses its
// writer lock before a map transition, even if a process crashes mid-cycle.
func (p *publication23) publish(f *os.File) error {
 l:=unix.Flock_t{Type:unix.F_WRLCK, Whence:0, Start:0, Len:0}
 if unix.FcntlFlock(f.Fd(),unix.F_OFD_SETLK,&l)!=nil{return reject}
 p.forget()
 p.live=f
 return nil
}

func (p *publication23) Write(data []byte) (int,error) {
 if e:=write23(permitDir,data,p);e!=nil{p.forget();return 0,e}
 return len(data),nil
}

