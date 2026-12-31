//go:build linux

package main

import (
 "os"
 "testing"

 "golang.org/x/sys/unix"
)

func TestDirectory23(t *testing.T){
 root:=t.TempDir()
 reader,e:=os.Open(root);if e!=nil{t.Fatal(e)}
 defer reader.Close()
 if unix.Flock(int(reader.Fd()),unix.LOCK_SH|unix.LOCK_NB)!=nil{t.Fatal("reader")}
 d,e:=os.Open(root);if e!=nil{t.Fatal(e)}
 defer d.Close()
 if lock23(d)==nil{t.Fatal("exclusive under reader")}
 reader.Close()
 if lock23(d)!=nil{t.Fatal("exclusive")}
}

func TestLive23(t *testing.T) {
 f,e:=os.CreateTemp(t.TempDir(),"test");if e!=nil{t.Fatal(e)}
 r,e:=os.Open(f.Name());if e!=nil{t.Fatal(e)}
 defer r.Close()
 p:=publication23{}
 locked:=func()bool{
  l:=unix.Flock_t{Type:unix.F_RDLCK}
  return unix.FcntlFlock(r.Fd(),unix.F_OFD_GETLK,&l)==nil && l.Type==unix.F_WRLCK && l.Pid==-1
 }
 if locked()||p.publish(f)!=nil||!locked(){t.Fatal("marker")}
 p.forget()
 if locked()||p.publish(r)==nil{t.Fatal("read-only or dead agent")}
}
