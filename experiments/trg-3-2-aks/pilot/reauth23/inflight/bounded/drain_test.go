package main

import (
 "os"
 "testing"
 "time"
 "golang.org/x/sys/unix"
)
func TestOldHintCannotBlockForever(t *testing.T) {
 path:=t.TempDir()
 if err:=os.Chmod(path,0755);err!=nil {t.Fatal(err)}
 f,err:=os.CreateTemp(path,"permit")
 if err!=nil {t.Fatal(err)}
 r,err:=os.Open(f.Name());if err!=nil {t.Fatal(err)}
 defer r.Close()
 p:=publication23{}
 if p.publish(f)!=nil || unix.Flock(int(r.Fd()),unix.LOCK_SH)!=nil {t.Fatal("hint")}
 d,err:=os.Open(path);if err!=nil {t.Fatal(err)}
 defer d.Close()
 start:=time.Now()
 if lockRenewal(d,p.live)!=nil {t.Fatal("stalled request blocked renewal")}
 if time.Since(start)<5*time.Millisecond {t.Fatal("did not wait")}
 if unix.Flock(int(d.Fd()),unix.LOCK_UN)!=nil {t.Fatal("release")}

 p.forget()
 l:=unix.Flock_t{Type:unix.F_RDLCK}
 if unix.FcntlFlock(r.Fd(),unix.F_OFD_GETLK,&l)!=nil || l.Type!=unix.F_UNLCK {t.Fatal("authority persisted")}
 if lockRenewal(d,nil)!=nil {t.Fatal("withdrawal blocked")}
 p.release()
}
