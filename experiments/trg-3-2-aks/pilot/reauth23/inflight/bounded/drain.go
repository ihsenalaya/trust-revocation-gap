package main

import (
 "os"
 "time"

 "golang.org/x/sys/unix"
)

// Called only for a grant. A withdrawal still calls forget and q.replace
// directly. Never retain the exclusive directory lock while waiting for an
// in-flight reader, which needs the directory to verify and commit.
func lockRenewal(dir, live *os.File) error {
 if live == nil { return lock23(dir) }
 start := time.Now()
 drain := start.Add(5*time.Millisecond)
 stop := start.Add(10*time.Millisecond)
 for {
  err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
  if err == nil {
   // The directory excludes new reservations. With a stalled client, use
   // the original safe transition even when an advisory lock remains.
   if !time.Now().Before(drain) { return nil }
   err = unix.Flock(int(live.Fd()), unix.LOCK_EX|unix.LOCK_NB)
   if err == nil { return unix.Flock(int(live.Fd()),unix.LOCK_UN) }
   if unlock := unix.Flock(int(dir.Fd()),unix.LOCK_UN); unlock != nil {return unlock}
  }
  if err != unix.EWOULDBLOCK || !time.Now().Before(stop) {return err}
  time.Sleep(250*time.Microsecond)
 }
}
