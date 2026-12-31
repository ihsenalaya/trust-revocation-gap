// Input of extract.py. Test-only writer. The grant store, readback, fence,
// signed-file publisher and apply() are copied verbatim from the built agent.
package main

import (
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/sha256"
 "encoding/base64"
 "encoding/json"
 "errors"
 "fmt"
 "net"
 "os"
 "path/filepath"
 "strings"
 "time"

 "github.com/cilium/ebpf"
 "golang.org/x/sys/unix"
)

const permitDir = "/app-auth"
const permitName = "permit.json"
var reject = errors.New("publication refused")
type pins struct {policy *ebpf.Map; readOnly bool}
type service struct {
 publication23 publication23
 key ed25519.PrivateKey
 boot string
 baseline uint64
}
func must(e error) { if e != nil { panic(e) } }
func enc(v any) []byte { b,e:=json.Marshal(v);must(e);return b }
func env(k string) string {v:=os.Getenv(k); if v=="" {panic(k)};return v}
func (s *service) log(v any) {
 b:=enc(v)
 fmt.Printf("%s %s\n",base64.StdEncoding.EncodeToString(b),base64.StdEncoding.EncodeToString(ed25519.Sign(s.key,b)))
}

// This isolated fixture signs only test permits. It cannot issue production grants.
// Make the disputed interval reproducible between real kernel readback and signing.
func (s *service) emit(q *pins,l lease,hi uint64,updated bool,reason string) error {
 if !updated || hi==0 {return reject}
 if l.Generation>1 && l.Grant==1 {time.Sleep(8*time.Millisecond)}
 var read lease
 if e:=q.policy.Lookup(uint32(0),&read);e!=nil || l!=read{return reject}
 record:=fmt.Sprintf("%x",sha256.Sum256(enc(read)))
 payload:=enc(map[string]any{
  "schema":"trg32-agent/v1","run":"sync21","session":env("POD"),
  "seq":l.Generation,"generation":l.Generation,"boot_id":s.boot,
  "image":env("IMAGE"),"pod_uid":env("POD"),"node":env("NODE"),
  "workload_uid":"sync21-fixture","assessment_uid":"sync21-renewals",
  "cgroup_id":l.Parent,"app_cgroup_id":l.Child,"boot_ns":bootTime(),
  "record_sha256":record,"reason":reason,"allow":l.Grant==1,"applied":true,
  "pending":false,"expired":bootTime()>=l.Deadline,"deadline_boot_ns":l.Deadline,
  "decided_at_ns":l.Issued,"expires_at_ns":l.Expires,
 })
 packet:=append(enc(map[string]any{"payload":payload,"schema":"trg32-agent/v1",
  "signature":ed25519.Sign(s.key,payload)}),'\n')
 start:=mono()
 if _,e:=s.publication23.Write(packet);e!=nil{return e}
 finish:=mono()
 if e:=q.policy.Lookup(uint32(0),&read);e!=nil || l!=read{return reject}
 // Public receipt contains no Pod identifiers or operational authorizations.
 s.log([]any{"map",read.Generation,read.Grant,read.ActiveLo,hi,start,finish,mono(),record})
 return nil
}
func main(){
 must(os.Chmod(permitDir,0755))
 boot,e:=os.ReadFile("/proc/sys/kernel/random/boot_id");must(e)
 var st unix.Stat_t
 must(unix.Stat("/sys/fs/cgroup",&st))
 pub,key,e:=ed25519.GenerateKey(rand.Reader);must(e)
 s:=service{key:key,boot:strings.TrimSpace(string(boot))}
 defer s.publication23.forget()
 m,e:=ebpf.NewMap(&ebpf.MapSpec{Name:"trg_sync21",Type:ebpf.Hash,KeySize:4,ValueSize:464,MaxEntries:1,Flags:unix.BPF_F_RDONLY_PROG})
 must(e)
 defer m.Close()
 q:=pins{policy:m}
 var last lease
 must(m.Update(uint32(0),&last,ebpf.UpdateNoExist))
 bind,e:=net.Listen("tcp4","127.0.0.1:19021");must(e)
 defer bind.Close()
 conn,e:=bind.Accept();must(e)
 defer conn.Close()
 must(conn.SetDeadline(time.Now().Add(151*time.Second)))
 var ping [1]byte
 _,e=conn.Read(ping[:]);must(e)
 if ping[0]!='S' {panic("unexpected peer")}
 s.baseline=mono()+500000000
 pk:=base64.StdEncoding.EncodeToString(pub)
 fmt.Println("key",pk)
 s.log([]any{"start",s.baseline,"hash",464,31,534,250000000,8000000})
 step:=func(g uint64,allow uint64,why string){
  l:=lease{Version:1,Generation:g,Grant:allow,Parent:st.Ino,Child:st.Ino,
   Deadline:bootTime()+11000000000,Issued:uint64(time.Now().UnixNano())}
  l.Expires=l.Issued+11000000000
  must(s.apply(&q,last,l,why,context.Background()))
  must(m.Lookup(uint32(0),&last))
  if last.Generation!=g || last.Grant!=allow {panic("generation mismatch")}
 }
 step(1,1,"trusted")
 _,e=fmt.Fprintf(conn,"%s %d\n",pk,s.baseline);must(e)
 for i:=1;i<=31;i++{
  time.Sleep(time.Duration(int64(s.baseline+uint64(i)*4000000000-2000000)-int64(mono())))
  step(uint64(i+1),1,"trusted")
 }
 _,e=conn.Read(ping[:]);must(e)
 if ping[0]!='D' {panic("no traffic completion")}
 step(33,0,"denied")
 _,e=conn.Write([]byte("X"));must(e)
 _,e=conn.Read(ping[:]);must(e)
 if ping[0]!='Z' {panic("no negative control")}
 s.publication23.forget()
 must(m.Close())
 s.log([]any{"closed",mono()})
}
