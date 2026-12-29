// SPDX-License-Identifier: Apache-2.0
//go:build linux

// Read-only companion. No host paths, pod credentials, socket listeners,
// privileged operations or arbitrary network destinations.
package main

import (
 "context"
 "crypto/rand"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "math"
 "net/http"
 "os"
 "os/signal"
 "strconv"
 "strings"
 "syscall"
 "time"

 "golang.org/x/sys/unix"
)

const endpoint = "http://127.0.0.1:9090/metrics"
const bodyLimit = 8192
const cadence int64 = 1000000000
var rejected = errors.New("unverified sample")

// Keep each value as its canonical decimal string. Never round a uint64
// through a JSON float64 and never interpolate labels from a remote endpoint.
var fields = []string{
 "up", "bound_pods", "allowed_pods", "lease_seconds", "queue_depth",
 "events_total{result=\"allow\"}", "events_total{result=\"deny\"}", "events_total{result=\"error\"}",
 "packets_total{direction=\"ingress\"}", "drops_total{direction=\"ingress\"}",
 "packets_total{direction=\"egress\"}", "drops_total{direction=\"egress\"}",
}

type metrics map[string]string

func decode(body []byte) (metrics,error) {
 if len(body)==0 || len(body)>bodyLimit || body[len(body)-1]!='\n' {return nil,rejected}
 lines:=strings.Split(string(body[:len(body)-1]),"\n")
 if len(lines)!=len(fields){return nil,rejected}
 data:=metrics{}
 for _,line:=range lines{
  key,value,ok:=strings.Cut(line," ")
  name,okPrefix:=strings.CutPrefix(key,"trg31_agent_")
  if !ok || !okPrefix || data[name]!="" || value==""{return nil,rejected}
  data[name]=value
 }
 var numbers [12]uint64
 for i,name:=range fields{
  s,ok:=data[name]
  if !ok{return nil,rejected}
  if name=="lease_seconds"{
   n,e:=strconv.ParseFloat(s,64)
   if e!=nil || math.IsInf(n,0) || math.IsNaN(n) || math.Signbit(n) || n>12 ||
       strconv.FormatFloat(n,'f',9,64)!=s{return nil,rejected}
   continue
  }
  n,e:=strconv.ParseUint(s,10,64)
  if e!=nil || strconv.FormatUint(n,10)!=s{return nil,rejected}
  numbers[i]=n
 }
 if numbers[0]>1 || numbers[2]>numbers[1] || numbers[9]>numbers[8] || numbers[11]>numbers[10]{return nil,rejected}
 return data,nil
}

func decreased(old,new metrics)bool{
 if old==nil || new==nil{return false}
 for _,k:=range fields[5:]{
  a,_:=strconv.ParseUint(old[k],10,64)
  b,_:=strconv.ParseUint(new[k],10,64)
  if b<a{return true}
 }
 return false
}

func localClient() *http.Client {
 return &http.Client{Timeout:600*time.Millisecond,
  Transport:&http.Transport{Proxy:nil,DisableCompression:true,DisableKeepAlives:true,MaxResponseHeaderBytes:4096,
   MaxConnsPerHost:1,ResponseHeaderTimeout:400*time.Millisecond},
  CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
}
func scrape(ctx context.Context,c *http.Client)(metrics,string){
 r,e:=http.NewRequestWithContext(ctx,http.MethodGet,endpoint,nil)
 if e!=nil{return nil,"request"}
 response,e:=c.Do(r)
 if e!=nil{return nil,"transport"}
 defer response.Body.Close()
 if response.StatusCode!=http.StatusOK{return nil,"status"}
 body,e:=io.ReadAll(io.LimitReader(response.Body,bodyLimit+1))
 if e!=nil{return nil,"read"}
 if len(body)>bodyLimit{return nil,"oversize"}
 data,e:=decode(body)
 if e!=nil{return nil,"schema"}
 return data,"ok"
}

func mono()(int64,error){
 var t unix.Timespec
 if unix.ClockGettime(unix.CLOCK_MONOTONIC,&t)!=nil || t.Nano()<=0{return 0,rejected}
 return t.Nano(),nil
}
type ordering struct{
 origin,lastEnd int64
 last uint64
}
func (o *ordering) record(start,end int64)(slot,missed uint64,err error){
 if o.origin<=0 || start<o.origin || start<o.lastEnd || end<start{return 0,0,rejected}
 slot=1+uint64((start-o.origin)/cadence)
 if slot<=o.last{return 0,0,rejected}
 missed=slot-o.last-1
 o.last=slot
 o.lastEnd=end
 return slot,missed,nil
}
type sample struct{
 Event string `json:"event"`
 Session string `json:"session"`
 Slot uint64 `json:"slot"`
 Missed uint64 `json:"missed"`
 Due int64 `json:"due_mono_ns"`
 Start int64 `json:"start_mono_ns"`
 End int64 `json:"end_mono_ns"`
 UTC int64 `json:"utc_ns"`
 Lo int64 `json:"mono_lo_ns"`
 Hi int64 `json:"mono_hi_ns"`
 Status string `json:"status"`
 Values metrics `json:"values"`
}
func run(ctx context.Context,out *json.Encoder)error{
 var entropy [16]byte
 if _,e:=rand.Read(entropy[:]);e!=nil{return e}
 session:=hex.EncodeToString(entropy[:])
 c:=localClient()
 origin,e:=mono()
 if e!=nil{return e}
 order:=ordering{origin:origin}
 if e=out.Encode(map[string]any{"event":"start","session":session,"origin_mono_ns":origin,"period_ns":cadence});e!=nil{return e}
 var old metrics
 var lost,failed,resets uint64
 for ctx.Err()==nil{
  now,e:=mono()
  if e!=nil || now<order.lastEnd{return rejected}
  due:=origin+int64(order.last)*cadence
  if now<due{
   timer:=time.NewTimer(time.Duration(due-now))
   select{case <-timer.C:case <-ctx.Done():timer.Stop()}
   continue
  }
  utc:=time.Now().UnixNano()
  hi,e:=mono()
  if e!=nil || hi<now{return rejected}
  values,status:=scrape(ctx,c)
  end,e:=mono()
  if e!=nil || end<hi{return rejected}
  slot,missed,e:=order.record(now,end)
  if e!=nil{return e}
  lost+=missed
  if values==nil{
   failed++
  }else{
   if decreased(old,values){resets++;status="counter_decrease"}
   old=values
  }
  s:=sample{"sample",session,slot,missed,origin+int64(slot-1)*cadence,now,end,utc,now,hi,status,values}
  if e=out.Encode(s);e!=nil{return e}
 }
 return out.Encode(map[string]any{"event":"stop","session":session,"last_slot":order.last,
  "missed":lost,"failed":failed,"counter_decreases":resets})
}
func main(){
 if len(os.Args)!=1{os.Exit(64)}
 ctx,stop:=signal.NotifyContext(context.Background(),syscall.SIGTERM,syscall.SIGINT)
 defer stop()
 if run(ctx,json.NewEncoder(os.Stdout))!=nil{
  fmt.Fprintln(os.Stderr,"trg-collect: incomplete session")
  os.Exit(1)
 }
}
