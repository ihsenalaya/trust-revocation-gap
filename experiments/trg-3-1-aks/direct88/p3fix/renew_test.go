// SPDX-License-Identifier: Apache-2.0
package controller

import (
 "context"
 "errors"
 "strings"
 "sync/atomic"
 "testing"
 "time"

 netv1 "k8s.io/api/networking/v1"
 apierrors "k8s.io/apimachinery/pkg/api/errors"
 "sigs.k8s.io/controller-runtime/pkg/client"
 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

func TestP3FixGrant(t *testing.T){
 base:=time.Unix(100,0).UTC()
 old:=record31{Generation:9,Version:17,Issued:base.Add(-20*time.Second),Decided:base.Add(-19*time.Second),
   Expires:base.Add(-8*time.Second),KeyPin:strings.Repeat("a",64),Digest:strings.Repeat("b",64),State:v.TrustStateTrusted}
 x:=old
 x.Generation++
 x.Version++
 x.Issued=base
 x.Decided=base.Add(time.Millisecond)
 x.Expires=base.Add(lease31)
 x.Digest=strings.Repeat("c",64)
 now:=x.Expires.Add(-fixGuard-time.Nanosecond)
 if !fixFresh(old,x,base,now){t.Fatal("fresh renewal")}
 if fixFresh(old,x,base,now.Add(time.Nanosecond)){t.Fatal("boundary")}
 for i,bad:=range []func(*record31){
  func(z *record31){z.Generation++},func(z *record31){z.Version--},
  func(z *record31){z.Expires=z.Expires.Add(time.Nanosecond)},
  func(z *record31){z.Issued=z.Issued.Add(-time.Nanosecond)},
  func(z *record31){z.Binding.WorkloadUID="other"},
  func(z *record31){z.KeyPin=strings.Repeat("e",64)},func(z *record31){z.State=v.TrustStateRevoked},
  func(z *record31){z.Decided=now.Add(time.Nanosecond)},
 }{
  change:=x;bad(&change)
  if fixFresh(old,change,base,now){t.Fatalf("invalid renewal %d",i)}
 }
}

func TestP3FixBounded(t *testing.T){
 for _,row:=range [][2]int{{40,1},{80,2},{40,6},{80,6}}{
  var active atomic.Int32
  seen:=make([]atomic.Int32,row[0])
  e:=fixBulk(context.Background(),row[0],row[1],func(i int)error{
   if active.Add(1)>int32(row[1]){return errors.New("concurrency")}
   defer active.Add(-1)
   seen[i].Add(1)
   time.Sleep(time.Microsecond)
   return nil
  })
  if e!=nil||active.Load()!=0{t.Fatal("drain",e)}
  for i:=range seen{if seen[i].Load()!=1{t.Fatal("coverage")}}
 }
 err:=errors.New("stop")
 if !errors.Is(fixBulk(context.Background(),80,2,func(i int)error{return err}),err){t.Fatal("hidden error")}
}

func TestP3FixListScope(t *testing.T){
 ctx:=context.Background()
 s:=fixView{np:&netv1.NetworkPolicyList{}}
 k:=client.ObjectKey{Namespace:fixNS,Name:"trustgap-quarantine-pf-01-00"}
 read:=func()error{return s.Get(ctx,k,&netv1.NetworkPolicy{})}
 if e:=read();e==nil||apierrors.IsNotFound(e){t.Fatal("missing RV")}
 s.np.ResourceVersion="1"
 s.np.Continue="x"
 if e:=read();e==nil||apierrors.IsNotFound(e){t.Fatal("partial list")}
 s.np.Continue=""
 if !apierrors.IsNotFound(read()){t.Fatal("confirmed absence")}
 s.np.Items=[]netv1.NetworkPolicy{{}}
 s.np.Items[0].Name=k.Name
 if e:=read();e==nil||apierrors.IsNotFound(e){t.Fatal("policy present")}
 k.Namespace="other"
 if e:=read();e==nil||apierrors.IsNotFound(e){t.Fatal("foreign scope")}
}
