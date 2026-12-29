package scheduling

import (
 "testing"
 "time"
 "math"
 v1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

// Test des intervalles retournés par le code natif. Aucun appel ni client du cluster.
func TestOfferedLoad(t *testing.T) {
 for _, budget := range []int{120,180} {
  tight, loose:=time.Duration(720/budget)*time.Second,time.Duration(1080/budget)*time.Second
  for _, tau := range []time.Duration{tight,loose} {
   for _, strategy:=range []Strategy{PeriodicUniform,Adaptive} {
    rate:=0.0
    for _, c:=range []v1.Criticality{v1.CriticalityHigh,v1.CriticalityMedium,v1.CriticalityLow} {
     got:=NextDue(strategy,tau,c,0,loose)
     if got>tau || got<=0 {t.Fatal(got)}
     rate+=240/got.Seconds()
    }
    expected:=float64(budget)
    if strategy==Adaptive && tau==tight {expected*=10.0/9}
    if strategy==PeriodicUniform && tau==loose {expected*=2.0/3}
    t.Logf("budget=%d tau=%s %s rate=%.6f",budget,tau,strategy,rate)
    if math.Abs(rate-expected)>1e-6 {t.Fatal(rate,expected)}
   }
  }
 }
}

