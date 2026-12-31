//go:build linux

package main

import (
	"context"
	"testing"
	"time"
)

func TestWake21Gate(t *testing.T) {
	l := lease{Generation:37}
	allow, pending := l, l
	allow.Grant, pending.Pending = 1, 1
	for _, r := range []string{"denied","decision_rejected"} {
		if !eligible21(true,l,r,nil) || eligible21(false,l,r,nil) || eligible21(true,l,r,reject) ||
			eligible21(true,allow,r,nil) || eligible21(true,pending,r,nil) || eligible21(true,lease{},r,nil) {
			t.Fatal("signed denial gate")
		}
	}
	for _, r := range []string{"gate_deny","trusted","decision_unavailable","absent","api_unavailable","startup","shutdown"} {
		if eligible21(true,l,r,nil) {
			t.Fatal("foreign trigger")
		}
	}
}

func TestWake21Timing(t *testing.T) {
	ctx := context.Background()
	no := func(context.Context) error { t.Fatal("unexpected observation"); return nil }
	now := time.Now()
	first := firstSlot32(now)
	if first.Nanosecond()!=650000000 || first.Add(-wakeLead21).Nanosecond()!=125000000 {
		t.Fatal("anchor")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	short, done := context.WithDeadline(ctx,now.Add(50*time.Millisecond))
	defer done()
	if wake21(ctx,now.Add(time.Second),false,no)!=nil ||
		wake21(canceled,now.Add(time.Second),true,no)!=nil ||
		wake21(short,now.Add(time.Second),true,no)!=nil ||
		wake21(ctx,now.Add(time.Millisecond),true,no)!=nil {
		t.Fatal("budget")
	}
	calls:=0
	tick:=time.Now().Add(wakeLead21+time.Millisecond)
	var inner context.Context
	result:=wake21(ctx,tick,true,func(call context.Context)error{
		inner=call
		calls++
		end,ok:=call.Deadline()
		if !ok || end!=tick.Add(-tickGuard32) || call.Err()!=nil || time.Now().Before(tick.Add(-wakeLead21)){
			t.Fatal("timing")
		}
		return reject
	})
	if result!=reject || calls!=1 || inner.Err()==nil {
		t.Fatal("failure or cancellation lost")
	}
}
