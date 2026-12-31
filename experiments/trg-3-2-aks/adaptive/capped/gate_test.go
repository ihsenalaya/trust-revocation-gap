// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

type evidence88D struct {
	starts []time.Time
	ends   []time.Time
}

func (s *evidence88D) Do(_ *http.Request) (*http.Response, error) {
	s.starts = append(s.starts, time.Now())
	time.Sleep(time.Millisecond * 6)
	s.ends = append(s.ends, time.Now())
	if len(s.starts) == 1 {
		return nil, errors.New("source failure")
	}
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}
func TestAdaptive88DDelivery(t *testing.T) {
	gap := time.Millisecond * 12
	bob := &evidence88D{}
	s := sourceMany{bob, slot88D(gap), &countersMany{}, "native", "Low", 8}
	r, _ := http.NewRequestWithContext(context.WithValue(context.Background(), dispatchID{}, "test"), http.MethodGet, "http://127.0.0.1/", nil)
	for i := 0; i < 4; i++ {
		_, e := s.Do(r)
		if (e != nil) != (i == 0) {
			t.Fatal("lost error")
		}
		if i > 0 && bob.starts[i].Sub(bob.ends[i-1]) < gap {
			t.Fatal("early source")
		}
	}
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	if _, e := s.Do(r.WithContext(ctx)); e == nil || len(bob.starts) != 4 || s.counter.calls.Load() != 4 || s.counter.bad.Load() != 1 {
		t.Fatal("cancellation")
	}
}
