package main

import (
	"net/http/httptest"
	"testing"
	"time"
	"trg31/agent/fence32"
)

func TestHTTPContract(t *testing.T) {
	if period != int64(250*time.Millisecond) || timeout != int64(180*time.Millisecond) || appPort != "8080" || count != 320 || len(arms) != 16 || len(controls) != 4 {
		t.Fatal("plan")
	}
	for k, v := range arms {
		if !runRE.MatchString(k) || v != "TRG32" && v != "NeuVector" {
			t.Fatal(k)
		}
	}
	if runRE.MatchString("trg32-link-a-01") {
		t.Fatal("historical name")
	}
}
func TestHTTPHealth(t *testing.T) {
	pod = "local"
	defer func() { pod = "" }()
	for _, closeConn := range []bool{false, true} {
		r := httptest.NewRequest("GET", "http://localhost:8080/", nil)
		r.Close = closeConn
		w := httptest.NewRecorder()
		reply(w, r)
		if (w.Code == 200) != closeConn || (closeConn && w.Body.String() != "local\n") {
			t.Fatal("response")
		}
	}
}
func TestNoWithdrawalOnControls(t *testing.T) {
	run = "nv32h-04-2"
	defer func() { run = "" }()
	before := fence32.Record{State: "TRUSTED"}
	if transition(before, fence32.Record{State: "REVOKED"}) || !transition(before, before) {
		t.Fatal("control")
	}
}
