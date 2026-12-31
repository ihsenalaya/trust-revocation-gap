//go:build linux

package main

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestListingReview32(t *testing.T) {
	missing := &os.PathError{Op: "readdirent", Err: unix.ENOENT}
	for _, tc := range []struct {
		links uint64
		count int
		err   error
		name  string
	}{
		{2, 0, missing, "review.readdir_enoent"},
		{2, 1, missing, "review.readdir_error"},
		{2, 0, &os.PathError{Op: "open", Err: unix.ENOENT}, "review.readdir_error"},
		{2, 0, unix.ENOENT, "review.readdir_error"},
		{2, 0, unix.EACCES, "review.readdir_error"},
		{2, 0, unix.EIO, "review.readdir_error"},
		{2, 1, nil, "review.not_empty"},
		{2, 0, nil, "review.empty"},
		{3, 0, missing, "review.links"},
	} {
		stage, err := listing32(tc.links, tc.count, tc.err)
		if stage != tc.name || (err == nil) != (stage == "review.empty") {
			t.Fatal("incorrect directory classification")
		}
		if _, final := retained32(err); final == nil {
			t.Fatal("diagnosis cannot retire a pin")
		}
	}
}

func TestLeaseReview32(t *testing.T) {
	l := lease{Parent: 31, Grant: 1, Deadline: 200}
	if expired32(30, l, 200) || expired32(31, l, 199) || !expired32(31, l, 200) {
		t.Fatal("identity or deadline")
	}
	l.Pending = 1
	if expired32(31, l, 210) {
		t.Fatal("pending lease")
	}
	l.Pending = 0
	l.Grant = 3
	if expired32(31, l, 210) {
		t.Fatal("unknown grant")
	}
	l.Grant = 0
	if !expired32(31, l, 210) {
		t.Fatal("withdrawn")
	}
}
