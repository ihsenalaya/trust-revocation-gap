// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"errors"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"testing"
)

type pgReads struct {
	client.Client
	original *core.Pod
	next     string
	n        int
}

func (p *pgReads) Get(ctx context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	p.n++
	if key != client.ObjectKeyFromObject(p.original) {
		return errors.New("wrong key")
	}
	missing := func(name string) error { return apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, name) }
	switch p.next {
	case "missing":
		return missing(key.Name)
	case "wrong":
		return missing("another-pod")
	case "error":
		return apierrors.NewServiceUnavailable("test only")
	case "later":
		if p.n > 1 {
			return missing(key.Name)
		}
	}
	x := obj.(*core.Pod)
	*x = *p.original.DeepCopy()
	if p.next == "replaced" {
		x.UID = "another"
	}
	if p.next == "foreign" {
		x.OwnerReferences = nil
	}
	return nil
}
func TestPGAcknowledgementIsNotAbsence(t *testing.T) {
	_, _, pod := pcObjects()
	for _, x := range []struct {
		name string
		n    int
		pass bool
	}{
		{"missing", 1, true}, {"later", 2, true}, {"wrong", 1, false}, {"replaced", 1, false},
		{"foreign", 1, false}, {"error", 1, false}, {"still-live", 5, false},
	} {
		t.Run(x.name, func(t *testing.T) {
			r := &pgReads{original: pod, next: x.name}
			c := control31{Client: r}
			err := c.pgAccepted(context.Background(), "test", pod)
			if (err == nil) != x.pass || r.n != x.n {
				t.Fatal(err, r.n)
			}
		})
	}
}
