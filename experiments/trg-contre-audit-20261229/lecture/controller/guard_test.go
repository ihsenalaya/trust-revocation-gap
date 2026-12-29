// Strictly for the in-memory comparison. Never registered with a manager.
package controller

import (
	"context"
	"errors"
	net "k8s.io/api/networking/v1"
	apierr "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type checkedPolicy struct{ client.Client }

func (g checkedPolicy) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	p, ok := obj.(*net.NetworkPolicy)
	if !ok {
		return g.Client.Create(ctx, obj, opts...)
	}
	err := g.Client.Create(ctx, p, opts...)
	if apierr.IsServiceUnavailable(err) {
		var got net.NetworkPolicy
		lookup := g.Client.Get(ctx, client.ObjectKeyFromObject(p), &got)
		if !apierr.IsNotFound(lookup) {
			return errors.New("test only: existence or origin uncertain")
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err = g.Client.Create(ctx, p, opts...)
	}
	if apierr.IsAlreadyExists(err) {
		return errors.New("test only: origin not established")
	}
	return err
}
