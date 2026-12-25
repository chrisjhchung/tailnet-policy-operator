package controller

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chrisjhchung/tailnet-policy-operator/api/v1alpha1"
	"github.com/chrisjhchung/tailnet-policy-operator/internal/tsapi"
)

// holdClient serves one TailnetPolicy and fails every List.
type holdClient struct {
	client.Client
	tp      *v1alpha1.TailnetPolicy
	updated *v1alpha1.TailnetPolicy
}

func (c *holdClient) Get(_ context.Context, _ types.NamespacedName, obj client.Object, _ ...client.GetOption) error {
	c.tp.DeepCopyInto(obj.(*v1alpha1.TailnetPolicy))
	return nil
}

func (c *holdClient) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("informer not synced")
}

func (c *holdClient) Status() client.SubResourceWriter { return holdStatus{c: c} }

type holdStatus struct {
	client.SubResourceWriter
	c *holdClient
}

func (s holdStatus) Update(_ context.Context, obj client.Object, _ ...client.SubResourceUpdateOption) error {
	s.c.updated = obj.(*v1alpha1.TailnetPolicy)
	return nil
}

// A failed fragment List must hold the reconcile: no API calls, Blocked=True,
// and never the "zero fragments, delete everything" interpretation.
func TestFragmentListErrorHolds(t *testing.T) {
	c := &holdClient{tp: &v1alpha1.TailnetPolicy{ObjectMeta: metav1.ObjectMeta{Name: "hold"}, Spec: v1alpha1.TailnetPolicySpec{Mode: v1alpha1.ModeEnforce}}}
	api := tsapi.NewFake(`{"groups":{"group:a":["a@example.com"]}}`)
	r := &TailnetPolicyReconciler{Client: c, NewAPI: func(tsapi.Config) tsapi.PolicyAPI { return api }}

	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "hold"}}); err == nil {
		t.Fatal("expected the List error to be returned for retry")
	}
	if gets, validates, sets := api.Calls(); gets+validates+sets != 0 {
		t.Fatalf("API touched during hold: %d/%d/%d", gets, validates, sets)
	}
	if c.updated == nil {
		t.Fatal("status not written")
	}
	var blocked bool
	for _, cond := range c.updated.Status.Conditions {
		if cond.Type == v1alpha1.ConditionBlocked && cond.Status == metav1.ConditionTrue && cond.Reason == reasonFragmentListError {
			blocked = true
		}
	}
	if !blocked {
		t.Fatalf("conditions = %+v", c.updated.Status.Conditions)
	}
}
