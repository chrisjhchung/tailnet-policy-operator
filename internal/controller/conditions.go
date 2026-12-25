package controller

import (
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/chrisjhchung/tailnet-policy-operator/api/v1alpha1"
)

// setCondition records a condition and reports whether it changed.
func setCondition(tp *v1alpha1.TailnetPolicy, typ string, status bool, reason, message string) bool {
	s := metav1.ConditionFalse
	if status {
		s = metav1.ConditionTrue
	}
	return meta.SetStatusCondition(&tp.Status.Conditions, metav1.Condition{
		Type: typ, Status: s, Reason: reason, Message: message, ObservedGeneration: tp.Generation,
	})
}

func setReady(tp *v1alpha1.TailnetPolicy, ok bool, reason, message string) {
	setCondition(tp, v1alpha1.ConditionReady, ok, reason, message)
	tp.Status.Message = message
}

func setBlocked(tp *v1alpha1.TailnetPolicy, blocked bool, reason, message string) bool {
	return setCondition(tp, v1alpha1.ConditionBlocked, blocked, reason, message)
}

func clearCondition(tp *v1alpha1.TailnetPolicy, typ string) {
	meta.RemoveStatusCondition(&tp.Status.Conditions, typ)
}
