package guard

import (
	"strings"
	"testing"
)

func TestDetectPolicyConflicts(t *testing.T) {
	t.Parallel()
	empty := DetectPolicyConflicts(nil)
	if len(empty.Conflicts) != 0 {
		t.Fatalf("expected zero conflicts for nil report: %+v", empty)
	}

	report := &ThreeWayReport{
		Status: ThreeWayConflictDetected,
		Items: []ThreeWayItem{
			{Key: "NetworkPolicy/payments/argo-deny", Status: ThreeWayDriftDetected, Action: "propose-git", GitOpsOwner: "argocd"},
			{Key: "CiliumNetworkPolicy/payments/dk-egress", Status: ThreeWayDriftDetected, Action: "update"},
			{Key: "NetworkPolicy/orders/dk-clash", Status: ThreeWayOwnershipConflict, Action: "review"},
			{Key: "NetworkPolicy/legacy/old-net", Status: ThreeWayRetire, Action: "delete"},
			{Key: "CiliumClusterwideNetworkPolicy/dk-wide", Status: ThreeWayConverged, Action: "none"},
		},
	}
	cr := DetectPolicyConflicts(report)
	if cr.High != 2 || cr.Medium != 1 || cr.Info != 1 || len(cr.Conflicts) != 4 {
		t.Fatalf("unexpected conflict counts: %+v", cr)
	}
	text := cr.Text()
	for _, want := range []string{"mixed-writer", "ownership-conflict", "multi-provider-network", "cluster-vs-retire"} {
		if !strings.Contains(text, want) {
			t.Errorf("conflict text missing %q:\n%s", want, text)
		}
	}
}
