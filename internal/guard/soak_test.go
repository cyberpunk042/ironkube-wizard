package guard

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

func TestControllerSoakRestartAndHistoryBound(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")
	now := time.Date(2027, 1, 2, 16, 0, 0, 0, time.UTC)
	p := threeWayNP(policyPrefix+"deny", nil, nil)
	desired := &Plan{policies: []*unstructured.Unstructured{p}}
	applied := &Record{Policies: []map[string]any{p.Object}}
	digest, err := policyContentDigest(p)
	if err != nil {
		t.Fatal(err)
	}

	makeCtrl := func(i *int) *Controller {
		t.Helper()
		ctrl, err := NewController(ControllerConfig{Cluster: "soak-cluster"}, ControllerHooks{
			Observe: func(context.Context) (*Plan, *Record, map[string]ObservedPolicy, error) {
				if *i%7 == 0 {
					return nil, nil, nil, errors.New("transient api throttle")
				}
				if *i%3 == 0 {
					return desired, applied, map[string]ObservedPolicy{key(p): {Key: key(p), Exists: false}}, nil
				}
				return desired, applied, map[string]ObservedPolicy{key(p): {Key: key(p), Exists: true, Managed: true, SHA256: digest}}, nil
			},
			Now: func() time.Time { return now.Add(time.Duration(*i) * time.Second) },
		})
		if err != nil {
			t.Fatal(err)
		}
		return ctrl
	}

	step := 0
	ctrl := makeCtrl(&step)
	for i := 1; i <= 120; i++ {
		step = i
		s := ctrl.RunOnce(t.Context())
		if s.Cycle != i {
			t.Fatalf("cycle counter drift: got %d, want %d", s.Cycle, i)
		}
		if i%25 == 0 {
			snap, err := ctrl.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			if len(snap.History) > maxControllerHistory {
				t.Fatalf("history exceeded bound %d: got %d", maxControllerHistory, len(snap.History))
			}
			if err := SaveControllerState(stateFile, snap); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadControllerState(stateFile)
			if err != nil {
				t.Fatal(err)
			}
			ctrl = makeCtrl(&step)
			if err := ctrl.RestoreState(loaded); err != nil {
				t.Fatal(err)
			}
		}
	}
	final, err := ctrl.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if final.Cycles != 120 || len(final.History) != maxControllerHistory {
		t.Fatalf("unexpected final soak state: cycles=%d history=%d", final.Cycles, len(final.History))
	}
}

func TestLeaderElectorMultiReplicaContention(t *testing.T) {
	t.Parallel()
	kube := kubefake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "diamondkube"}})
	c := &Cluster{kube: kube}
	base := time.Date(2027, 1, 2, 16, 0, 0, 0, time.UTC)

	replicas := make([]*LeaderElector, 5)
	for i := range replicas {
		e := c.NewLeaderElector("diamondkube", LeaderLeaseName, 30*time.Second)
		e.now = func() time.Time { return base }
		replicas[i] = e
	}

	var wg sync.WaitGroup
	var winners atomic.Int32
	for _, r := range replicas {
		wg.Go(func() {
			ok, err := r.TryAcquireOrRenew(t.Context())
			if err == nil && ok {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("expected exactly 1 leader during concurrent acquisition, got %d", winners.Load())
	}

	// Find the winner and verify non-leaders cannot steal before expiry.
	var leader *LeaderElector
	for _, r := range replicas {
		if r.IsLeader() {
			leader = r
			break
		}
	}
	if leader == nil {
		t.Fatal("expected one replica to report IsLeader() == true")
	}
	for _, r := range replicas {
		if r == leader {
			continue
		}
		if err := r.Release(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	// Still held by leader after non-leader Release attempts.
	ok, err := leader.TryAcquireOrRenew(t.Context())
	if err != nil || !ok {
		t.Fatalf("leader lost lease after non-leader Release attempts: ok=%v err=%v", ok, err)
	}
	// After expiry, another replica takes over cleanly.
	other := replicas[0]
	if other == leader {
		other = replicas[1]
	}
	other.now = func() time.Time { return base.Add(60 * time.Second) }
	if ok, err := other.TryAcquireOrRenew(t.Context()); err != nil || !ok {
		t.Fatalf("expected clean takeover after expiry: ok=%v err=%v", ok, err)
	}
}

func TestSecurityGraphScaleAndDeterminism(t *testing.T) {
	t.Parallel()
	const (
		nWorkloads = 250
		nPolicies  = 500
	)
	var (
		paths  Paths
		report ThreeWayReport
		rights []Rights
		cloud  Cloud
		vulns  Vulnerabilities
		ai     AI
		plan   RemediationPlan
	)
	for i := range nWorkloads {
		ns := fmt.Sprintf("ns-%02d", i%25)
		name := fmt.Sprintf("app-%03d", i)
		full := fmt.Sprintf("%s/Deployment/%s", ns, name)
		if i%5 == 0 {
			paths.Outside = append(paths.Outside, full)
		}
		if i%5 == 0 {
			rights = append(rights, Rights{Namespace: ns, Account: name + "-sa", Apps: []string{name}, Dangerous: []string{"secrets:get"}})
		}
		if i%10 == 0 {
			cloud.Access = append(cloud.Access, CloudAccess{Cloud: "AWS", Namespace: ns, Account: name + "-sa", Apps: []string{name}, Way: "IRSA", Identity: fmt.Sprintf("arn:aws:iam::1:role/%s", name), Dangerous: []string{"s3:*"}})
		}
		if i%5 == 0 {
			vulns.Apps = append(vulns.Apps, AppRisk{Namespace: ns, Kind: "Deployment", Name: name, Images: []AppImage{{Image: name + ":1", Holes: []Hole{{ID: fmt.Sprintf("CVE-2026-%04d", i), Name: "vuln"}}}}})
		}
		if i%12 == 0 {
			ai.Apps = append(ai.Apps, AIApp{Namespace: ns, Kind: "Deployment", Name: name, Role: "Agent", Three: true})
		}
	}
	for i := range nPolicies {
		ns := fmt.Sprintf("ns-%02d", i%25)
		k := fmt.Sprintf("NetworkPolicy/%s/diamondkube-%03d", ns, i)
		st := ThreeWayConverged
		act := "none"
		if i%5 == 0 {
			st = ThreeWayDriftDetected
			act = "update"
			plan.Steps = append(plan.Steps, RemediationStep{Key: k, Action: act})
		}
		report.Items = append(report.Items, ThreeWayItem{Key: k, Status: st, Action: act})
	}
	in := GraphInput{
		Paths:   &paths,
		Report:  &report,
		Posture: &EffectivePosture{LowestLevel: AssuranceConfigured},
		Rights:  rights,
		Cloud:   &cloud,
		Vulns:   &vulns,
		AI:      &ai,
	}
	g1 := BuildSecurityGraph(in)
	g2 := BuildSecurityGraph(in)
	if !slices.Equal(g1.Nodes, g2.Nodes) || !slices.Equal(g1.Edges, g2.Edges) {
		t.Fatal("BuildSecurityGraph is not deterministic across repeated runs")
	}
	if g1.Summary.Workloads != 66 || g1.Summary.Policies != nPolicies || g1.Summary.Identities != 50 || g1.Summary.CloudRoles != 25 || g1.Summary.Vulnerabilities != 50 || g1.Summary.AILethalTrifecta != 21 {
		t.Fatalf("unexpected scale graph counts: %+v", g1.Summary)
	}
	sim := SimulatePlanImpact(&plan, g1)
	if sim.TotalWorkloads == 0 || sim.VulnerableWorkloads == 0 || sim.CloudIdentities == 0 || sim.AILethalWorkloads == 0 {
		t.Fatalf("unexpected scale simulation output: %+v", sim)
	}
	brief := BuildInvestigationBrief(g1, &report, in.Posture, nil)
	if len(brief.CriticalWorkloads) == 0 || len(brief.Findings) == 0 || !strings.Contains(brief.Text(), "Investigation brief:") {
		t.Fatalf("unexpected scale investigation brief: critical=%d findings=%d", len(brief.CriticalWorkloads), len(brief.Findings))
	}
}

func TestAuditSinkConcurrentChainIntegrity(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "concurrent-audit.jsonl")
	sink, err := OpenJSONLAuditSink(logPath)
	if err != nil {
		t.Fatal(err)
	}
	const (
		workers = 8
		perGo   = 25
	)
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perGo)
	base := time.Date(2027, 1, 2, 16, 0, 0, 0, time.UTC)
	for w := range workers {
		wg.Go(func() {
			for i := range perGo {
				if _, err := sink.Emit(AuditEvent{
					At:      base.Add(time.Duration(i) * time.Millisecond),
					Cluster: "soak",
					Kind:    "cycle",
					Ref:     fmt.Sprintf("w%d-%d", w, i),
					Outcome: "converged",
				}); err != nil {
					errCh <- err
				}
			}
		})
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent audit emit failed: %v", err)
	}
	events, err := VerifyAuditLog(logPath)
	if err != nil {
		t.Fatalf("VerifyAuditLog failed after concurrent emits: %v", err)
	}
	if len(events) != workers*perGo {
		t.Fatalf("expected %d audit events, got %d", workers*perGo, len(events))
	}
}
