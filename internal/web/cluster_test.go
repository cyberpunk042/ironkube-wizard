package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberpunk042/diamondkube/internal/guard"
	"github.com/cyberpunk042/diamondkube/internal/play"
)

// clusterHandler builds the routes on the pretend cluster of the demo. It speaks the Kubernetes API, so the whole
// way from the page to the cluster is the real one.
func clusterHandler(t *testing.T) *Server {
	t.Helper()
	return clusterHandlerWith(t, func(h http.Handler) http.Handler { return h })
}

func clusterHandlerWith(t *testing.T, wrap func(http.Handler) http.Handler) *Server {
	t.Helper()
	c, err := play.New()
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(wrap(c))
	t.Cleanup(api.Close)
	file := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(file, play.Kubeconfig(api.URL), 0o600); err != nil {
		t.Fatal(err)
	}
	s := testHandler(t)
	s.kubeconfig = file
	if s.cluster, err = guard.Connect(file, ""); err != nil {
		t.Fatal(err)
	}
	return s
}

// Every question of the page gets an answer about this cluster, and none about what isn't there.
func TestQuestionsReachTheCluster(t *testing.T) {
	h := clusterHandler(t).routes()
	for path, part := range map[string]string{
		"/api/diamond":         `"facets"`,
		"/api/overview":        `"workloads":10`,
		"/api/vulnerabilities": `CVE-2021-44228`,
		"/api/refused":         `[`,
		"/api/reach":           `"name":"storefront"`,
		"/api/reach-of?app=frontend/Deployment/storefront": `checkout-api`,
		"/api/paths": `"prize":"data"`,
		"/api/paths?from=payments/Deployment/checkout-api": `The attacker is in here already.`,
		"/api/ai":      `"apps"`,
		"/api/rights":  `product-search`,
		"/api/cloud":   `[`,
		"/api/retired": `{`,
	} {
		rec := do(t, h, http.MethodGet, path, "", "test-token")
		want(t, rec, http.StatusOK)
		if !strings.Contains(rec.Body.String(), part) {
			t.Errorf("%s says nothing about %s: %.300s", path, part, rec.Body)
		}
	}
}

// A file that someone picked by mistake is their mistake, and not the cluster's.
func TestWrongFilesAre400(t *testing.T) {
	h := clusterHandler(t).routes()
	for _, path := range []string{"/api/cloud-export", "/api/rights-audit"} {
		want(t, do(t, h, http.MethodPost, path, `{"not": "it"}`, "test-token"), http.StatusBadRequest)
	}
}

// The preview is worked out from what the cluster has.
func TestPlanShowsTheCluster(t *testing.T) {
	rec := do(t, clusterHandler(t).routes(), http.MethodPost, "/api/plan", `{"profile":"Production","strictness":"Enforce"}`, "test-token")
	want(t, rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), "storefront") {
		t.Errorf("no app in it: %.300s", rec.Body)
	}
}

// A different writer's Lease must block the wizard before its preparation changes anything.
func TestMutationLeaseBlocksWizard(t *testing.T) {
	s := clusterHandler(t)
	other, err := guard.Connect(s.kubeconfig, "")
	if err != nil {
		t.Fatal(err)
	}
	lease, err := other.AcquireMutationLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lease.Release(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	s.undo = true
	h := s.routes()
	for _, path := range []string{"/api/apply", "/api/undo", "/api/remove"} {
		rec := do(t, h, http.MethodPost, path, "{}", "test-token")
		if !strings.Contains(rec.Body.String(), "diamondkube-mutation") {
			t.Errorf("%s did not report lease contention: %s", path, rec.Body)
		}
	}
	if !s.undo {
		t.Error("blocked operations cleared undo state")
	}
}

func TestCompletedRestoreRetainsSuccessOnLeaseReleaseFailure(t *testing.T) {
	s := clusterHandlerWith(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/leases/diamondkube-mutation") {
				http.Error(w, "release failed", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	s.undo = true
	r := httptest.NewRequest(http.MethodPost, "/api/undo", nil)
	v, err := s.restore(r, true, func(context.Context, *guard.Mutation) error { return nil })
	if err != nil || s.undo {
		t.Fatalf("successful restore was lost: result %v, err %v, undo %v", v, err, s.undo)
	}
	result, ok := v.(map[string]any)
	warning, _ := result["warning"].(string)
	if !ok || result["ok"] != true || !strings.Contains(warning, "lease release failed") {
		t.Fatalf("missing success warning: %v", v)
	}
}

// The HTTP surface exposes inspection but not recovery.
func TestMutationLeaseReadOnlyEndpoint(t *testing.T) {
	s := clusterHandler(t)
	h := s.routes()
	path := "/api/mutation-lock"
	want(t, do(t, h, http.MethodGet, path, "", ""), http.StatusUnauthorized)
	absent := do(t, h, http.MethodGet, path, "", "test-token")
	want(t, absent, http.StatusOK)
	if !strings.Contains(absent.Body.String(), `"exists":false`) {
		t.Fatalf("absent lock: %s", absent.Body)
	}
	lease, err := s.cluster.AcquireMutationLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	held := do(t, h, http.MethodGet, path, "", "test-token")
	want(t, held, http.StatusOK)
	if !strings.Contains(held.Body.String(), `"exists":true`) || !strings.Contains(held.Body.String(), `"managedByUs":true`) {
		t.Fatalf("held lock: %s", held.Body)
	}
	// No browser route may release an orphaned lock.
	rec := do(t, h, http.MethodPost, path, "{}", "test-token")
	if rec.Code >= 200 && rec.Code < 300 {
		t.Fatalf("recovery request accepted: %s", rec.Body)
	}
	if err := lease.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A completed callback keeps its result even if the outcome journal is unavailable.
// The operator gets a warning and the cluster-wide reservation is not released.
func TestCompletedRestoreRetainsSuccessOnJournalFailure(t *testing.T) {
	var writes atomic.Int32
	s := clusterHandlerWith(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/namespaces/kube-system/configmaps") && writes.Add(1) == 2 {
				http.Error(w, "journal result denied", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	s.undo = true
	r := httptest.NewRequest(http.MethodPost, "/api/undo", nil)
	v, err := s.restore(r, true, func(context.Context, *guard.Mutation) error { return nil })
	if err != nil || s.undo {
		t.Fatalf("successful restore was lost: result %v, err %v, undo %v", v, err, s.undo)
	}
	result, ok := v.(map[string]any)
	warning, _ := result["warning"].(string)
	if !ok || result["ok"] != true || !strings.Contains(warning, "journal outcome was not confirmed") {
		t.Fatalf("missing success warning: %v", v)
	}
	info, err := s.cluster.InspectMutationLease(t.Context())
	if err != nil || info == nil || !info.Exists {
		t.Fatalf("unknown outcome released the Lease: %+v %v", info, err)
	}
}

// The HTTP surface exposes read-only journal inspection, never pruning or recovery.
func TestMutationJournalReadOnlyEndpoint(t *testing.T) {
	s := clusterHandler(t)
	h := s.routes()
	path := "/api/mutation-journal"
	want(t, do(t, h, http.MethodGet, path, "", ""), http.StatusUnauthorized)
	for _, bad := range []string{"?retainDays=abc", "?retainDays=0", "?retainDays=3651"} {
		want(t, do(t, h, http.MethodGet, path+bad, "", "test-token"), http.StatusBadRequest)
	}
	empty := do(t, h, http.MethodGet, path, "", "test-token")
	want(t, empty, http.StatusOK)
	if !strings.Contains(empty.Body.String(), `"groups":[]`) || !strings.Contains(empty.Body.String(), `"retentionDays":30`) {
		t.Fatalf("empty journal response: %s", empty.Body)
	}
	if err := s.cluster.WithMutation(t.Context(), func(*guard.Mutation) error { return nil }); err != nil {
		t.Fatal(err)
	}
	after := do(t, h, http.MethodGet, path+"?retainDays=7", "", "test-token")
	want(t, after, http.StatusOK)
	if !strings.Contains(after.Body.String(), `"retentionDays":7`) || !strings.Contains(after.Body.String(), `"state":"incomplete"`) {
		t.Fatalf("expected incomplete operation in journal: %s", after.Body)
	}
	rec := do(t, h, http.MethodPost, path, "{}", "test-token")
	if rec.Code >= 200 && rec.Code < 300 {
		t.Fatalf("write request accepted on read-only journal endpoint: %s", rec.Body)
	}
}

// The HTTP surface exposes read-only revisions, evidence-chain verification, and reconciliation.
func TestControlPlaneReadOnlyEndpoints(t *testing.T) {
	s := clusterHandler(t)
	h := s.routes()
	for _, p := range []string{"/api/revisions", "/api/evidence", "/api/reconcile"} {
		want(t, do(t, h, http.MethodGet, p, "", ""), http.StatusUnauthorized)
		rec := do(t, h, http.MethodPost, p, "{}", "test-token")
		if rec.Code >= 200 && rec.Code < 300 {
			t.Fatalf("POST accepted on read-only %s: %s", p, rec.Body)
		}
	}
	// Empty stores return clean empty JSON; absent saved file returns 400 on /api/reconcile.
	want(t, do(t, h, http.MethodGet, "/api/revisions", "", "test-token"), http.StatusOK)
	want(t, do(t, h, http.MethodGet, "/api/revisions?seq=1&from=1&to=2", "", "test-token"), http.StatusBadRequest)
	evEmpty := do(t, h, http.MethodGet, "/api/evidence", "", "test-token")
	want(t, evEmpty, http.StatusOK)
	if !strings.Contains(evEmpty.Body.String(), `"valid":true`) || !strings.Contains(evEmpty.Body.String(), `"count":0`) {
		t.Fatalf("unexpected empty evidence: %s", evEmpty.Body)
	}
	want(t, do(t, h, http.MethodGet, "/api/reconcile", "", "test-token"), http.StatusBadRequest)

	// Populate revision store (2 revisions) and verify list, show, and diff.
	revDir := guard.RevisionsNextTo(s.file)
	r1 := &guard.Record{
		Version: 1, Cluster: "c1",
		Answers:  guard.Choices{Profile: guard.Dev, Strictness: guard.Enforce, Runtime: "Off", Network: "Off", Images: "Off"},
		Places:   []string{},
		Policies: []map[string]any{},
	}
	if _, err := guard.SaveRevision(revDir, r1, "first"); err != nil {
		t.Fatal(err)
	}
	r2 := *r1
	r2.Answers.Profile = guard.Production
	if _, err := guard.SaveRevision(revDir, &r2, "second"); err != nil {
		t.Fatal(err)
	}
	revs := do(t, h, http.MethodGet, "/api/revisions", "", "test-token")
	want(t, revs, http.StatusOK)
	if !strings.Contains(revs.Body.String(), `"second"`) {
		t.Fatalf("missing revision summary: %s", revs.Body)
	}
	want(t, do(t, h, http.MethodGet, "/api/revisions?seq=1", "", "test-token"), http.StatusOK)
	diff := do(t, h, http.MethodGet, "/api/revisions?from=1&to=2", "", "test-token")
	want(t, diff, http.StatusOK)
	if !strings.Contains(diff.Body.String(), `"from":1`) || !strings.Contains(diff.Body.String(), `"to":2`) {
		t.Fatalf("unexpected revision diff: %s", diff.Body)
	}

	// Populate evidence store, verify valid response, then tamper and confirm valid=false.
	evDir := guard.EvidenceNextTo(s.file)
	b, err := guard.SealEvidence(guard.EvidenceBundle{
		Cluster:           "c1",
		At:                time.Date(2027, 1, 1, 20, 0, 0, 0, time.UTC),
		IntentDigest:      strings.Repeat("a", 64),
		Reconciliation:    guard.ThreeWayConverged,
		VerificationLevel: guard.AssuranceVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guard.AppendEvidence(evDir, b); err != nil {
		t.Fatal(err)
	}
	evOK := do(t, h, http.MethodGet, "/api/evidence", "", "test-token")
	want(t, evOK, http.StatusOK)
	if !strings.Contains(evOK.Body.String(), `"valid":true`) || !strings.Contains(evOK.Body.String(), `"count":1`) {
		t.Fatalf("unexpected valid evidence: %s", evOK.Body)
	}
	if err := os.WriteFile(filepath.Join(evDir, "stray.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	evBad := do(t, h, http.MethodGet, "/api/evidence", "", "test-token")
	want(t, evBad, http.StatusOK)
	if !strings.Contains(evBad.Body.String(), `"valid":false`) {
		t.Fatalf("expected valid=false on tampered evidence: %s", evBad.Body)
	}

	// Read-only /api/providers, /api/compliance, /api/graph, /api/intent-revisions, and /api/audit-report enforce auth and reject POST.
	for _, p := range []string{"/api/providers", "/api/compliance", "/api/graph", "/api/intent-revisions", "/api/audit-report"} {
		want(t, do(t, h, http.MethodGet, p, "", ""), http.StatusUnauthorized)
		rec := do(t, h, http.MethodPost, p, "{}", "test-token")
		if rec.Code >= 200 && rec.Code < 300 {
			t.Fatalf("POST accepted on read-only %s: %s", p, rec.Body)
		}
	}
	ir := do(t, h, http.MethodGet, "/api/intent-revisions", "", "test-token")
	want(t, ir, http.StatusOK)
	if !strings.Contains(ir.Body.String(), `"valid":true`) {
		t.Fatalf("unexpected /api/intent-revisions response: %s", ir.Body)
	}
	ar := do(t, h, http.MethodGet, "/api/audit-report", "", "test-token")
	want(t, ar, http.StatusOK)
	if !strings.Contains(ar.Body.String(), "not a certification") {
		t.Fatalf("expected non-certification disclaimer in /api/audit-report: %s", ar.Body)
	}
	provs := do(t, h, http.MethodGet, "/api/providers", "", "test-token")
	want(t, provs, http.StatusOK)
	if !strings.Contains(provs.Body.String(), `"kyverno"`) {
		t.Fatalf("expected kyverno in /api/providers: %s", provs.Body)
	}
	want(t, do(t, h, http.MethodGet, "/api/compliance", "", "test-token"), http.StatusBadRequest)
	gr := do(t, h, http.MethodGet, "/api/graph", "", "test-token")
	want(t, gr, http.StatusOK)
	if !strings.Contains(gr.Body.String(), `"summary"`) || !strings.Contains(gr.Body.String(), `"exposure:internet"`) {
		t.Fatalf("unexpected /api/graph response: %s", gr.Body)
	}
}
