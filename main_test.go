package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberpunk042/diamondkube/internal/guard"
)

// main_test.go covers the subcommands that need no cluster, the ones that
// decide what runs before any flag is parsed. Exit codes are the contract:
// compare returns 0 when the setups match, 1 when they differ, 2 when it
// cannot tell; clusters returns 2 for an unknown level or context.

func saveRecord(t *testing.T, name, cluster, profile string) string {
	t.Helper()
	r := &guard.Record{Version: 1, Cluster: cluster, // recordVersion in internal/guard, unexported
		Answers: guard.Choices{Profile: profile, Strictness: guard.Enforce, Runtime: "Off", Network: "Off", Images: "Off"},
		Places:  []string{}, Policies: []map[string]any{}}
	path := filepath.Join(t.TempDir(), name)
	if err := r.Save(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCompareIdenticalRecords(t *testing.T) {
	a := saveRecord(t, "a.yaml", "one", guard.Dev)
	b := saveRecord(t, "b.yaml", "one", guard.Dev)
	if got := compare([]string{a, b}); got != 0 {
		t.Errorf("identical records: got %d, want 0", got)
	}
	if got := compare([]string{"-json", a, b}); got != 0 {
		t.Errorf("identical records with -json: got %d, want 0", got)
	}
}

func TestCompareDifferentRecords(t *testing.T) {
	a := saveRecord(t, "a.yaml", "one", guard.Dev)
	b := saveRecord(t, "b.yaml", "one", guard.Production)
	if got := compare([]string{a, b}); got != 1 {
		t.Errorf("different records: got %d, want 1", got)
	}
}

func TestCompareCannotTell(t *testing.T) {
	if got := compare([]string{"only-one.yaml"}); got != 2 {
		t.Errorf("one file: got %d, want 2", got)
	}
	if got := compare([]string{filepath.Join(t.TempDir(), "missing.yaml"), filepath.Join(t.TempDir(), "also.yaml")}); got != 2 {
		t.Errorf("missing files: got %d, want 2", got)
	}
}

func TestClustersRejectsUnknownLevel(t *testing.T) {
	if got := clusters([]string{"-least", "sideways"}); got != 2 {
		t.Errorf("unknown level: got %d, want 2", got)
	}
	if got := clusters([]string{"-least", "zero-trust", "-kubeconfig", filepath.Join(t.TempDir(), "missing")}); got != 2 {
		t.Errorf("missing kubeconfig: got %d, want 2", got)
	}
}

func TestExportNeedsOneFolder(t *testing.T) {
	if err := export(nil); err == nil {
		t.Error("export with no folder should fail")
	}
	if err := export([]string{"a", "b"}); err == nil {
		t.Error("export with two folders should fail")
	}
}

func TestExportNamesMissingSavedFile(t *testing.T) {
	err := export([]string{"-file", filepath.Join(t.TempDir(), "no-such.yaml"), "out"})
	if err == nil {
		t.Fatal("export with no saved file should fail")
	}
	if !strings.Contains(err.Error(), "there is no") {
		t.Errorf("error should name the missing file, got %v", err)
	}
}

func TestRevisionsCLI(t *testing.T) {
	dir := t.TempDir()
	// Empty store lists cleanly.
	if got := revisions([]string{"-dir", dir}); got != 0 {
		t.Fatalf("empty list: got %d, want 0", got)
	}
	if got := revisions([]string{"-dir", dir, "-json"}); got != 0 {
		t.Fatalf("empty json list: got %d, want 0", got)
	}
	r1 := &guard.Record{
		Version: 1, Cluster: "one",
		Answers:  guard.Choices{Profile: guard.Dev, Strictness: guard.Enforce, Runtime: "Off", Network: "Off", Images: "Off"},
		Places:   []string{},
		Policies: []map[string]any{},
	}
	if _, err := guard.SaveRevision(dir, r1, "first"); err != nil {
		t.Fatal(err)
	}
	r2 := *r1
	r2.Answers.Profile = guard.Production
	if _, err := guard.SaveRevision(dir, &r2, "second"); err != nil {
		t.Fatal(err)
	}
	if got := revisions([]string{"-dir", dir, "-show", "1"}); got != 0 {
		t.Fatalf("show: got %d, want 0", got)
	}
	if got := revisions([]string{"-dir", dir, "-diff", "1:1"}); got != 0 {
		t.Fatalf("identical diff: got %d, want 0", got)
	}
	if got := revisions([]string{"-dir", dir, "-diff", "1:2", "-json"}); got != 1 {
		t.Fatalf("different diff: got %d, want 1", got)
	}
	for _, bad := range [][]string{
		{"-dir", dir, "-diff", "bad"},
		{"-dir", dir, "-diff", "0:1"},
		{"-dir", dir, "-show", "1", "-diff", "1:2"},
		{"-dir", dir, "-show", "99"},
		{"-dir", dir, "extra"},
	} {
		if got := revisions(bad); got != 2 {
			t.Errorf("revisions(%v): got %d, want 2", bad, got)
		}
	}
}

func TestReconcileCLIOfflineValidation(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "intent.yaml")
	good := `apiVersion: diamondkube.io/v1alpha1
kind: SecurityIntent
metadata:
  name: prod
spec:
  scope:
    namespaces: [payments, orders]
  protection:
    admission: strict
    network: default-deny
  remediation:
    mode: approval-required
`
	if err := os.WriteFile(goodPath, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := reconcile([]string{"-intent", goodPath, "-validate"}); got != 0 {
		t.Fatalf("valid intent: got %d, want 0", got)
	}
	if got := reconcile([]string{"-intent", goodPath, "-validate", "-json"}); got != 0 {
		t.Fatalf("valid intent json: got %d, want 0", got)
	}
	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("apiVersion: wrong/v1\nkind: SecurityIntent\nmetadata: {name: x}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := reconcile([]string{"-manifest", "-image", "ghcr.io/cyberpunk042/diamondkube:v1"}); got != 0 {
		t.Fatalf("reconcile -manifest: got %d, want 0", got)
	}
	if got := reconcile([]string{"-manifest", "-image", "ghcr.io/cyberpunk042/diamondkube:v1", "-leader-elect", "-watch"}); got != 0 {
		t.Fatalf("reconcile -manifest -leader-elect -watch: got %d, want 0", got)
	}
	for _, bad := range [][]string{
		{"-validate"},
		{"-intent", badPath, "-validate"},
		{"-intent", filepath.Join(dir, "missing.yaml"), "-validate"},
		{"-file", filepath.Join(dir, "no-such.yaml")},
		{"-every", "-1s"},
		{"-health-listen", "127.0.0.1:0"},
		{"-state-file", filepath.Join(dir, "state.json")},
		{"-leader-elect"},
		{"-watch"},
		{"-audit-log", filepath.Join(dir, "audit.jsonl")},
		{"-audit-webhook", "https://example.com/audit"},
		{"-otlp-endpoint", "https://otel.example.com/v1/metrics"},
		{"-flux-out", filepath.Join(dir, "flux")},
		{"-flux-source", "infra"},
		{"-evidence-dir", dir + "/ev"},
		{"-manifest"},
		{"-image", "img:1"},
		{"-manifest", "-image", "img:1", "-validate"},
		{"-apply"},
		{"-approval", "a.json"},
		{"-extra-approvals", "b.json"},
		{"-quorum", "2"},
		{"-exceptions", "ex.yaml"},
		{"-intent", goodPath, "-validate", "-simulate"},
		{"-gitops-repo", "https://github.com/org/repo.git"},
		{"-gitops-confirm", "abc"},
		{"-intent", goodPath, "-validate", "-every", "1m"},
		{"-intent", goodPath, "-validate", "-providers"},
		{"-intent", goodPath, "-validate", "-compliance", "baseline"},
		{"-intent", goodPath, "-validate", "-gitops-pr"},
		{"extra"},
	} {
		if got := reconcile(bad); got != 2 {
			t.Errorf("reconcile(%v): got %d, want 2", bad, got)
		}
	}
}

func TestReconcileHealthHandler(t *testing.T) {
	ctrl, err := guard.NewController(guard.ControllerConfig{Cluster: "c1"}, guard.ControllerHooks{
		Observe: func(context.Context) (*guard.Plan, *guard.Record, map[string]guard.ObservedPolicy, error) {
			return &guard.Plan{}, nil, nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := reconcileHealthHandler(ctrl)
	live := httptest.NewRecorder()
	h.ServeHTTP(live, httptest.NewRequest(http.MethodGet, "/livez", nil))
	if live.Code != http.StatusOK {
		t.Fatalf("liveness before successful cycle = %d", live.Code)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("before first cycle: /healthz = %d, want 503", w.Code)
	}
	ctrl.RunOnce(t.Context())
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("after healthy cycle: /healthz = %d, want 200", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"converged":true`) {
		t.Fatalf("/status = %d body=%s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "diamondkube_reconcile_healthy 1") {
		t.Fatalf("/metrics = %d body=%s", w.Code, w.Body.String())
	}
}

func TestGovernCLI(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	org := write("org.yaml", "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata: {name: org}\nspec:\n  protection: {admission: baseline, network: default-deny}\n")
	env := write("env.yaml", "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata: {name: prod}\nspec:\n  protection: {admission: strict}\n")
	weak := write("weak.yaml", "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata: {name: weak}\nspec:\n  protection: {network: \"off\"}\n")
	if got := govern([]string{"-inherit", org + "," + env}); got != 0 {
		t.Fatalf("inherit valid: got %d, want 0", got)
	}
	if got := govern([]string{"-inherit", org + "," + env, "-json"}); got != 0 {
		t.Fatalf("inherit valid json: got %d, want 0", got)
	}
	if got := govern([]string{"-inherit", org + "," + weak}); got != 1 {
		t.Fatalf("inherit weakening: got %d, want 1", got)
	}

	activeEx := write("ex-active.yaml", "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityException\nmetadata: {name: ex1}\nspec:\n  workload: shop/api\n  control: non-root\n  justification: legacy\n  owner: shop\n  expiresAt: 2027-06-01T00:00:00Z\n  approvalRequired: true\n  approvedBy: lead\n")
	unapprEx := write("ex-unappr.yaml", "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityException\nmetadata: {name: ex2}\nspec:\n  workload: shop/api\n  control: non-root\n  justification: legacy\n  owner: shop\n  expiresAt: 2027-06-01T00:00:00Z\n  approvalRequired: true\n")
	if got := govern([]string{"-exceptions", activeEx}); got != 0 {
		t.Fatalf("active exception: got %d, want 0", got)
	}
	if got := govern([]string{"-exceptions", unapprEx, "-json"}); got != 1 {
		t.Fatalf("unapproved exception: got %d, want 1", got)
	}

	ref := strings.Repeat("a", 64)
	goodProp := write("prop.yaml", "version: 1\nsource: qwen\nrationale: harden\nevidenceRefs: ["+ref+"]\nproposedIntent:\n  apiVersion: diamondkube.io/v1alpha1\n  kind: SecurityIntent\n  metadata: {name: p}\n  spec:\n    protection: {admission: strict}\n")
	weakProp := write("prop-weak.yaml", "version: 1\nsource: qwen\nrationale: disable\nevidenceRefs: ["+ref+"]\nproposedIntent:\n  apiVersion: diamondkube.io/v1alpha1\n  kind: SecurityIntent\n  metadata: {name: p}\n  spec:\n    protection: {network: \"off\"}\n")
	if got := govern([]string{"-proposal", goodProp, "-baseline", org}); got != 0 {
		t.Fatalf("good proposal: got %d, want 0", got)
	}
	if got := govern([]string{"-proposal", weakProp, "-baseline", org, "-json"}); got != 1 {
		t.Fatalf("weakening proposal: got %d, want 1", got)
	}

	rollReady := write("roll-ready.yaml", "intentDigest: "+ref+"\ntargets:\n  - cluster: dev-1\n    stage: dev\n  - cluster: prod-1\n    stage: production\n")
	rollBlocked := write("roll-blocked.yaml", "intentDigest: "+ref+"\ntargets:\n  - cluster: dev-1\n    stage: dev\n    status: succeeded\n    verified: false\n  - cluster: prod-1\n    stage: production\n")
	rollHalted := write("roll-halted.yaml", "intentDigest: "+ref+"\ntargets:\n  - cluster: dev-1\n    stage: dev\n    status: failed\n  - cluster: prod-1\n    stage: production\n")
	if got := govern([]string{"-rollout", rollReady}); got != 0 {
		t.Fatalf("rollout ready: got %d, want 0", got)
	}
	if got := govern([]string{"-rollout", rollBlocked, "-json"}); got != 1 {
		t.Fatalf("rollout awaiting verification: got %d, want 1", got)
	}
	if got := govern([]string{"-rollout", rollHalted}); got != 1 {
		t.Fatalf("rollout halted: got %d, want 1", got)
	}
	if got := govern([]string{"-rollout", write("roll-bad.yaml", "intentDigest: bad\ntargets: []\n")}); got != 2 {
		t.Fatalf("rollout invalid: got %d, want 2", got)
	}

	evDir := filepath.Join(dir, guard.EvidenceFolder)
	if got := govern([]string{"-evidence", evDir}); got != 0 {
		t.Fatalf("absent evidence dir: got %d, want 0", got)
	}
	if got := govern([]string{"-evidence", evDir, "-json"}); got != 0 {
		t.Fatalf("absent evidence dir json: got %d, want 0", got)
	}
	b1, err := guard.SealEvidence(guard.EvidenceBundle{
		Cluster:           "prod",
		At:                time.Date(2027, 1, 1, 20, 0, 0, 0, time.UTC),
		IntentDigest:      ref,
		Reconciliation:    guard.ThreeWayConverged,
		VerificationLevel: guard.AssuranceVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guard.AppendEvidence(evDir, b1); err != nil {
		t.Fatal(err)
	}
	if got := govern([]string{"-evidence", evDir}); got != 0 {
		t.Fatalf("valid evidence dir: got %d, want 0", got)
	}
	if got := govern([]string{"-evidence", evDir, "-json"}); got != 0 {
		t.Fatalf("valid evidence dir json: got %d, want 0", got)
	}
	if err := os.WriteFile(filepath.Join(evDir, "stray.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := govern([]string{"-evidence", evDir}); got != 1 {
		t.Fatalf("tampered evidence dir: got %d, want 1", got)
	}

	// Approval verification offline, with and without Ed25519 trusted key.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := guard.BuildRemediationPlan(&guard.ThreeWayReport{
		Status: guard.ThreeWayDriftDetected,
		Items:  []guard.ThreeWayItem{{Key: "NetworkPolicy/shop/deny", Status: guard.ThreeWayDriftDetected, Action: "update"}},
	}, guard.IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	appr, err := guard.NewPlanApproval(plan, "prod-uid", "alice", []string{"shop"}, false, time.Hour, "restore", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := appr.Sign(priv); err != nil {
		t.Fatal(err)
	}
	apprPath := filepath.Join(dir, "approval.json")
	if err := guard.SavePlanApproval(apprPath, appr); err != nil {
		t.Fatal(err)
	}
	pubPath := write("pub.key", base64.StdEncoding.EncodeToString(pub))
	otherPubPath := write("other.key", base64.StdEncoding.EncodeToString(otherPub))
	if got := govern([]string{"-verify-approval", apprPath}); got != 0 {
		t.Fatalf("verify approval: got %d, want 0", got)
	}
	if got := govern([]string{"-verify-approval", apprPath, "-trusted-key", pubPath, "-json"}); got != 0 {
		t.Fatalf("verify signed approval: got %d, want 0", got)
	}
	if got := govern([]string{"-verify-approval", apprPath, "-trusted-key", otherPubPath}); got != 1 {
		t.Fatalf("verify untrusted signer: got %d, want 1", got)
	}

	// Signed evidence anchor check and compliance evaluation.
	anchor, err := guard.AnchorEvidenceChain([]*guard.EvidenceBundle{b1}, priv, time.Date(2027, 1, 1, 21, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	anchorPath := filepath.Join(dir, "anchor.json")
	if err := guard.SaveEvidenceAnchor(anchorPath, anchor); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(evDir, "stray.txt"))
	if got := govern([]string{"-evidence", evDir, "-anchor", anchorPath, "-trusted-key", pubPath}); got != 0 {
		t.Fatalf("anchored evidence valid: got %d, want 0", got)
	}
	if got := govern([]string{"-evidence", evDir, "-anchor", anchorPath, "-trusted-key", otherPubPath}); got != 1 {
		t.Fatalf("anchored evidence untrusted key: got %d, want 1", got)
	}
	if got := govern([]string{"-evidence", evDir, "-anchor", anchorPath}); got != 2 {
		t.Fatalf("anchor without trusted key: got %d, want 2", got)
	}
	posturePath := write("posture.json", `{"lowestLevel":"verified","controls":[{"control":"admission","level":"verified","effective":true},{"control":"network","level":"verified","effective":true},{"control":"identity","level":"operational","effective":true},{"control":"runtime","level":"operational","effective":true},{"control":"supplyChain","level":"observed","effective":true}]}`)
	if got := govern([]string{"-compliance", "baseline", "-posture", posturePath}); got != 0 {
		t.Fatalf("baseline compliance verified: got %d, want 0", got)
	}
	if got := govern([]string{"-compliance", "baseline", "-json"}); got != 1 {
		t.Fatalf("baseline compliance without posture: got %d, want 1", got)
	}

	provDir := filepath.Join(dir, guard.ProvenanceFolder)
	if got := govern([]string{"-provenance", provDir}); got != 0 {
		t.Fatalf("absent provenance dir: got %d, want 0", got)
	}
	if _, err := guard.AppendProvenance(provDir, guard.ProvenanceRecord{
		Cluster: "prod", At: time.Date(2027, 1, 1, 22, 0, 0, 0, time.UTC),
		IntentDigest: ref, VerificationLevel: guard.AssuranceVerified,
	}); err != nil {
		t.Fatal(err)
	}
	if got := govern([]string{"-provenance", provDir, "-json"}); got != 0 {
		t.Fatalf("valid provenance dir: got %d, want 0", got)
	}
	if err := os.WriteFile(filepath.Join(provDir, "stray.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := govern([]string{"-provenance", provDir}); got != 1 {
		t.Fatalf("tampered provenance dir: got %d, want 1", got)
	}

	// End-to-end offline keygen -> create signed approval -> verify approval -> anchor evidence -> verify anchored chain.
	keyDir := filepath.Join(dir, "keys")
	if got := govern([]string{"-keygen", keyDir}); got != 0 {
		t.Fatalf("keygen: got %d, want 0", got)
	}
	if got := govern([]string{"-keygen", keyDir}); got != 2 {
		t.Fatalf("keygen overwrite should fail: got %d, want 2", got)
	}
	planBytes, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	planFile := write("plan.json", string(planBytes))
	cliAppr := filepath.Join(dir, "cli-approval.json")
	privFile := filepath.Join(keyDir, "approval.key")
	pubFile := filepath.Join(keyDir, "approval.pub")
	if got := govern([]string{"-create-approval", planFile, "-cluster", "prod-uid", "-approver", "alice", "-namespaces", "shop", "-sign-key", privFile, "-out", cliAppr}); got != 0 {
		t.Fatalf("create-approval: got %d, want 0", got)
	}
	if got := govern([]string{"-verify-approval", cliAppr, "-trusted-key", pubFile}); got != 0 {
		t.Fatalf("verify CLI-signed approval: got %d, want 0", got)
	}
	// Quorum 2-of-2 with second independent key pair passes; duplicate key fails.
	keyDir2 := filepath.Join(dir, "keys2")
	if got := govern([]string{"-keygen", keyDir2}); got != 0 {
		t.Fatalf("keygen2: got %d, want 0", got)
	}
	cliAppr2 := filepath.Join(dir, "cli-approval-2.json")
	privFile2 := filepath.Join(keyDir2, "approval.key")
	pubFile2 := filepath.Join(keyDir2, "approval.pub")
	if got := govern([]string{"-create-approval", planFile, "-cluster", "prod-uid", "-approver", "bob", "-namespaces", "shop", "-sign-key", privFile2, "-out", cliAppr2}); got != 0 {
		t.Fatalf("create-approval2: got %d, want 0", got)
	}
	if got := govern([]string{"-verify-approval", cliAppr, "-extra-approvals", cliAppr2, "-plan", planFile, "-cluster", "prod-uid", "-quorum", "2", "-trusted-key", pubFile + "," + pubFile2}); got != 0 {
		t.Fatalf("verify 2-of-2 quorum: got %d, want 0", got)
	}
	if got := govern([]string{"-verify-approval", cliAppr, "-extra-approvals", cliAppr, "-plan", planFile, "-cluster", "prod-uid", "-quorum", "2", "-trusted-key", pubFile}); got != 1 {
		t.Fatalf("duplicate approval must fail 2-of-2 quorum: got %d, want 1", got)
	}
	cliAnchor := filepath.Join(dir, "cli-anchor.json")
	if got := govern([]string{"-anchor-evidence", evDir, "-sign-key", privFile, "-out", cliAnchor}); got != 0 {
		t.Fatalf("anchor-evidence: got %d, want 0", got)
	}
	if got := govern([]string{"-evidence", evDir, "-anchor", cliAnchor, "-trusted-key", pubFile}); got != 0 {
		t.Fatalf("verify CLI-anchored evidence: got %d, want 0", got)
	}

	// Persistent fleet rollout state inspect + update via govern -rollout-state.
	rs, err := guard.NewRolloutState(ref, []guard.RolloutTarget{
		{Cluster: "dev-1", Stage: guard.RolloutDev},
		{Cluster: "prod-1", Stage: guard.RolloutProduction},
	}, time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	rsPath := filepath.Join(dir, "rollout-state.json")
	if err := guard.SaveRolloutState(rsPath, rs, false); err != nil {
		t.Fatal(err)
	}
	if got := govern([]string{"-rollout-state", rsPath}); got != 0 {
		t.Fatalf("rollout-state initial: got %d, want 0", got)
	}
	if got := govern([]string{"-rollout-state", rsPath, "-max-ready", "1"}); got != 0 {
		t.Fatalf("rollout-state max-ready dry-run: got %d, want 0", got)
	}
	if got := govern([]string{"-rollout-state", rsPath, "-update-cluster", "dev-1", "-update-status", "succeeded", "-update-verified"}); got != 0 {
		t.Fatalf("rollout-state promote dev-1: got %d, want 0", got)
	}
	if got := govern([]string{"-rollout-state", rsPath, "-update-cluster", "prod-1", "-update-status", "failed", "-update-reason", "boom", "-json"}); got != 1 {
		t.Fatalf("rollout-state halt on failure: got %d, want 1", got)
	}
	// Tampered provDir (stray.txt added above) must surface valid=false and exit 1.
	if got := govern([]string{"-audit-report", "-cluster", "prod", "-evidence", evDir, "-provenance", provDir, "-rollout-state", rsPath, "-compliance", "baseline", "-markdown"}); got != 1 {
		t.Fatalf("audit-report with tampered provenance: got %d, want 1", got)
	}
	if got := govern([]string{"-audit-report", "-cluster", "prod", "-evidence", evDir, "-rollout-state", rsPath, "-compliance", "baseline", "-json"}); got != 0 {
		t.Fatalf("audit-report clean json: got %d, want 0", got)
	}
	if got := govern([]string{"-evidence", evDir, "-retain-days", "30", "-keep-min", "1"}); got != 0 {
		t.Fatalf("evidence retention preview: got %d, want 0", got)
	}
	auditLog := filepath.Join(dir, "audit.jsonl")
	sink, err := guard.OpenJSONLAuditSink(auditLog)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Emit(guard.AuditEvent{At: time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC), Cluster: "prod", Kind: "cycle", Outcome: "converged"}); err != nil {
		t.Fatal(err)
	}
	if got := govern([]string{"-verify-audit-log", auditLog}); got != 0 {
		t.Fatalf("verify-audit-log valid: got %d, want 0", got)
	}
	irDir := filepath.Join(dir, "intent-revs")
	if _, err := guard.AppendControlRevision(irDir, guard.ControlRevision{
		At:                time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC),
		Cluster:           "prod",
		IntentDigest:      ref,
		Approvers:         []string{"alice"},
		VerificationLevel: guard.AssuranceVerified,
	}); err != nil {
		t.Fatal(err)
	}
	if got := govern([]string{"-intent-revisions", irDir}); got != 0 {
		t.Fatalf("intent-revisions valid: got %d, want 0", got)
	}
	exExp := time.Now().UTC().Add(30 * 24 * time.Hour)
	signedEx, err := guard.NewSignedSecurityException(&guard.SecurityException{
		APIVersion: guard.SecurityExceptionAPIVersion,
		Kind:       guard.SecurityExceptionKind,
		Metadata:   guard.IntentMetadata{Name: "cli-ex"},
		Spec: guard.SecurityExceptionSpec{
			Workload: "shop/web", Control: "non-root", Justification: "vendor", Owner: "shop",
			ExpiresAt: &exExp, ApprovalRequired: true, ApprovedBy: "alice",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := os.ReadFile(privFile)
	if err != nil {
		t.Fatal(err)
	}
	privRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(privBytes)))
	if err != nil {
		t.Fatal(err)
	}
	if err := signedEx.Sign(ed25519.PrivateKey(privRaw)); err != nil {
		t.Fatal(err)
	}
	signedExPath := filepath.Join(dir, "signed-ex.json")
	if err := guard.SaveSignedSecurityException(signedExPath, signedEx); err != nil {
		t.Fatal(err)
	}
	if got := govern([]string{"-verify-exception", signedExPath, "-trusted-key", pubFile}); got != 0 {
		t.Fatalf("verify-exception valid: got %d, want 0", got)
	}
	if err := signedEx.Revoke("fixed", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	revokedExPath := filepath.Join(dir, "revoked-ex.json")
	if err := guard.SaveSignedSecurityException(revokedExPath, signedEx); err != nil {
		t.Fatal(err)
	}
	if got := govern([]string{"-verify-exception", revokedExPath, "-trusted-key", pubFile}); got != 1 {
		t.Fatalf("verify-exception revoked: got %d, want 1", got)
	}
	rawExPath := write("raw-ex.yaml", "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityException\nmetadata:\n  name: raw-ex\nspec:\n  workload: shop/web\n  control: non-root\n  justification: vendor\n  owner: shop\n  expiresAt: "+exExp.Format(time.RFC3339)+"\n  approvalRequired: true\n  approvedBy: alice\n")
	cliSignedEx := filepath.Join(dir, "cli-signed-ex.json")
	if got := govern([]string{"-sign-exception", rawExPath, "-sign-key", privFile, "-out", cliSignedEx}); got != 0 {
		t.Fatalf("sign-exception: got %d, want 0", got)
	}
	if got := govern([]string{"-verify-exception", cliSignedEx, "-trusted-key", pubFile}); got != 0 {
		t.Fatalf("verify CLI-signed exception: got %d, want 0", got)
	}
	cliRevokedEx := filepath.Join(dir, "cli-revoked-ex.json")
	if got := govern([]string{"-revoke-exception", cliSignedEx, "-reason", "upgraded", "-out", cliRevokedEx}); got != 0 {
		t.Fatalf("revoke-exception: got %d, want 0", got)
	}
	if got := govern([]string{"-verify-exception", cliRevokedEx, "-trusted-key", pubFile}); got != 1 {
		t.Fatalf("verify CLI-revoked exception: got %d, want 1", got)
	}
	if got := clusters([]string{"-intent", filepath.Join(dir, "x.yaml")}); got != 2 {
		t.Fatalf("clusters -intent without -posture: got %d, want 2", got)
	}

	for _, bad := range [][]string{nil, {"-inherit", org, "-proposal", goodProp}, {"-rollout", rollReady, "-evidence", evDir}, {"-trusted-key", pubPath}, {"-anchor", anchorPath}, {"-posture", posturePath}, {"-markdown"}, {"-revisions-file", "x.yaml"}, {"-audit-report", "-json", "-markdown"}, {"-audit-report", "-inherit", org}, {"extra"}} {
		if got := govern(bad); got != 2 {
			t.Errorf("govern(%v): got %d, want 2", bad, got)
		}
	}
}

// The usage text, the unknown-command error, and the dispatch in main()
// are three hand-written lists of the same commands; this keeps them
// agreeing when a subcommand is added.
func TestUsageListsEveryCommand(t *testing.T) {
	commands := []string{"mutation-lock", "mutation-journal", "check", "export", "watch", "learn", "clusters", "compare", "revisions", "reconcile", "govern", "queue", "mcp", "report", "version"}
	for _, c := range commands {
		if !strings.Contains(usage, "diamondkube "+c+" ") && !strings.Contains(usage, "diamondkube "+c+"\n") {
			t.Errorf("usage does not list %q", c)
		}
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range commands {
		if !strings.Contains(string(src), `args[0] == "`+c+`"`) {
			t.Errorf("main() does not dispatch %q", c)
		}
	}
}

// Stopping while something runs waits for it. Without that, half of the rules could be left.
func TestStopWaitsForWhatRuns(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	begun, finish := make(chan bool), make(chan bool)
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(begun)
		<-finish
		_, _ = io.WriteString(w, "all of it")
	})}
	ctx, stop := context.WithCancel(t.Context())
	ended, answer := make(chan error, 1), make(chan string, 1)
	go func() { ended <- serve(ctx, func() {}, srv, l) }()
	go func() {
		r, err := http.Get("http://" + l.Addr().String())
		if err != nil {
			answer <- err.Error()
			return
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		answer <- string(b)
	}()
	<-begun
	stop()
	select {
	case err := <-ended:
		t.Fatal("it stopped while something was running:", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(finish)
	if got := <-answer; got != "all of it" {
		t.Error(got)
	}
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

// Someone who started it through kubectl must be able to copy the commands from the help.
func TestHelpNamesThePlugin(t *testing.T) {
	if got := help("/usr/local/bin/diamondkube"); got != usage {
		t.Errorf("the program itself: %s", got)
	}
	for _, started := range []string{"/x/kubectl-diamondkube", "kubectl-diamondkube.exe"} {
		got := help(started)
		if strings.Contains(got, "\n  diamondkube") || strings.Count(got, "\n  kubectl diamondkube") != strings.Count(usage, "\n  diamondkube") {
			t.Errorf("%s: %s", started, got)
		}
	}
}

// Destructive recovery options are rejected before contacting the cluster unless complete.
func TestMutationLockRecoveryNeedsExplicitConfirmation(t *testing.T) {
	for _, args := range [][]string{
		{"-recover"},
		{"-recover", "-context", "one", "-holder", "holder", "-uid", "uid", "-resource-version", "1"},
		{"-recover", "-holder", "holder", "-uid", "uid", "-resource-version", "1", "-confirm-stopped"},
		{"-confirm-stopped"},
		{"-uid", "uid"},
	} {
		if err := mutationLock(args); err == nil || !strings.Contains(err.Error(), "recover") {
			t.Errorf("invalid recovery flags %v: %v", args, err)
		}
	}
}

func TestMutationLockReconcileFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-reconcile"},
		{"-reconcile", "-context", "one", "-holder", "holder"},
		{"-reconcile", "-context", "one", "-uid", "uid"},
		{"-reconcile", "-context", "one", "-holder", "holder", "-uid", "uid", "-confirm-stopped"},
		{"-reconcile", "-context", "one", "-holder", "holder", "-uid", "uid", "-resource-version", "1"},
		{"-reconcile", "-recover"},
	} {
		if err := mutationLock(args); err == nil || !strings.Contains(err.Error(), "reconcile") {
			t.Errorf("invalid reconciliation flags %v: %v", args, err)
		}
	}
}

func TestMutationLockResolveFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-resolve"},
		{"-resolve", "-context", "one", "-holder", "holder", "-uid", "uid", "-resource-version", "1", "-confirm-stopped"},
		{"-resolve", "-context", "one", "-holder", "holder", "-uid", "uid", "-resource-version", "1", "-evidence", "digest"},
		{"-resolve", "-reconcile"},
		{"-resolve", "-recover"},
		{"-evidence", "digest"},
	} {
		if err := mutationLock(args); err == nil || !strings.Contains(err.Error(), "resolve") {
			t.Errorf("invalid resolution flags %v: %v", args, err)
		}
	}
}

func TestMutationJournalFlags(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"-context", "one", "-retain-days", "0"},
		{"-context", "one", "-retain-days", "3651"},
		{"-context", "one", "-archive", "-prune"},
		{"-context", "one", "-archive"},
		{"-context", "one", "-holder", "holder"},
		{"-context", "one", "-prune", "-holder", "holder", "-uid", "uid"},
		{"-context", "one", "-prune", "-holder", "holder", "-uid", "uid", "-archive-file", "saved.json"},
		{"-context", "one", "-confirm-archived"},
	} {
		if err := mutationJournal(args); err == nil {
			t.Errorf("invalid journal flags accepted: %v", args)
		}
	}
}

func TestIntentReconciliationCapabilityGap(t *testing.T) {
	for _, tc := range []struct {
		compiled *guard.CompiledIntent
		want     string
	}{
		{nil, guard.ThreeWayConverged},
		{&guard.CompiledIntent{Convergable: true}, guard.ThreeWayConverged},
		{&guard.CompiledIntent{Gaps: []guard.IntentGap{{Domain: "identity"}}}, guard.ThreeWayUnknownState},
		{&guard.CompiledIntent{Convergable: true, Gaps: []guard.IntentGap{{Domain: "identity"}}}, guard.ThreeWayUnknownState},
	} {
		if got := intentReconciliation(guard.ThreeWayConverged, tc.compiled); got != tc.want {
			t.Errorf("compiled=%+v: got %s want %s", tc.compiled, got, tc.want)
		}
	}
}

func TestRemediationQueueCLI(t *testing.T) {
	dir := t.TempDir()
	queueDir := filepath.Join(dir, "queue")
	plan, err := guard.BuildRemediationPlan(&guard.ThreeWayReport{Items: []guard.ThreeWayItem{{
		Key: "NetworkPolicy/shop/deny", Status: guard.ThreeWayDesiredChanged, Action: "create", DesiredSHA256: strings.Repeat("a", 64),
	}}}, guard.IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	planFile := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	intent := strings.Repeat("b", 64)
	run := func(args ...string) int {
		return remediationQueue(append([]string{"-dir", queueDir}, args...))
	}
	if run("-enqueue", planFile, "-cluster", "cluster", "-intent-digest", intent) != 0 {
		t.Fatal("enqueue failed")
	}
	q, err := guard.LoadRemediationQueue(queueDir)
	if err != nil || len(q.Entries) != 1 {
		t.Fatalf("queue: %+v %v", q, err)
	}
	id := q.Entries[0].ID
	if run("-list") != 0 || run("-list", "-cluster", "cluster") == 0 || run("-review", id, "-quorum", "1") == 0 {
		t.Fatal("list or validation failed")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := guard.NewPlanApproval(plan, "cluster", "alice", []string{"shop"}, false, time.Hour, "reviewed", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Sign(priv); err != nil {
		t.Fatal(err)
	}
	approvalFile, keyFile := filepath.Join(dir, "approval.json"), filepath.Join(dir, "alice.pub")
	if err := guard.SavePlanApproval(approvalFile, a); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)), 0o600); err != nil {
		t.Fatal(err)
	}
	if run("-review", id, "-approvals", approvalFile, "-trusted-key", keyFile, "-quorum", "1") != 0 {
		t.Fatal("review failed")
	}
	check := []string{"-check", id, "-plan", planFile, "-cluster", "cluster", "-intent-digest", intent, "-trusted-key", keyFile, "-quorum", "1"}
	if run(check...) != 0 || run("-cancel", id, "-reason", "stop") != 0 || run(check...) == 0 {
		t.Fatal("eligibility or cancellation failed")
	}
}
