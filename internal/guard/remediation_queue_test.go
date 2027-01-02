package guard

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func queueTestPlan(t *testing.T, name string) *RemediationPlan {
	t.Helper()
	p, err := BuildRemediationPlan(&ThreeWayReport{Items: []ThreeWayItem{{
		Key: "NetworkPolicy/shop/" + name, Status: ThreeWayDesiredChanged, Action: "create", DesiredSHA256: strings.Repeat("a", 64),
	}}}, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func queueTestApproval(t *testing.T, p *RemediationPlan, cluster, actor string, now time.Time, ttl time.Duration) (*PlanApproval, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewPlanApproval(p, cluster, actor, []string{"shop"}, false, ttl, "reviewed", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Sign(priv); err != nil {
		t.Fatal(err)
	}
	return a, pub
}

func TestRemediationQueueLifecycle(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	intent := strings.Repeat("b", 64)
	p := queueTestPlan(t, "deny")
	id, err := EnqueueRemediation(dir, "cluster-uid", intent, p, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EnqueueRemediation(dir, "cluster-uid", intent, p, now, time.Hour); err == nil {
		t.Fatal("duplicate proposal accepted")
	}
	a, keyA := queueTestApproval(t, p, "cluster-uid", "alice", now, 20*time.Minute)
	b, keyB := queueTestApproval(t, p, "cluster-uid", "bob", now, 20*time.Minute)
	policy := AuthorizationPolicy{MinApprovers: 2, TrustedApprovers: []ed25519.PublicKey{keyA, keyB}}
	approvals := []*PlanApproval{a, b}
	check := func(cluster, digest string, plan *RemediationPlan, pol AuthorizationPolicy, at time.Time) error {
		_, err := CheckQueuedRemediation(dir, id, cluster, digest, plan, pol, at)
		return err
	}
	if check("cluster-uid", intent, p, policy, now) == nil {
		t.Fatal("unreviewed proposal became eligible")
	}
	for _, invalid := range [][]*PlanApproval{{a}, {a, a}, {nil, b}} {
		if err := ReviewQueuedRemediation(dir, id, invalid, policy, now); err == nil {
			t.Fatal("invalid quorum accepted")
		}
	}
	if err := ReviewQueuedRemediation(dir, id, approvals, policy, now); err != nil {
		t.Fatal(err)
	}
	q, err := LoadRemediationQueue(dir)
	if err != nil || q.Sequence != 2 || len(q.Entries) != 1 || q.Entries[0].Status(now) != "reviewed" {
		t.Fatalf("reloaded queue: %+v %v", q, err)
	}
	if err := check("cluster-uid", intent, p, policy, now); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		cluster, intent string
		plan            *RemediationPlan
		policy          AuthorizationPolicy
		at              time.Time
	}{
		{"other", intent, p, policy, now},
		{"cluster-uid", strings.Repeat("c", 64), p, policy, now},
		{"cluster-uid", intent, queueTestPlan(t, "different"), policy, now},
		{"cluster-uid", intent, p, AuthorizationPolicy{MinApprovers: 1, TrustedApprovers: []ed25519.PublicKey{keyA}}, now},
		{"cluster-uid", intent, p, AuthorizationPolicy{MinApprovers: 2}, now},
		{"cluster-uid", intent, p, policy, now.Add(20 * time.Minute)},
		{"cluster-uid", intent, p, policy, now.Add(time.Hour)},
		{"cluster-uid", intent, p, policy, now.Add(-time.Second)},
	} {
		if err := check(tt.cluster, tt.intent, tt.plan, tt.policy, tt.at); err == nil {
			t.Errorf("unsafe eligibility: %+v", tt)
		}
	}
	// Trust removal, separation of duties and current exception policy are re-evaluated.
	separated := policy
	separated.RequireSeparation, separated.Executor = true, "alice"
	if check("cluster-uid", intent, p, separated, now) == nil {
		t.Fatal("separation-of-duties policy bypassed")
	}
	lower := AuthorizationPolicy{MinApprovers: 1, TrustedApprovers: []ed25519.PublicKey{keyA, keyB}}
	if err := ReviewQueuedRemediation(dir, id, []*PlanApproval{a}, lower, now); err == nil {
		t.Fatal("recorded quorum was weakened")
	}
	if q.Entries[0].Status(now.Add(20*time.Minute)) != "approval-expired" {
		t.Fatal("approval expiry hidden")
	}
	if err := CancelQueuedRemediation(dir, id, "operator stopped rollout", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if check("cluster-uid", intent, p, policy, now.Add(time.Minute)) == nil {
		t.Fatal("cancelled proposal became eligible")
	}
	if err := ReviewQueuedRemediation(dir, id, approvals, policy, now.Add(time.Minute)); err == nil {
		t.Fatal("cancelled proposal was revived")
	}
	q, err = LoadRemediationQueue(dir)
	if err != nil || q.Sequence != 3 || q.Entries[0].Status(now) != "cancelled" {
		t.Fatalf("cancelled queue: %+v %v", q, err)
	}
}

func TestRemediationQueueRejectsUnsafeInput(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	p := queueTestPlan(t, "deny")
	intent := strings.Repeat("b", 64)
	for _, ttl := range []time.Duration{0, -time.Second, 25 * time.Hour} {
		if _, err := EnqueueRemediation(t.TempDir(), "cluster", intent, p, now, ttl); err == nil {
			t.Fatal("invalid proposal TTL accepted")
		}
	}
	tampered := *p
	tampered.Mode = IntentRemediationObserve
	if _, err := EnqueueRemediation(t.TempDir(), "cluster", intent, &tampered, now, time.Hour); err == nil {
		t.Fatal("tampered plan accepted")
	}
	observe, err := BuildRemediationPlan(&ThreeWayReport{Items: []ThreeWayItem{{Key: "NetworkPolicy/shop/deny", Status: ThreeWayDesiredChanged, Action: "create"}}}, IntentRemediationObserve)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EnqueueRemediation(t.TempDir(), "cluster", intent, observe, now, time.Hour); err == nil {
		t.Fatal("observe-only plan accepted")
	}
	dir := t.TempDir()
	id, err := EnqueueRemediation(dir, "cluster", intent, p, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a, pub := queueTestApproval(t, p, "other", "alice", now, time.Hour)
	if err := ReviewQueuedRemediation(dir, id, []*PlanApproval{a}, AuthorizationPolicy{MinApprovers: 1, TrustedApprovers: []ed25519.PublicKey{pub}}, now); err == nil {
		t.Fatal("cross-cluster approval accepted")
	}
}

func TestRemediationQueueIntegrityAndContention(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Now().UTC()
	intent := strings.Repeat("b", 64)
	p := queueTestPlan(t, "deny")
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range cap(results) {
		wg.Go(func() {
			_, err := EnqueueRemediation(dir, "cluster", intent, p, now, time.Hour)
			results <- err
		})
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		}
	}
	q, err := LoadRemediationQueue(dir)
	if winners != 1 || err != nil || q.Sequence != 1 {
		t.Fatalf("expected one committed proposal, got %d: %+v %v", winners, q, err)
	}
	// An interrupted staging write is not a published event.
	if err := os.WriteFile(filepath.Join(dir, ".queue-stage-crash"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRemediationQueue(dir); err != nil {
		t.Fatal(err)
	}
	event := filepath.Join(dir, queueFilename(1))
	b, err := os.ReadFile(event)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(event, []byte(strings.Replace(string(b), "cluster", "other", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRemediationQueue(dir); err == nil {
		t.Fatal("modified event accepted")
	}
	if err := os.WriteFile(event, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(event, filepath.Join(dir, queueFilename(2))); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRemediationQueue(dir); err == nil {
		t.Fatal("sequence gap accepted")
	}
}

func TestRemediationQueueConcurrentDifferentEvents(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Now().UTC()
	root, err := openQueue(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	first, err := loadQueueRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadQueueRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	event := func(name string) queueEvent {
		plan := queueTestPlan(t, name)
		id, err := queueID("cluster", plan.Digest)
		if err != nil {
			t.Fatal(err)
		}
		return queueEvent{Kind: "enqueue", ID: id, At: now, Proposal: &QueuedRemediation{
			ID: id, Cluster: "cluster", IntentDigest: strings.Repeat("b", 64), Plan: plan, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}}
	}
	if err := appendQueueEvent(root, first, event("one")); err != nil {
		t.Fatal(err)
	}
	other := event("two")
	if err := appendQueueEvent(root, second, other); err == nil {
		t.Fatal("stale writer overwrote sequence")
	}
	q, err := loadQueueRoot(root)
	if err != nil || q.Sequence != 1 {
		t.Fatalf("invalid chain after concurrent write: %+v %v", q, err)
	}
	if err := appendQueueEvent(root, q, other); err != nil {
		t.Fatal(err)
	}
	q, err = loadQueueRoot(root)
	if err != nil || q.Sequence != 2 || len(q.Entries) != 2 {
		t.Fatalf("reload and retry failed: %+v %v", q, err)
	}
}

func TestRemediationQueueRefreshAndSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Now().UTC()
	intent := strings.Repeat("b", 64)
	p := queueTestPlan(t, "deny")
	id, err := EnqueueRemediation(dir, "cluster", intent, p, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a, pub := queueTestApproval(t, p, "cluster", "alice", now, time.Minute)
	policy := AuthorizationPolicy{MinApprovers: 1, TrustedApprovers: []ed25519.PublicKey{pub}}
	if err := ReviewQueuedRemediation(dir, id, []*PlanApproval{a}, policy, now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Minute)
	fresh, newPub := queueTestApproval(t, p, "cluster", "alice", later, time.Minute)
	newPolicy := AuthorizationPolicy{MinApprovers: 1, TrustedApprovers: []ed25519.PublicKey{newPub}}
	if err := ReviewQueuedRemediation(dir, id, []*PlanApproval{fresh}, newPolicy, later); err != nil {
		t.Fatal(err)
	}
	eligibility, err := CheckQueuedRemediation(dir, id, "cluster", intent, p, newPolicy, later)
	q, loadErr := LoadRemediationQueue(dir)
	if err != nil || loadErr != nil || !eligibility.EligibleForLivePrecheck || eligibility.QueueHead != q.Head ||
		len(eligibility.ApprovalDigests) != 1 || eligibility.ApprovalDigests[0] != fresh.Digest {
		t.Fatalf("fresh review not reflected: %+v %v %v", eligibility, err, loadErr)
	}
	t.Run("symlink", func(t *testing.T) {
		name := filepath.Join(dir, queueFilename(3))
		outside := filepath.Join(t.TempDir(), "event.json")
		if err := os.Rename(name, outside); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, name); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := LoadRemediationQueue(dir); err == nil {
			t.Fatal("symlink event accepted")
		}
	})
}
