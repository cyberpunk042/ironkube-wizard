package guard

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	kjson "sigs.k8s.io/json"
)

const (
	queueVersion      = 1
	queueMaxEvents    = 256
	queueMaxEventSize = 1024 * 1024
	queueMaxBytes     = 32 * 1024 * 1024
	queueMaxTTL       = 24 * time.Hour
	queueMaxApprovals = 32
)

// QueuedRemediation holds an immutable plan and the latest recorded review. A recorded
// review is historical, never an authorization to write or proof of live convergence.
type QueuedRemediation struct {
	ID           string           `json:"id"`
	Cluster      string           `json:"cluster"`
	IntentDigest string           `json:"intentDigest"`
	Plan         *RemediationPlan `json:"plan"`
	CreatedAt    time.Time        `json:"createdAt"`
	ExpiresAt    time.Time        `json:"expiresAt"`
	Approvals    []*PlanApproval  `json:"approvals,omitempty"`
	Quorum       int              `json:"quorum,omitempty"`
	ReviewedAt   time.Time        `json:"reviewedAt,omitempty"`
	CancelledAt  time.Time        `json:"cancelledAt,omitempty"`
	CancelReason string           `json:"cancelReason,omitempty"`
}

// RemediationQueue is a verified, read-only snapshot of the local event chain.
type RemediationQueue struct {
	Head     string               `json:"head,omitempty"`
	Sequence int                  `json:"sequence"`
	Entries  []*QueuedRemediation `json:"entries"`
	lastAt   time.Time
	bytes    int
}

// queueEvent is one exclusive, sequence-addressed append to the queue.
type queueEvent struct {
	Version   int                `json:"version"`
	Sequence  int                `json:"sequence"`
	Previous  string             `json:"previous,omitempty"`
	At        time.Time          `json:"at"`
	Kind      string             `json:"kind"`
	ID        string             `json:"id"`
	Proposal  *QueuedRemediation `json:"proposal,omitempty"`
	Approvals []*PlanApproval    `json:"approvals,omitempty"`
	Quorum    int                `json:"quorum,omitempty"`
	Reason    string             `json:"reason,omitempty"`
	Digest    string             `json:"digest"`
}

// queueHash hashes canonical JSON, including every immutable proposal and review field.
func queueHash(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// queueID prevents duplicate submissions of the same cluster and plan within a queue.
func queueID(cluster, plan string) (string, error) {
	return queueHash([2]string{cluster, plan})
}

// queueEventDigest seals the entire event except its own digest.
func queueEventDigest(e queueEvent) (string, error) {
	e.Digest = ""
	return queueHash(e)
}

// queuePlan rejects plans that do not require explicit approval or contain non-direct steps.
func queuePlan(p *RemediationPlan) error {
	if err := p.VerifyDigest(); err != nil {
		return err
	}
	if (p.Mode != IntentRemediationApprovalRequired && p.Mode != IntentRemediationControlled) ||
		(p.Decision != DecisionApprovalRequired && p.Decision != DecisionElevatedApproval) || len(p.Steps) == 0 {
		return errors.New("queue requires a nonempty explicit-approval remediation plan")
	}
	seen := map[string]bool{}
	risk, decision := RiskLow, DecisionNone
	for _, s := range p.Steps {
		if seen[s.Key] || s.Key == "" || s.GitOpsOwner != "" || !slices.Contains([]string{"create", "update", "delete"}, s.Action) ||
			s.Decision == DecisionStop || s.Risk == RiskUnknown {
			return errors.New("queue refuses duplicate, unknown, or non-direct remediation steps")
		}
		seen[s.Key] = true
		if s.Risk != classifyStepRisk(ThreeWayItem{Key: s.Key, Status: s.Status, Action: s.Action}) || s.Decision != decisionForStep(s.Risk, p.Mode) {
			return errors.New("queue refuses inconsistent step risk or decision")
		}
		if s.Action != "delete" && !validFingerprint(s.DesiredSHA256) {
			return errors.New("queue step requires an exact desired fingerprint")
		}
		if s.Action != "create" && (!validFingerprint(s.ObservedSHA256) || s.ObservedUID == "" || s.ObservedVersion == "") {
			return errors.New("queue step requires exact observed fingerprint and identity")
		}
		if riskRank(s.Risk) > riskRank(risk) {
			risk = s.Risk
		}
		if decisionRank(s.Decision) > decisionRank(decision) {
			decision = s.Decision
		}
	}
	if risk != p.OverallRisk || decision != p.Decision {
		return errors.New("queue refuses inconsistent overall risk or decision")
	}
	return nil
}

// Status reports historical state and proposal expiry. Reviewed never means executable.
func (e *QueuedRemediation) Status(now time.Time) string {
	switch {
	case !e.CancelledAt.IsZero():
		return "cancelled"
	case !now.Before(e.ExpiresAt):
		return "expired"
	case !e.ReviewedAt.IsZero():
		for _, approval := range e.Approvals {
			if !now.Before(approval.ExpiresAt) {
				return "approval-expired"
			}
		}
		return "reviewed"
	default:
		return "pending"
	}
}

// find selects a proposal by its full deterministic ID.
func (q *RemediationQueue) find(id string) (*QueuedRemediation, error) {
	for _, e := range q.Entries {
		if e.ID == id {
			return e, nil
		}
	}
	return nil, errors.New("unknown remediation queue ID")
}

// verifyQueueProposal validates all original proposal fields, without trusting any review state.
func verifyQueueProposal(p *QueuedRemediation, id string, at time.Time) error {
	if p == nil || p.CreatedAt.IsZero() || !p.CreatedAt.Equal(at) || !p.ExpiresAt.After(at) || p.ExpiresAt.Sub(at) > queueMaxTTL ||
		!validFingerprint(p.IntentDigest) || p.Cluster == "" || strings.TrimSpace(p.Cluster) != p.Cluster ||
		len(p.Approvals) != 0 || p.Quorum != 0 || !p.ReviewedAt.IsZero() || !p.CancelledAt.IsZero() || p.CancelReason != "" {
		return errors.New("invalid remediation queue proposal")
	}
	if _, err := cleanApprovalText("cluster", p.Cluster, true); err != nil {
		return err
	}
	if err := queuePlan(p.Plan); err != nil {
		return err
	}
	want, err := queueID(p.Cluster, p.Plan.Digest)
	if err != nil || want != id || p.ID != id {
		return errors.New("remediation queue proposal identity mismatch")
	}
	return nil
}

// verifyQueueReview checks the persisted approval material structurally; trust is always
// independently supplied when a review is recorded or assessed.
func verifyQueueReview(p *QueuedRemediation, approvals []*PlanApproval, quorum int, at time.Time) error {
	if quorum < 1 || quorum > len(approvals) || len(approvals) > queueMaxApprovals || quorum < p.Quorum ||
		at.Before(p.CreatedAt) || !at.Before(p.ExpiresAt) {
		return errors.New("invalid queue review quorum or time")
	}
	for _, a := range approvals {
		if err := a.Verify(); err != nil {
			return err
		}
		if a.Cluster != p.Cluster || a.PlanDigest != p.Plan.Digest || a.ApprovedAt.After(at) || !at.Before(a.ExpiresAt) ||
			a.SignerKey == "" || a.Signature == "" {
			return errors.New("queue review contains an unsigned, expired or mismatched approval")
		}
	}
	return nil
}

// replay verifies each event and its legal transition, then advances the snapshot.
func (q *RemediationQueue) replay(e queueEvent) error {
	digest, err := queueEventDigest(e)
	if err != nil || digest != e.Digest || e.Version != queueVersion || e.Sequence != q.Sequence+1 ||
		e.Previous != q.Head || e.At.IsZero() || e.At.Before(q.lastAt) || !validFingerprint(e.ID) {
		return errors.New("invalid remediation queue event chain")
	}
	switch e.Kind {
	case "enqueue":
		if _, err := q.find(e.ID); err == nil || len(e.Approvals) != 0 || e.Quorum != 0 || e.Reason != "" {
			return errors.New("duplicate or malformed queue proposal")
		}
		if err := verifyQueueProposal(e.Proposal, e.ID, e.At); err != nil {
			return err
		}
		q.Entries = append(q.Entries, e.Proposal)
	case "review", "cancel":
		p, err := q.find(e.ID)
		if err != nil || e.Proposal != nil || !p.CancelledAt.IsZero() {
			return errors.New("invalid or terminal queue transition")
		}
		if e.Kind == "review" {
			if e.Reason != "" {
				return errors.New("unexpected review reason")
			}
			if err := verifyQueueReview(p, e.Approvals, e.Quorum, e.At); err != nil {
				return err
			}
			p.Approvals, p.Quorum, p.ReviewedAt = e.Approvals, e.Quorum, e.At
		} else {
			reason, err := cleanApprovalText("cancellation reason", e.Reason, true)
			if err != nil || reason != e.Reason || len(e.Approvals) != 0 || e.Quorum != 0 {
				return errors.New("invalid queue cancellation")
			}
			p.CancelledAt, p.CancelReason = e.At, reason
		}
	default:
		return errors.New("unknown remediation queue event")
	}
	q.Sequence, q.Head, q.lastAt = e.Sequence, e.Digest, e.At
	return nil
}

// queueFilename uses only the sequence, so concurrent appends cannot publish two events
// for the same predecessor, even when their payload digests differ.
func queueFilename(seq int) string { return fmt.Sprintf("event-%06d.json", seq) }

// openQueue refuses a symlink or non-directory at the queue root.
func openQueue(dir string) (*os.Root, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("remediation queue path must be a real directory")
	}
	return os.OpenRoot(dir)
}

// loadQueueRoot reads bounded regular files, rejecting gaps, unexpected entries and
// malformed or modified events. Unpublished staging files are never replayed.
func loadQueueRoot(root *os.Root) (*RemediationQueue, error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(queueMaxEvents*2 + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > queueMaxEvents*2 {
		return nil, errors.New("remediation queue directory exceeds entry limit")
	}
	var names []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".queue-stage-") && entry.Type().IsRegular() {
			continue
		}
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	q := &RemediationQueue{Entries: []*QueuedRemediation{}}
	if len(names) > queueMaxEvents {
		return nil, errors.New("remediation queue event limit exceeded")
	}
	for i, name := range names {
		if name != queueFilename(i+1) {
			return nil, errors.New("remediation queue contains a gap or unexpected file")
		}
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > queueMaxEventSize {
			return nil, errors.New("remediation queue event is not a bounded regular file")
		}
		eventFile, err := root.Open(name)
		if err != nil {
			return nil, err
		}
		b, readErr := io.ReadAll(io.LimitReader(eventFile, queueMaxEventSize+1))
		closeErr := eventFile.Close()
		if err := errors.Join(readErr, closeErr); err != nil {
			return nil, err
		}
		q.bytes += len(b)
		if len(b) > queueMaxEventSize || q.bytes > queueMaxBytes {
			return nil, errors.New("remediation queue exceeds size limit")
		}
		var e queueEvent
		strict, err := kjson.UnmarshalStrict(b, &e)
		if err := errors.Join(append(strict, err)...); err != nil {
			return nil, err
		}
		if err := q.replay(e); err != nil {
			return nil, fmt.Errorf("queue event %d: %w", i+1, err)
		}
	}
	return q, nil
}

// LoadRemediationQueue reads the entire local event chain without touching Kubernetes.
func LoadRemediationQueue(dir string) (*RemediationQueue, error) {
	root, err := openQueue(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return loadQueueRoot(root)
}

// appendQueueEvent publishes a synced, complete event by exclusive hard link. If a
// competing writer wins, retry from a freshly loaded chain; no existing event is replaced.
func appendQueueEvent(root *os.Root, q *RemediationQueue, e queueEvent) error {
	e.Version, e.Sequence, e.Previous = queueVersion, q.Sequence+1, q.Head
	var err error
	e.Digest, err = queueEventDigest(e)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > queueMaxEventSize || q.bytes+len(data) > queueMaxBytes || e.Sequence > queueMaxEvents {
		return errors.New("remediation queue capacity exceeded")
	}
	if err := q.replay(e); err != nil {
		return err
	}
	stage := ".queue-stage-" + rand.Text()
	f, err := root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(stage) }()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := root.Link(stage, queueFilename(e.Sequence)); err != nil {
		return fmt.Errorf("publish queue event (reload before retrying): %w", err)
	}
	return nil
}

// EnqueueRemediation records an exact proposal with a bounded lifetime. Duplicate
// cluster/plan pairs are intentionally rejected, including cancelled or expired entries.
func EnqueueRemediation(dir, cluster, intentDigest string, plan *RemediationPlan, now time.Time, ttl time.Duration) (string, error) {
	if err := queuePlan(plan); err != nil {
		return "", err
	}
	id, err := queueID(cluster, plan.Digest)
	if err != nil {
		return "", err
	}
	now = now.UTC()
	p := &QueuedRemediation{ID: id, Cluster: cluster, IntentDigest: intentDigest, Plan: plan, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	if err := verifyQueueProposal(p, id, now); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	root, err := openQueue(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	q, err := loadQueueRoot(root)
	if err != nil {
		return "", err
	}
	if err := appendQueueEvent(root, q, queueEvent{Kind: "enqueue", At: now, ID: id, Proposal: p}); err != nil {
		return "", err
	}
	return id, nil
}

// queueAuthorization always requires current external trust and a signed quorum.
// Previously recorded quorum can only be strengthened, never reduced.
func queueAuthorization(p *QueuedRemediation, approvals []*PlanApproval, now time.Time, policy AuthorizationPolicy) (*AuthorizationResult, error) {
	if len(policy.TrustedApprovers) == 0 || policy.MinApprovers < 1 || policy.MinApprovers > queueMaxApprovals {
		return nil, errors.New("queue requires explicit trusted keys and positive quorum")
	}
	policy.MinApprovers = max(policy.MinApprovers, p.Quorum)
	policy.RequireSignature = true
	if err := verifyQueueReview(p, approvals, policy.MinApprovers, now); err != nil {
		return nil, err
	}
	auth, err := AuthorizeRemediationWithQuorum(p.Plan, p.Cluster, approvals, now, policy)
	if err != nil {
		return nil, err
	}
	if !auth.Allowed {
		return nil, errors.New(auth.Reason)
	}
	// Reject surplus invalid/duplicate approvals rather than recording a misleading review.
	if len(auth.ApprovalDigests) != len(approvals) {
		return nil, errors.New("queue review contains invalid or duplicate approvals")
	}
	return auth, nil
}

// ReviewQueuedRemediation verifies and records signed approvals under external trust.
// It neither claims a job nor writes any Kubernetes resource.
func ReviewQueuedRemediation(dir, id string, approvals []*PlanApproval, policy AuthorizationPolicy, now time.Time) error {
	root, err := openQueue(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	q, err := loadQueueRoot(root)
	if err != nil {
		return err
	}
	p, err := q.find(id)
	if err != nil {
		return err
	}
	if p.Status(now) == "cancelled" || p.Status(now) == "expired" {
		return errors.New("queue proposal is terminal or expired")
	}
	if _, err := queueAuthorization(p, approvals, now, policy); err != nil {
		return err
	}
	return appendQueueEvent(root, q, queueEvent{Kind: "review", ID: id, At: now.UTC(), Approvals: approvals, Quorum: max(p.Quorum, policy.MinApprovers)})
}

// CancelQueuedRemediation records a terminal operator cancellation, without deleting history.
func CancelQueuedRemediation(dir, id, reason string, now time.Time) error {
	reason, err := cleanApprovalText("cancellation reason", reason, true)
	if err != nil {
		return err
	}
	root, err := openQueue(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	q, err := loadQueueRoot(root)
	if err != nil {
		return err
	}
	return appendQueueEvent(root, q, queueEvent{Kind: "cancel", ID: id, At: now.UTC(), Reason: reason})
}

// QueueEligibility is an offline point-in-time result, intentionally distinct from
// AuthorizationResult. The chain head helps a future worker detect concurrent changes.
type QueueEligibility struct {
	ID                      string    `json:"id"`
	EligibleForLivePrecheck bool      `json:"eligibleForLivePrecheck"`
	QueueHead               string    `json:"queueHead"`
	Cluster                 string    `json:"cluster"`
	IntentDigest            string    `json:"intentDigest"`
	PlanDigest              string    `json:"planDigest"`
	ApprovalDigests         []string  `json:"approvalDigests"`
	CheckedAt               time.Time `json:"checkedAt"`
}

// CheckQueuedRemediation revalidates a recorded review against an independently
// supplied current plan, cluster, intent and authorization policy. This is only
// offline eligibility for a subsequent live precheck, not a write authorization,
// reservation, replay guard, or substitute for ExecuteApprovedSteps.
func CheckQueuedRemediation(dir, id, cluster, intentDigest string, current *RemediationPlan, policy AuthorizationPolicy, now time.Time) (*QueueEligibility, error) {
	q, err := LoadRemediationQueue(dir)
	if err != nil {
		return nil, err
	}
	p, err := q.find(id)
	if err != nil {
		return nil, err
	}
	if p.Status(now) != "reviewed" || now.Before(p.ReviewedAt) {
		return nil, errors.New("queue proposal is not currently reviewed")
	}
	if err := queuePlan(current); err != nil {
		return nil, err
	}
	if p.Cluster != cluster || p.IntentDigest != intentDigest || p.Plan.Digest != current.Digest {
		return nil, errors.New("current cluster, intent or plan differs from queued proposal")
	}
	auth, err := queueAuthorization(p, p.Approvals, now, policy)
	if err != nil {
		return nil, err
	}
	return &QueueEligibility{ID: id, EligibleForLivePrecheck: true, QueueHead: q.Head, Cluster: cluster, IntentDigest: intentDigest,
		PlanDigest: auth.PlanDigest, ApprovalDigests: auth.ApprovalDigests, CheckedAt: now.UTC()}, nil
}
