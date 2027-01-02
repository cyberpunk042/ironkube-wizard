package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ReconciliationPendingPath identifies the local write-ahead marker for a saved setup.
// It is deliberately separate from the immutable cluster mutation journal.
func ReconciliationPendingPath(path string) string { return path + ".reconcile-pending" }

// CheckReconciliationPending refuses to treat an interrupted local commit as a
// completed reconciliation. Never expire or overwrite this marker automatically.
func CheckReconciliationPending(path string) error {
	name := ReconciliationPendingPath(path)
	if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("unresolved governed reconciliation at %s; inspect the mutation journal, evidence and saved revisions before resolving", name)
}

// ClusterID returns the stable cluster identity used by records, approvals and evidence.
func (c *Cluster) ClusterID(ctx context.Context) (string, error) { return c.clusterID(ctx) }

// RequireConvergableIntent prevents a compiled intent with capability gaps from
// being promoted to a successful governed execution.
func RequireConvergableIntent(compiled *CompiledIntent) error {
	if compiled == nil || !compiled.Convergable || len(compiled.Gaps) != 0 {
		return errors.New("security intent has unresolved capability gaps or no compilation; refusing governed convergence")
	}
	return nil
}

// sameSavedBaseline checks that the file still contains the baseline used for planning.
func sameSavedBaseline(path string, expected *Record) error {
	current, err := LoadRecord(path)
	if errors.Is(err, os.ErrNotExist) && expected == nil {
		return nil
	}
	if err != nil {
		return err
	}
	if expected == nil {
		return errors.New("saved baseline appeared after planning")
	}
	got, err := recordDigest(current)
	if err != nil {
		return err
	}
	want, err := recordDigest(expected)
	if err != nil {
		return err
	}
	if got != want {
		return errors.New("saved baseline changed after planning")
	}
	return nil
}

// retainRevision preserves the record before the next commit and avoids duplicate
// revisions when a successfully applied record is already at the head of the chain.
func retainRevision(dir string, r *Record, note string) (*RevisionSummary, error) {
	digest, err := recordDigest(r)
	if err != nil {
		return nil, err
	}
	revisions, err := ListRevisions(dir)
	if err != nil {
		return nil, err
	}
	if len(revisions) > 0 && revisions[0].Digest == digest {
		return &revisions[0], nil
	}
	return SaveRevision(dir, r, note)
}

// ExecuteAndCommitApprovedSteps composes the exact-step executor with the saved
// Record lifecycle. A local exclusive marker is established before policy writes
// and only removed after a confirmed skip or complete evidence/revision/provenance
// commit. On interruption, an operator must reconcile the journal and local state;
// a new run never silently adopts the uncertain live state.
func (c *Cluster) ExecuteAndCommitApprovedSteps(ctx context.Context, path string, req ExecuteStepsRequest) (*ExecuteResult, error) {
	if path == "" {
		return nil, errors.New("governed reconciliation requires a saved setup path")
	}
	if err := RequireConvergableIntent(req.Compiled); err != nil {
		return nil, err
	}
	if req.Compiled.IntentDigest != req.IntentDigest {
		return nil, errors.New("compiled intent does not match execution intent")
	}
	if err := req.Plan.VerifyDigest(); err != nil {
		return nil, err
	}
	if req.Desired == nil {
		return nil, errors.New("governed reconciliation requires desired policies")
	}
	cluster, err := c.clusterID(ctx)
	if err != nil {
		return nil, err
	}
	if req.Applied != nil && req.Applied.Cluster != cluster {
		return nil, errors.New("saved setup belongs to another cluster")
	}
	if err := CheckReconciliationPending(path); err != nil {
		return nil, err
	}
	if err := sameSavedBaseline(path, req.Applied); err != nil {
		return nil, err
	}
	if req.EvidenceDir == "" {
		req.EvidenceDir = filepath.Join(filepath.Dir(path), EvidenceFolder)
	}
	if req.ProvenanceDir == "" {
		req.ProvenanceDir = ProvenanceNextTo(path)
	}
	if req.IntentRevisionsDir == "" {
		req.IntentRevisionsDir = IntentRevisionsNextTo(path)
	}

	// The marker is the local cooperative guard, not a replacement for the
	// cluster-wide mutation Lease. Its content is sufficient to identify the
	// interrupted plan without exposing policy payloads or signing keys.
	prior := ""
	if req.Applied != nil {
		prior, err = recordDigest(req.Applied)
		if err != nil {
			return nil, err
		}
	}
	data, err := json.MarshalIndent(map[string]string{
		"cluster": cluster, "intentDigest": req.IntentDigest,
		"planDigest": req.Plan.Digest, "previousRecordDigest": prior,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	pending := ReconciliationPendingPath(path)
	f, err := os.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("reserve reconciliation commit: %w", err)
	}
	_, writeErr := f.Write(append(data, '\n'))
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return nil, fmt.Errorf("persist pending reconciliation: %w", err)
	}
	clear := func() error { return os.Remove(pending) }
	// Recheck after the exclusive reservation, before mutating anything.
	if err := sameSavedBaseline(path, req.Applied); err != nil {
		return nil, errors.Join(err, clear())
	}
	dir := RevisionsNextTo(path)
	revisions, err := ListRevisions(dir)
	if err != nil {
		return nil, errors.Join(err, clear())
	}
	if len(revisions) > 0 && revisions[0].Cluster != cluster {
		return nil, errors.Join(errors.New("revision store belongs to another cluster"), clear())
	}
	if req.Applied != nil {
		if _, err := retainRevision(dir, req.Applied, "baseline before governed reconciliation"); err != nil {
			return nil, errors.Join(err, clear())
		}
	}
	req.RecordDigest = "" // only a successfully committed revision may populate this link
	req.commitRecord = func(vctx context.Context) (*RevisionSummary, error) {
		lock, err := c.InspectMutationLease(vctx)
		if err != nil {
			return nil, err
		}
		if lock.Exists {
			return nil, errors.New("another mutation Lease is present before baseline commit")
		}
		// Independently re-read the cluster after the executor's verification:
		// never treat a merely successful callback as an applied baseline.
		if err := sameSavedBaseline(path, req.Applied); err != nil {
			return nil, err
		}
		observed, err := c.ObserveThreeWay(vctx, req.Desired, req.Applied)
		if err != nil {
			return nil, err
		}
		report, err := ReconcileThreeWay(req.Desired, req.Applied, observed)
		if err != nil {
			return nil, err
		}
		if report.Status != ThreeWayConverged {
			return nil, fmt.Errorf("live state changed before baseline commit: %s", report.Status)
		}
		next, err := c.record(vctx, req.Desired)
		if err != nil {
			return nil, err
		}
		if next.Cluster != cluster {
			return nil, errors.New("cluster identity changed before baseline commit")
		}
		// The record reads live specs: confirm those specs still match the
		// independently verified desired policies before persisting them.
		want, err := policyDigestMap(req.Desired.policies)
		if err != nil {
			return nil, err
		}
		got, err := policyDigestMap(next.policies())
		if err != nil {
			return nil, err
		}
		if len(got) != len(want) {
			return nil, errors.New("record policy set differs from verified desired state")
		}
		for k, d := range want {
			if got[k] != d {
				return nil, fmt.Errorf("record fingerprint differs for %s", k)
			}
		}
		observed, err = c.ObserveThreeWay(vctx, req.Desired, req.Applied)
		if err != nil {
			return nil, err
		}
		report, err = ReconcileThreeWay(req.Desired, req.Applied, observed)
		if err != nil || report.Status != ThreeWayConverged {
			return nil, errors.Join(err, errors.New("live state changed during record capture"))
		}
		rev, err := retainRevision(dir, next, "verified governed reconciliation")
		if err != nil {
			return nil, err
		}
		if err := sameSavedBaseline(path, req.Applied); err != nil {
			return nil, err
		}
		lock, err = c.InspectMutationLease(vctx)
		if err != nil {
			return nil, err
		}
		if lock.Exists {
			return nil, errors.New("another mutation Lease appeared during baseline commit")
		}
		if err := next.Save(path); err != nil {
			return nil, err
		}
		return rev, nil
	}
	res, err := c.ExecuteApprovedSteps(ctx, req)
	if err != nil && res == nil {
		// The executor returns a nil result only before entering the mutation path.
		return nil, errors.Join(err, clear())
	}
	if err == nil && res != nil && res.Revision != nil && res.EvidenceEntry != nil && res.Provenance != nil {
		if _, revErr := AppendControlRevision(req.IntentRevisionsDir, ControlRevision{
			At:                res.Evidence.At,
			Cluster:           cluster,
			IntentDigest:      req.IntentDigest,
			CompilerVersion:   req.Compiled.CompilerVersion,
			Capabilities:      req.Compiled.Capabilities,
			Gaps:              req.Compiled.Gaps,
			PlanDigest:        req.Plan.Digest,
			ApprovalDigests:   res.Authorization.ApprovalDigests,
			Approvers:         res.Authorization.Approvers,
			JournalRef:        res.Evidence.JournalRef,
			EvidenceDigest:    res.Evidence.Digest,
			VerificationLevel: res.Evidence.VerificationLevel,
		}); revErr != nil {
			return res, errors.Join(fmt.Errorf("append unified control revision: %w", revErr), fmt.Errorf("governed reconciliation incomplete; retained %s", pending))
		}
		return res, clear()
	}
	// A conclusively skipped mutation with a persisted evidence/provenance
	// result has no baseline to promote. Any unknown or partially persisted
	// operation retains the marker, even if the cluster Lease was released.
	if res != nil && !res.Executed && res.Revision == nil && res.Evidence != nil &&
		res.Evidence.MutationOutcome == "skipped" && res.EvidenceEntry != nil && res.Provenance != nil {
		if err == nil {
			err = errors.New("no-op reconciliation did not verify convergence")
		}
		return res, errors.Join(err, clear())
	}
	return res, errors.Join(err, fmt.Errorf("governed reconciliation incomplete; retained %s", pending))
}
