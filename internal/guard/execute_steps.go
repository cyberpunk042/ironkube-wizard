package guard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

// ExecuteStepsRequest runs an authorized RemediationPlan with NO arbitrary Apply callback.
// Only the exact create, update, and delete steps authorized in Plan may execute, verified
// against Desired payloads and live Kubernetes UID/ResourceVersion preconditions.
type ExecuteStepsRequest struct {
	IntentDigest       string
	Desired            *Plan
	Applied            *Record
	Plan               *RemediationPlan
	Approval           *PlanApproval
	ExtraApprovals     []*PlanApproval
	Policy             AuthorizationPolicy
	ProviderReady      map[string]bool
	PreviousEvidence   string
	EvidenceDir        string
	ProvenanceDir      string
	IntentRevisionsDir string
	Compiled           *CompiledIntent
	RecordDigest       string
	Exceptions         []ExceptionEvaluation
	Proofs             func(context.Context) ([]Proof, error)
	Now                func() time.Time
	commitRecord       func(context.Context) (*RevisionSummary, error)
}

// ExecuteApprovedSteps executes only the exact approved create, update, and delete steps
// from req.Plan through ExecuteApprovedPlan: no caller-supplied Apply callback is accepted.
// Every create/update checks DesiredSHA256; every update/delete checks ours(), absence of a
// GitOps owner, and API-server UID/ResourceVersion preconditions; an immutable before-state
// checkpoint is recorded before the first write; and live post-verification always runs.
func (c *Cluster) ExecuteApprovedSteps(ctx context.Context, req ExecuteStepsRequest) (*ExecuteResult, error) {
	if req.Desired == nil {
		return nil, errors.New("constrained execution requires a desired plan")
	}
	if req.Plan == nil {
		return nil, errors.New("constrained execution requires a remediation plan")
	}
	if err := req.Plan.VerifyDigest(); err != nil {
		return nil, fmt.Errorf("invalid remediation plan: %w", err)
	}

	desiredByKey := make(map[string]*unstructured.Unstructured, len(req.Desired.policies))
	for _, o := range req.Desired.policies {
		desiredByKey[key(o)] = o
	}
	appliedByKey := map[string]*unstructured.Unstructured{}
	if req.Applied != nil {
		for _, o := range req.Applied.policies() {
			appliedByKey[key(o)] = o
		}
	}

	// Pre-verify every create/update payload matches the exact approved DesiredSHA256.
	for _, step := range req.Plan.Steps {
		if step.Action != "create" && step.Action != "update" {
			continue
		}
		want, ok := desiredByKey[step.Key]
		if !ok {
			return nil, fmt.Errorf("desired payload missing for approved step %s", step.Key)
		}
		d, err := policyContentDigest(want)
		if err != nil {
			return nil, fmt.Errorf("fingerprint desired %s: %w", step.Key, err)
		}
		if d != step.DesiredSHA256 {
			return nil, fmt.Errorf("desired payload digest mismatch for %s (%q != %q)", step.Key, d, step.DesiredSHA256)
		}
	}

	observeLive := func(octx context.Context) (*ThreeWayReport, error) {
		obs, err := c.ObserveThreeWay(octx, req.Desired, req.Applied)
		if err != nil {
			return nil, err
		}
		return ReconcileThreeWay(req.Desired, req.Applied, obs)
	}

	// Snapshot exact approved steps so concurrent mutation of req.Plan cannot alter targets.
	approved := *req.Plan
	approved.Steps = slices.Clone(req.Plan.Steps)

	applyConstrained := func(actx context.Context, m *Mutation) error {
		return m.run(func(cl *Cluster) error {
			// Capture current live state of step targets in the immutable mutation checkpoint.
			var before Snapshot
			for _, step := range approved.Steps {
				target := desiredByKey[step.Key]
				if target == nil {
					target = appliedByKey[step.Key]
				}
				if target == nil {
					return fmt.Errorf("missing object reference for approved step %s", step.Key)
				}
				gvr, ok := gvrOf(target)
				if !ok || !cl.serves(gvr) {
					return fmt.Errorf("API kind not served for approved step %s", step.Key)
				}
				live, err := cl.client(target).Get(actx, target.GetName(), metav1.GetOptions{})
				if err == nil && live != nil {
					before = append(before, live)
				} else if !reconciliationNamedNotFound(err, gvr.Group, gvr.Resource, target.GetName()) {
					return fmt.Errorf("read before-state for %s: %w", step.Key, err)
				}
			}
			if err := m.capturePolicyCheckpoint(actx, cl, before, approved.Digest, nil); err != nil {
				return err
			}

			for _, step := range approved.Steps {
				if err := approved.PermitsAction(step.Key, step.Action); err != nil {
					return err
				}
				switch step.Action {
				case "create":
					want := desiredByKey[step.Key].DeepCopy()
					if !ours(want) {
						return fmt.Errorf("refusing to create unmanaged policy %s", step.Key)
					}
					if _, err := cl.client(want).Create(actx, want, metav1.CreateOptions{FieldManager: managedBy}); err != nil {
						return fmt.Errorf("create %s: %w", step.Key, err)
					}
				case "update":
					if step.ObservedUID == "" || step.ObservedVersion == "" {
						return fmt.Errorf("update %s requires bound UID and ResourceVersion", step.Key)
					}
					want := desiredByKey[step.Key].DeepCopy()
					live, err := cl.client(want).Get(actx, want.GetName(), metav1.GetOptions{})
					if err != nil {
						return fmt.Errorf("re-read %s before update: %w", step.Key, err)
					}
					if string(live.GetUID()) != step.ObservedUID || live.GetResourceVersion() != step.ObservedVersion {
						return fmt.Errorf("live identity/version changed for %s before update", step.Key)
					}
					if !ours(live) || gitOpsOwner(live) != "" {
						return fmt.Errorf("ownership changed for %s before update", step.Key)
					}
					want.SetResourceVersion(step.ObservedVersion)
					if _, err := cl.client(want).Update(actx, want, metav1.UpdateOptions{FieldManager: managedBy}); err != nil {
						return fmt.Errorf("update %s: %w", step.Key, err)
					}
				case "delete":
					if step.ObservedUID == "" || step.ObservedVersion == "" {
						return fmt.Errorf("delete %s requires bound UID and ResourceVersion", step.Key)
					}
					target := appliedByKey[step.Key]
					if target == nil {
						return fmt.Errorf("applied object missing for approved delete %s", step.Key)
					}
					live, err := cl.client(target).Get(actx, target.GetName(), metav1.GetOptions{})
					if err != nil {
						return fmt.Errorf("re-read %s before delete: %w", step.Key, err)
					}
					if string(live.GetUID()) != step.ObservedUID || live.GetResourceVersion() != step.ObservedVersion {
						return fmt.Errorf("live identity/version changed for %s before delete", step.Key)
					}
					if !ours(live) || gitOpsOwner(live) != "" {
						return fmt.Errorf("ownership changed for %s before delete", step.Key)
					}
					uid := types.UID(step.ObservedUID)
					rv := step.ObservedVersion
					if err := cl.client(target).Delete(actx, target.GetName(), metav1.DeleteOptions{
						Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &rv},
					}); err != nil {
						return fmt.Errorf("delete %s: %w", step.Key, err)
					}
				default:
					return fmt.Errorf("unsupported approved action %q for %s", step.Action, step.Key)
				}
			}
			return nil
		})
	}

	verifyLive := func(vctx context.Context) (*ThreeWayReport, *EffectivePosture, error) {
		post, err := observeLive(vctx)
		if err != nil {
			return nil, nil, err
		}
		var (
			proofs  []Proof
			proofAt *time.Time
		)
		if req.Proofs != nil {
			if proofs, err = req.Proofs(vctx); err != nil {
				return post, nil, err
			}
			at := time.Now().UTC()
			if req.Now != nil {
				at = req.Now().UTC()
			}
			proofAt = &at
		}
		evalAt := time.Now().UTC()
		if req.Now != nil {
			evalAt = req.Now().UTC()
		}
		posture := EvaluateEffectiveSecurity(CollectControlEvidence(EvidenceSnapshot{
			Report:        post,
			ProviderReady: req.ProviderReady,
			Proofs:        proofs,
			ProofAt:       proofAt,
		}), evalAt)
		return post, posture, nil
	}

	return c.ExecuteApprovedPlan(ctx, ExecuteRequest{
		IntentDigest:     req.IntentDigest,
		Plan:             &approved,
		Approval:         req.Approval,
		ExtraApprovals:   req.ExtraApprovals,
		Policy:           req.Policy,
		PreviousEvidence: req.PreviousEvidence,
		EvidenceDir:      req.EvidenceDir,
		ProvenanceDir:    req.ProvenanceDir,
		Compiled:         req.Compiled,
		RecordDigest:     req.RecordDigest,
		Exceptions:       req.Exceptions,
		Precheck:         observeLive,
		Apply:            applyConstrained,
		Verify:           verifyLive,
		Now:              req.Now,
		commitRecord:     req.commitRecord,
	})
}
