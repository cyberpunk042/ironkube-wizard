package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/cyberpunk042/diamondkube/internal/guard"
)

// readQueuePlan bounds offline input before strict plan parsing.
func readQueuePlan(path string) (*guard.RemediationPlan, error) {
	const limit = 1024 * 1024
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, errors.New("plan exceeds queue input size limit")
	}
	return guard.ParseRemediationPlan(b)
}

// remediationQueue provides offline proposal, review, inspection and cancellation.
// No command connects to a cluster or starts a writer.
func remediationQueue(args []string) int {
	f := flag.NewFlagSet("diamondkube queue", flag.ContinueOnError)
	dir := f.String("dir", "", "required local remediation queue directory")
	enqueue := f.String("enqueue", "", "enqueue a RemediationPlan JSON/YAML file")
	review := f.String("review", "", "record signed approvals for this full queue ID")
	check := f.String("check", "", "revalidate this full queue ID for eligibility for a subsequent live precheck")
	cancel := f.String("cancel", "", "cancel this full queue ID (terminal)")
	list := f.Bool("list", false, "list queue proposals and historical review state")
	cluster := f.String("cluster", "", "stable Kubernetes cluster UID (enqueue/check)")
	intent := f.String("intent-digest", "", "normalized SecurityIntent SHA-256 (enqueue/check)")
	plan := f.String("plan", "", "independently regenerated current plan file (check)")
	ttl := f.Duration("ttl", time.Hour, "proposal lifetime (enqueue; maximum 24h)")
	approvals := f.String("approvals", "", "comma-separated signed PlanApproval files (review)")
	trusted := f.String("trusted-key", "", "comma-separated trusted public key files (review/check)")
	quorum := f.Int("quorum", 0, "required distinct signed approvers (review/check; explicit)")
	reason := f.String("reason", "", "operator cancellation reason (cancel)")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "diamondkube queue:", err)
		return 1
	}
	modes := 0
	for _, v := range []bool{*enqueue != "", *review != "", *check != "", *cancel != "", *list} {
		if v {
			modes++
		}
	}
	if modes != 1 || *dir == "" || f.NArg() != 0 {
		return fail(errors.New("require -dir and exactly one of -enqueue, -review, -check, -cancel or -list"))
	}
	// Reject flags that do not belong to the selected operation, even if set to defaults.
	allowed := map[string]bool{"dir": true}
	var names string
	switch {
	case *enqueue != "":
		names = "enqueue cluster intent-digest ttl"
	case *review != "":
		names = "review approvals trusted-key quorum"
	case *check != "":
		names = "check plan cluster intent-digest trusted-key quorum"
	case *cancel != "":
		names = "cancel reason"
	default:
		names = "list"
	}
	for _, name := range strings.Fields(names) {
		allowed[name] = true
	}
	var unexpected string
	f.Visit(func(flag *flag.Flag) {
		if !allowed[flag.Name] {
			unexpected = flag.Name
		}
	})
	if unexpected != "" {
		return fail(fmt.Errorf("unexpected flag -%s for selected queue operation", unexpected))
	}
	now := time.Now().UTC()
	output := func(v any) int {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			return fail(err)
		}
		return 0
	}
	switch {
	case *enqueue != "":
		p, err := readQueuePlan(*enqueue)
		if err != nil {
			return fail(err)
		}
		id, err := guard.EnqueueRemediation(*dir, *cluster, *intent, p, now, *ttl)
		if err != nil {
			return fail(err)
		}
		return output(map[string]string{"id": id, "status": "pending"})
	case *cancel != "":
		if err := guard.CancelQueuedRemediation(*dir, *cancel, *reason, now); err != nil {
			return fail(err)
		}
		return output(map[string]string{"id": *cancel, "status": "cancelled"})
	case *list:
		q, err := guard.LoadRemediationQueue(*dir)
		if err != nil {
			return fail(err)
		}
		type entry struct {
			*guard.QueuedRemediation
			Status string `json:"status"`
		}
		entries := make([]entry, 0, len(q.Entries))
		for _, p := range q.Entries {
			entries = append(entries, entry{p, p.Status(now)})
		}
		return output(map[string]any{"head": q.Head, "sequence": q.Sequence, "entries": entries})
	}
	if *trusted == "" || *quorum < 1 || *quorum > 32 {
		return fail(errors.New("review/check require -trusted-key and an explicit -quorum from 1 to 32"))
	}
	policy := guard.AuthorizationPolicy{RequireSignature: true, MinApprovers: *quorum}
	keys := strings.Split(*trusted, ",")
	if len(keys) > 32 {
		return fail(errors.New("too many trusted key files"))
	}
	for _, name := range keys {
		pub, err := loadEd25519PublicKey(strings.TrimSpace(name))
		if err != nil {
			return fail(err)
		}
		policy.TrustedApprovers = append(policy.TrustedApprovers, pub...)
	}
	if *review != "" {
		files := strings.Split(*approvals, ",")
		if *approvals == "" || len(files) > 32 {
			return fail(errors.New("review requires one to 32 signed approval files"))
		}
		var signed []*guard.PlanApproval
		for _, name := range files {
			a, err := guard.LoadPlanApproval(strings.TrimSpace(name))
			if err != nil {
				return fail(err)
			}
			signed = append(signed, a)
		}
		if err := guard.ReviewQueuedRemediation(*dir, *review, signed, policy, now); err != nil {
			return fail(err)
		}
		return output(map[string]string{"id": *review, "status": "reviewed"})
	}
	p, err := readQueuePlan(*plan)
	if err != nil {
		return fail(err)
	}
	eligibility, err := guard.CheckQueuedRemediation(*dir, *check, *cluster, *intent, p, policy, now)
	if err != nil {
		return fail(err)
	}
	return output(eligibility)
}
