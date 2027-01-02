package guard

import (
	"fmt"
	"slices"
	"strings"
)

// Conflict severities reported by DetectPolicyConflicts.
const (
	ConflictHigh   = "high"
	ConflictMedium = "medium"
	ConflictInfo   = "info"
)

// PolicyConflict describes one deterministic overlap, ownership tension, or multi-provider
// precedence risk found across a ThreeWayReport.
type PolicyConflict struct {
	Kind      string   `json:"kind"` // mixed-writer, multi-provider-network, duplicate-rule, cluster-vs-retire
	Severity  string   `json:"severity"`
	Namespace string   `json:"namespace,omitempty"`
	Keys      []string `json:"keys"`
	Summary   string   `json:"summary"`
}

// ConflictReport summarizes static policy overlaps and conflicts detected without
// mutating the cluster. It highlights decision risks rather than proving runtime denial.
type ConflictReport struct {
	Conflicts []PolicyConflict `json:"conflicts"`
	High      int              `json:"high"`
	Medium    int              `json:"medium"`
	Info      int              `json:"info"`
}

// Text formats the conflict report for terminal review.
func (r *ConflictReport) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Policy conflicts: %d total (%d high, %d medium, %d info).\n",
		len(r.Conflicts), r.High, r.Medium, r.Info)
	for _, c := range r.Conflicts {
		scope := c.Namespace
		if scope == "" {
			scope = "cluster"
		}
		fmt.Fprintf(&b, "  [%-6s] %-22s scope=%s %s (%s)\n",
			c.Severity, c.Kind, scope, c.Summary, strings.Join(c.Keys, ", "))
	}
	return b.String()
}

// isNetworkPolicyKind reports whether kind enforces L3/L4 network policy.
func isNetworkPolicyKind(kind string) bool {
	switch kind {
	case "NetworkPolicy", "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy", "GlobalNetworkPolicy", "StagedGlobalNetworkPolicy", "StagedKubernetesNetworkPolicy":
		return true
	default:
		return false
	}
}

// DetectPolicyConflicts deterministically identifies static policy overlaps and writer
// tensions across report:
//   - mixed GitOps-owned (`propose-git`) and direct managed writers in the same namespace
//   - ownership conflicts alongside managed policies in the same namespace
//   - multiple distinct network-policy kinds overlapping in the same namespace (precedence risk)
//   - cluster-wide policies coinciding with retiring/deleting namespace-scoped policies in the same domain
func DetectPolicyConflicts(report *ThreeWayReport) *ConflictReport {
	out := &ConflictReport{Conflicts: []PolicyConflict{}}
	if report == nil || len(report.Items) == 0 {
		return out
	}

	add := func(c PolicyConflict) {
		slices.Sort(c.Keys)
		c.Keys = slices.Compact(c.Keys)
		switch c.Severity {
		case ConflictHigh:
			out.High++
		case ConflictMedium:
			out.Medium++
		default:
			out.Info++
		}
		out.Conflicts = append(out.Conflicts, c)
	}

	byNS := map[string][]ThreeWayItem{}
	clusterByDomain := map[string][]string{}
	retireByDomain := map[string][]string{}

	for _, it := range report.Items {
		ns := namespaceOfKey(it.Key)
		if ns == "" {
			if dom := domainForPolicyKey(it.Key); dom != "" {
				clusterByDomain[dom] = append(clusterByDomain[dom], it.Key)
			}
			continue
		}
		byNS[ns] = append(byNS[ns], it)
		if it.Action == "delete" || it.Status == ThreeWayRetire {
			if dom := domainForPolicyKey(it.Key); dom != "" {
				retireByDomain[dom] = append(retireByDomain[dom], it.Key)
			}
		}
	}

	for ns, items := range byNS {
		var (
			gitKeys    []string
			directKeys []string
			ownKeys    []string
			netKinds   = map[string][]string{}
		)
		for _, it := range items {
			switch {
			case it.Status == ThreeWayOwnershipConflict:
				ownKeys = append(ownKeys, it.Key)
			case it.Action == "propose-git" || it.GitOpsOwner != "":
				gitKeys = append(gitKeys, it.Key)
			case it.Action == "create" || it.Action == "update" || it.Action == "delete":
				directKeys = append(directKeys, it.Key)
			}
			if k := kindOfKey(it.Key); isNetworkPolicyKind(k) {
				netKinds[k] = append(netKinds[k], it.Key)
			}
		}
		if len(gitKeys) > 0 && len(directKeys) > 0 {
			add(PolicyConflict{
				Kind:      "mixed-writer",
				Severity:  ConflictHigh,
				Namespace: ns,
				Keys:      append(slices.Clone(gitKeys), directKeys...),
				Summary:   "GitOps-owned and direct-managed policies coexist in the same namespace",
			})
		}
		if len(ownKeys) > 0 {
			add(PolicyConflict{
				Kind:      "ownership-conflict",
				Severity:  ConflictHigh,
				Namespace: ns,
				Keys:      ownKeys,
				Summary:   "unmanaged policy shares name with desired managed policy",
			})
		}
		if len(netKinds) > 1 {
			var all []string
			kinds := make([]string, 0, len(netKinds))
			for k, ks := range netKinds {
				kinds = append(kinds, k)
				all = append(all, ks...)
			}
			slices.Sort(kinds)
			add(PolicyConflict{
				Kind:      "multi-provider-network",
				Severity:  ConflictMedium,
				Namespace: ns,
				Keys:      all,
				Summary:   fmt.Sprintf("multiple network policy kinds (%s) overlap; verify provider precedence", strings.Join(kinds, ", ")),
			})
		}
	}

	for dom, retKeys := range retireByDomain {
		if cKeys := clusterByDomain[dom]; len(cKeys) > 0 {
			add(PolicyConflict{
				Kind:     "cluster-vs-retire",
				Severity: ConflictInfo,
				Keys:     append(slices.Clone(cKeys), retKeys...),
				Summary:  fmt.Sprintf("retiring namespace policies in domain %s while cluster-wide policy remains active", dom),
			})
		}
	}

	slices.SortFunc(out.Conflicts, func(a, b PolicyConflict) int {
		if c := conflictSeverityRank(a.Severity) - conflictSeverityRank(b.Severity); c != 0 {
			return c
		}
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(strings.Join(a.Keys, ","), strings.Join(b.Keys, ","))
	})
	return out
}

// conflictSeverityRank orders severities from highest to lowest.
func conflictSeverityRank(sev string) int {
	switch sev {
	case ConflictHigh:
		return 0
	case ConflictMedium:
		return 1
	default:
		return 2
	}
}
