[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › The tests

# The tests

A tool that promises protection has to prove it. So there are two kinds of tests. The fast ones check *decisions*, and run on your computer in seconds. The others check *promises*: they use real tools in real clusters, and attack them.

- [Decisions](#decisions)
- [Examples](#examples)
- [The pretend cluster](#the-pretend-cluster)
- [Real clusters](#real-clusters)
- [The code itself](#the-code-itself)

[Development](../development.md) has the commands. [The browser tests](repository.md#clicking-through-it) are on the next page.

## Decisions

They run with `go test ./...`. Most of them give `BuildPlan()` or a smaller function some made-up apps, and look at what comes out. Where real output matters, such as the log of a tool, the test holds a copy from a real cluster.

### The plan and the rules

| File | What it makes sure of |
|---|---|
| [`guard_test.go`](../../internal/guard/guard_test.go) | Each attack breaks its own rule and no other, so step 6 can't credit the wrong one. The digest changes when the effect does |
| [`name_brand_test.go`](../../internal/guard/name_brand_test.go) | A setup can say what to call what it makes: every policy carries the brand and keeps the mark, the default plan stays byte-identical, a bad name is refused, and a refusal message is explained whatever the brand |
| [`metrics_test.go`](../../internal/guard/metrics_test.go) | Prometheus label values escape `\r`, `\t`, `\n`, `\` and `"`, so one odd value can't break a whole scrape |
| [`exceptions_test.go`](../../internal/guard/exceptions_test.go) | An exception stays narrow. With the makers' own files, it also checks that no tool on the nodes is refused |
| [`proofs_test.go`](../../internal/guard/proofs_test.go) | Every answer about signers, branches and proofs, look-alikes of a branch, and what signed statements say |
| [`proofs_registry_test.go`](../../internal/guard/proofs_registry_test.go) | Images that cosign, Vault and Notary really signed, in a registry and without a cluster. In CI also our own image, once it's published |
| [`images_test.go`](../../internal/guard/images_test.go) | Places are recognised in every spelling, and wrong answers about images are refused |
| [`fix_test.go`](../../internal/guard/fix_test.go) | A patch follows from the evidence, a look that was cut short is no evidence, and a file that someone edited is never replaced |
| [`userns_test.go`](../../internal/guard/userns_test.go) | Which nodes can give a pod users of its own, and which apps can't have them |
| [`runs_test.go`](../../internal/guard/runs_test.go) | What several looks into one job add up to, and that a changed job is a new one |
| [`vuln_test.go`](../../internal/guard/vuln_test.go) | Reports of both scanners, the list of exploited holes, the order of urgency, which version comes next, and when a missing scan won't come by itself. It also makes the command that CI installs the scanner with |
| [`mutation_lease_test.go`](../../internal/guard/mutation_lease_test.go) | Independent clients compete for one simulated Lease; uncertainty, ownership preconditions, cancellation independent clusters, lifecycle errors and exact permission preflight are checked without taking over a lock ; orphan recovery rejects stale/foreign identities and races, and inspection distinguishes an ambiguous 404 from a named absence |
| [`mutation_journal_test.go`](../../internal/guard/mutation_journal_test.go) | Immutable intent and result records survive Lease release; preflight, journaled lifecycle, unconfirmed outcomes, duplicate writes, changed identities and invalid evidence are tested across fake and pretend APIs |
| [`mutation_checkpoint_test.go`](../../internal/guard/mutation_checkpoint_test.go) | Persistent policy fingerprints are deterministic and bounded; corrupt or duplicate records, lost checkpoint writes and the actual demo API are checked without storing raw policy contents |
| [`mutation_reconcile_test.go`](../../internal/guard/mutation_reconcile_test.go) | Read-only interrupted and completed mutation evidence; named target changes and uncertain reads, observed inventory additions, image-list identities, absent checkpoint and repair scope |
| [`mutation_resolution_test.go`](../../internal/guard/mutation_resolution_test.go) | Reviewed digest, exact Lease and immutable operator resolution; stale evidence, lost/denied append, changed checkpoint or Lease, denied deletion, duplicate records, incomplete evidence and corruption |
| [`mutation_retention_test.go`](../../internal/guard/mutation_retention_test.go) | Historical inventory and exact archive eligibility; completed/resolved versus active, unresolved, incomplete, corrupt and young records; stale archives, missing metadata, partial failure, new Lease and ambiguous reads |
| [`revision_test.go`](../../internal/guard/revision_test.go) | Append-only revision store saves, lists newest-first, loads by sequence, and rejects mixed clusters, bad notes, tampered digests, unexpected files, broken chains and nil records |
| [`provenance_test.go`](../../internal/guard/provenance_test.go) | Unified provenance record store round-trips, `ProvenanceFromExecution()` bridging, mixed-cluster/backward-timestamp/unexpected-file rejection |
| [`intent_test.go`](../../internal/guard/intent_test.go) | Strict `SecurityIntent` YAML/JSON parsing, default normalization, idempotent canonical digest equality, round-tripping, and rejection of unknown fields, bad enums, overlapping scopes, and control characters |
| [`intent_compile_test.go`](../../internal/guard/intent_compile_test.go) | Capability extraction and deterministic `SecurityIntent`-to-`Choices` compilation, namespace scoping via `AuditNamespaces`, and explicit reporting of missing mesh/runtime/scanner/signing gaps |
| [`reconcile_threeway_test.go`](../../internal/guard/reconcile_threeway_test.go) | Three-way desired/applied/observed reconciliation covering converged, desired-changed, retire, drift, conflict, ownership conflict, orphaned managed, and unknown states, plus read-only live observation |
| [`remediation_test.go`](../../internal/guard/remediation_test.go) | Deterministic remediation plan risk classification, mode gating (`observe`, `approval-required`, `controlled`), digest determinism, sorting, and error rejection |
| [`approval_test.go`](../../internal/guard/approval_test.go) | Digest-bound approval verification, Ed25519 signing and trusted-key checks, exclusive save/load persistence, expiration, cluster and namespace scoping, elevated critical-change requirement, approver allowlists, and separation-of-duties enforcement |
| [`remediation_queue_test.go`](../../internal/guard/remediation_queue_test.go) | Proposal identity, signed quorum, expiry, cancellation, stale plan and trust rejection, integrity failures, interrupted staging and competing appends |
| [`approval_quorum_test.go`](../../internal/guard/approval_quorum_test.go) | Multi-approver M-of-N quorum enforcement, duplicate-key rejection, single-approval refusal under quorum policy, and blocking expired managed `SecurityException` enforcement |
| [`security_exception_test.go`](../../internal/guard/security_exception_test.go) | Strict `SecurityException` parsing, digests, and governance evaluation of active, expiring-soon, expired, unapproved, overly broad, and invalid exceptions |
| [`exception_sign_test.go`](../../internal/guard/exception_sign_test.go) | `SignedSecurityException` Ed25519 signing, save/load round-trips, untrusted-signer rejection, and explicit revocation prior to expiry |
| [`controller_test.go`](../../internal/guard/controller_test.go) | Continuous control-loop modes (`observe`, `recommend`, `approval-required`), execution/verification gating, error health state, coalesced triggers, and the `ReconcileRecord()` shortcut |
| [`controller_manifest_test.go`](../../internal/guard/controller_manifest_test.go) | Observe-only controller YAML rendering, hardening settings, custom branding, optional namespace-scoped leader-election RBAC, optional read-only `watch` verb, and absence of write verbs in the ClusterRole |
| [`controller_state_test.go`](../../internal/guard/controller_state_test.go) | Durable `ControllerState` snapshot, atomic save/load, cycle counter resumption, cross-cluster rejection, and strict decode tamper rejection |
| [`controller_leader_test.go`](../../internal/guard/controller_leader_test.go) | Reconciler leader-election Lease acquisition, standby, renewal, expiry takeover, and stale-identity release protection |
| [`controller_watch_test.go`](../../internal/guard/controller_watch_test.go) | Event-driven watch coalescing, bookmark ignoring, graceful `403`/`404` skipping, and reconnect after stream closure |
| [`soak_test.go`](../../internal/guard/soak_test.go) | 120-cycle controller restart/history-bound soak, 5-replica leader-election contention and takeover, 500-policy multi-domain graph determinism and simulation scale test, and 200-event concurrent audit-sink chain integrity |
| [`effective_test.go`](../../internal/guard/effective_test.go) | Effective security assurance evaluation across `verified`, `observed`, `operational`, `configured`, and `unknown`, plus `CollectControlEvidence()` mapping of reports, readiness, and live proofs |
| [`intent_inherit_test.go`](../../internal/guard/intent_inherit_test.go) | Ordered `SecurityIntent` inheritance verifying omitted-field inheritance, monotonic strengthening, and rejection of weakening, autonomy escalation, mandatory-namespace exclusion, and scope widening |
| [`rollout_test.go`](../../internal/guard/rollout_test.go) | Coordinated `dev → staging → canary → production` rollout gates, unverified-stage blocking, per-cluster failure isolation halting remaining targets, completion, and validation |
| [`rollout_store_test.go`](../../internal/guard/rollout_store_test.go) | Persistent `RolloutState` sealing, stage promotion, failed-target transition refusal, exclusive save/overwrite guards, and strict decode tamper rejection |
| [`rollout_coordinator_test.go`](../../internal/guard/rollout_coordinator_test.go) | Crash-safe `CoordinateRollout()` dry-run, unverified-success gating, `MaxReady` cap, per-cluster failure isolation, disk persistence, and halted-state no-op |
| [`fleet_posture_test.go`](../../internal/guard/fleet_posture_test.go) | Cross-cluster `AggregateFleetPosture()` reachability, weakest-cluster ranking, aggregated compliance counts, all-down unknown handling, and non-certification disclaimer |
| [`audit_report_test.go`](../../internal/guard/audit_report_test.go) | Chronological `BuildAuditReport()` timeline ordering, Text/Markdown rendering, chain-error propagation, and non-certification disclaimer |
| [`evidence_test.go`](../../internal/guard/evidence_test.go) | Tamper-evident `EvidenceBundle` sealing, hash-chaining via `PreviousDigest`, digest verification, and invalid field rejection |
| [`evidence_store_test.go`](../../internal/guard/evidence_store_test.go) | Evidence chain validation and append-only local store round-trips, symlink/non-regular and unexpected-file rejection, strict JSON decoding, filename mismatch, and sequence gap checks |
| [`evidence_anchor_test.go`](../../internal/guard/evidence_anchor_test.go) | Ed25519 evidence chain anchor signing, truncation/untrusted-key/rebuilt-chain rejection, and exclusive save/load round-trips |
| [`evidence_retention_test.go`](../../internal/guard/evidence_retention_test.go) | Read-only `PlanEvidenceRetention()` preview, `keepMin` preservation, stale-digest refusal, exclusive archiving, and safe pruning |
| [`audit_sink_test.go`](../../internal/guard/audit_sink_test.go) | Hash-chained `JSONLAuditSink` emit/resume/tamper detection and HMAC-SHA256 `WebhookAuditSink` TLS/secret/credential validation |
| [`otel_export_test.go`](../../internal/guard/otel_export_test.go) | Zero-dependency OTLP/JSON metrics formatting, HTTPS/credential validation, and HTTP collector POST export |
| [`compliance_test.go`](../../internal/guard/compliance_test.go) | Compliance-as-code pack validation, baseline and custom YAML evaluation, non-certification disclaimer, and strict unknown-field rejection |
| [`provider_test.go`](../../internal/guard/provider_test.go) | Standardized provider registry availability and effective assurance mapping across `kyverno`, `calico`, `cilium`, `istio`, `linkerd`, `kubearmor`, `tetragon`, and `trivy` |
| [`impact_test.go`](../../internal/guard/impact_test.go) | Blast-radius `AnalyzePlanImpact()` accounting for namespaces, cluster-scoped steps, GitOps handoffs, exposed apps, attack paths, and explicit unknown effects |
| [`impact_sim_test.go`](../../internal/guard/impact_sim_test.go) | Graph-backed `SimulatePlanImpact()` per-step exposure, vulnerability, cloud IAM, and AI lethal-trifecta impact prediction, delete/cluster-wide risk notes, and nil-graph unknown handling |
| [`policy_conflicts_test.go`](../../internal/guard/policy_conflicts_test.go) | Static `DetectPolicyConflicts()` detection of mixed-writer, ownership-conflict, multi-provider-network, and cluster-vs-retire overlaps |
| [`security_graph_test.go`](../../internal/guard/security_graph_test.go) | Unified `BuildSecurityGraph()` multi-domain node/edge assembly (attack paths, policies, RBAC, cloud IAM, exploited CVEs, AI trifecta), `BlastRadius()`, `Incoming()`, and `CriticalWorkloads()` queries |
| [`investigate_test.go`](../../internal/guard/investigate_test.go) | Deterministic `BuildInvestigationBrief()` priority sorting, critical-workload evidence extraction, untrusted-input note, and nil-input unknowns |
| [`intent_revision_test.go`](../../internal/guard/intent_revision_test.go) | Append-only `ControlRevision` store sealing, hash chaining, `DiffControlRevisions()`, cross-cluster refusal, and unexpected-file rejection |
| [`server_test.go`](../../internal/mcp/server_test.go) | Read-only MCP JSON-RPC protocol handling, forbidden-tool name guard, intent validation, audit report and graph investigation tools, unknown tool fail-closed refusal, and compliance disclaimer |
| [`gitops_plan_test.go`](../../internal/guard/gitops_plan_test.go) | Deterministic `BuildGitOpsProposal()` scoping (`gitops-owned` vs `full-plan`), branch naming, bound digest/UID/RV rendering, impact and compliance inclusion, and validation errors |
| [`gitops_flux_test.go`](../../internal/guard/gitops_flux_test.go) | Native Flux v1 `Kustomization` rendering, safe `prune: false` default, digest-verified Kubernetes policy YAML + `kustomization.yaml` artifact building, `os.OpenRoot` writing, and traversal/tamper rejection |
| [`proposal_test.go`](../../internal/guard/proposal_test.go) | Strict `AIProposal` parsing, rejection of prompt-injected weakening and `controlled` auto-execution requests, mandatory human approval flag, and capability compilation |
| [`execute_test.go`](../../internal/guard/execute_test.go) | End-to-end `ExecuteApprovedPlan()` gating, quorum/exception enforcement with sealed evidence, Lease/journaled execution, live `Precheck`/`VerifyPlanPreconditions()` refusal, `JournalRef` linking, `EvidenceDir` auto-chaining, post-verification posture capture, and denied/no-op/failed outcomes |
| [`reconcile_commit_test.go`](../../internal/guard/reconcile_commit_test.go) | Signed governed update, previous and committed revisions, linked provenance, verified no-op, uncertain verification and restart refusal, capability gaps and baseline validation |
| [`execute_steps_test.go`](../../internal/guard/execute_steps_test.go) | Zero-callback `ExecuteApprovedSteps()` exact create/update/delete execution, `DesiredSHA256` payload mismatch rejection, before-state checkpoint, live `Verify`, chained evidence/provenance, and adversarial concurrency/UID/version/GitOps/checkpoint/proof-outage cases |
| [`gate_test.go`](../../internal/guard/gate_test.go) | On the pretend cluster, a new image waits, is scanned and starts. Only the watcher can let it go, and Undo lets everything go. The list never gets too big for a config map |
| [`kev_test.go`](../../internal/guard/kev_test.go) | Only https, or a mirror on this computer or its own network, may supply the list; a password in the address never reaches the UI |

### The network

| File | What it makes sure of |
|---|---|
| [`network_test.go`](../../internal/guard/network_test.go) | Addresses are found in settings. A namespace with rules of its own is left alone, and a registry stays open to Kyverno |
| [`names_test.go`](../../internal/guard/names_test.go) | Each way a cluster or an app can name its name servers, also at the address of the cloud's credentials |
| [`deny_test.go`](../../internal/guard/deny_test.go) | What a closed namespace still opens, and that Traefik reaching every app isn't called a hole |
| [`perapp_test.go`](../../internal/guard/perapp_test.go) | Who calls whom, and how Linux writes its list of connections |
| [`connect_test.go`](../../internal/guard/connect_test.go) | A connection opens both sides at every level, in and out of the mesh, and nothing where a side isn't closed |
| [`calico_test.go`](../../internal/guard/calico_test.go) | The rule for the whole cluster fits into Calico's selectors, and no open namespace gets lost |
| [`cilium_test.go`](../../internal/guard/cilium_test.go) | Websites by name, ports with names, and settings of Cilium that would make our rules useless |
| [`egress_test.go`](../../internal/guard/egress_test.go) | Only who may connect to a website reaches the gateway, and what can't work is explained |
| [`ways_test.go`](../../internal/guard/ways_test.go) | Each gateway and Ingress controller is recognised by the labels that it really uses. Only it may reach the app |
| [`linkerd_test.go`](../../internal/guard/linkerd_test.go) | Linkerd's rules name every known port, let callers in before they refuse others, and don't break databases |
| [`infra_test.go`](../../internal/guard/infra_test.go) | Databases are found by their image or address, never with a password. An operator reaches its database, and a stranger doesn't |
| [`mesh_test.go`](../../internal/guard/mesh_test.go) | Istio's rules fit both of its modes, and callers without an identity only get the port that they need |
| [`system_test.go`](../../internal/guard/system_test.go) | A system namespace with an unknown part stays open |
| [`tools_test.go`](../../internal/guard/tools_test.go) | What cert-manager, Vault, the tools for secrets and Prometheus need |
| [`argo_test.go`](../../internal/guard/argo_test.go) | Argo CD's own strict rules stay the only ones for its parts |
| [`learn_test.go`](../../internal/guard/learn_test.go) | What was heard is compared correctly with the settings, and the learner may write nothing but its notes |

### Running apps

| File | What it makes sure of |
|---|---|
| [`runtime_test.go`](../../internal/guard/runtime_test.go) | A guard holds back when the app's definition shows that it needs the thing |
| [`tetragon_test.go`](../../internal/guard/tetragon_test.go) | Apps share policies, one that only watches can stop nothing, and a policy that didn't load is noticed |
| [`running_test.go`](../../internal/guard/running_test.go) | An app that someone is deleting, updating or making bigger isn't blamed on us, and a watcher that just started isn't called broken |

### Judging and watching

| File | What it makes sure of |
|---|---|
| [`diamond_test.go`](../../internal/guard/diamond_test.go) | When a namespace counts as closed, and that every facet is complete |
| [`diamond_tools_test.go`](../../internal/guard/diamond_tools_test.go) | Tools aren't judged like your own apps, for example for a missing signature |
| [`ready_test.go`](../../internal/guard/ready_test.go) | Address ranges, Kyverno's memory, and the way from old rules to new ones, where a closed namespace stays closed |
| [`fleet_test.go`](../../internal/guard/fleet_test.go) | The weakest cluster comes first, and one that's gone doesn't stop the rest |
| [`fleetcap_test.go`](../../internal/guard/fleetcap_test.go) | A kubeconfig full of dead contexts can't leak a goroutine per cluster: never more sign-in helpers stuck at once than the cap allows |
| [`debug_test.go`](../../internal/guard/debug_test.go) | Containers that someone adds to a running pod follow the rules. What the pod had already isn't judged again |
| [`keeper_test.go`](../../internal/guard/keeper_test.go) | A pod of KubeArmor that switched itself off is found by its log, although Kubernetes calls it ready |
| [`lock_test.go`](../../internal/guard/lock_test.go) | Every rule that blocks is there twice, except for what only Kyverno can check. Nothing that only reports is |
| [`legacy_test.go`](../../internal/guard/legacy_test.go) | Which versions of Kyverno still run old policies, which of those should block, and that a warning is told once |
| [`move_test.go`](../../internal/guard/move_test.go) | A setup from another cluster opens nothing for what isn't here, and every kind of answer is on the list |
| [`reach_test.go`](../../internal/guard/reach_test.go) | What network rules let through, which permissions are dangerous, and messages of refusals from a real cluster |
| [`verdict_test.go`](../../internal/guard/verdict_test.go) | How Calico, Cilium, Istio and Linkerd decide, one example for each of their habits |
| [`reach_speed_test.go`](../../internal/guard/reach_speed_test.go) | Asking about every pair of apps stays fast. It runs without Go's race detector, which makes everything many times slower |
| [`paths_test.go`](../../internal/guard/paths_test.go) | The way with the fewest holes wins, a password makes the next step easy, and each cut counts the right ones |
| [`cloud_test.go`](../../internal/guard/cloud_test.go) | What a policy of AWS allows on everything of a kind, who may take a role, the files of three clouds, keys that never end, and that Amazon's agent stays reachable |
| [`ai_test.go`](../../internal/guard/ai_test.go) | Which apps have AI in them, which model servers have a login, when the three dangerous things come together, and that the rule and the preview agree on what a sandbox is |
| [`rights_test.go`](../../internal/guard/rights_test.go) | An audit log becomes a smaller role, and nothing else of it is kept |
| [`report_test.go`](../../internal/guard/report_test.go) | The report never promises more than we know, and names from the cluster stay names |
| [`review_test.go`](../../internal/guard/review_test.go) | A loose rule next to ours is found, and a damaged file is refused |
| [`edit_test.go`](../../internal/guard/edit_test.go) | A fix changes only its own lines of a file, in every style of YAML, and gives up where it can't be sure |
| [`propose_test.go`](../../internal/guard/propose_test.go) | With the real `git`: nothing is pushed before someone agrees, and then only a new branch. No address with a password, and no link to another server |
| [`export_test.go`](../../internal/guard/export_test.go) | The same setup gives the same files, and no name can lead out of the folder |
| [`zip_test.go`](../../internal/guard/zip_test.go) | A download that you unpacked counts as an earlier export, and only scripts can be run |
| [`history_test.go`](../../internal/guard/history_test.go) | Only real changes are kept, two who saw the same count as one, and a file of another cluster is never touched |
| [`denied_test.go`](../../internal/guard/denied_test.go) | Lines of the meshes' proxies, one message for each new pair, one for someone who tries every door, and names for both sides |
| [`turned_test.go`](../../internal/guard/turned_test.go) | An app that can't start is news, and an ordinary mistake isn't. The numbers of several API servers don't mix |
| [`watch_test.go`](../../internal/guard/watch_test.go) | One message for one problem, and the exact rights of the watcher |
| [`apply_test.go`](../../internal/guard/apply_test.go) | A webhook with no failure behaviour, and a malformed watcher manifest, are errors, never panics. And the watcher is never left without its secret |
| [`install_test.go`](../../internal/guard/install_test.go) | The Kyverno install command CI runs is pinned to the chart we tested |
| [`alertmanager_test.go`](../../internal/guard/alertmanager_test.go) | Whether an alert would really reach someone |

### The smaller packages

| File | What it makes sure of |
|---|---|
| [`traffic_test.go`](../../internal/traffic/traffic_test.go) | The notes show every time that nobody listened, and an answer isn't mistaken for a new connection. Stand-ins play Hubble Relay and Whisker, also one that refuses a question about "since now" |
| [`assist_test.go`](../../internal/assist/assist_test.go) | Secrets stay here, nothing goes out unseen, and a model that obeys an attacker can't get a command or a link onto the screen |
| [`proposal_test.go`](../../internal/assist/proposal_test.go) | Scrubbed random-marker proposal prompts, strict single-block extraction, and fail-closed gating of weakening or `controlled` LLM proposals through `guard.EvaluateAIProposal()` |
| [`real_test.go`](../../internal/assist/real_test.go) | The same with a real model on your computer, if you name one. It only checks what must always hold, because the answers differ |
| [`claude_key_test.go`](../../internal/assist/claude_key_test.go) | The environment's Anthropic key answers `api.anthropic.com` only, never a custom address |
| [`alert_test.go`](../../internal/alert/alert_test.go) | Slack and email get harmless text, and no error shows a secret address |
| [`server_test.go`](../../internal/web/server_test.go) | The host and the secret of the link are checked before anything else, the page is served without the secret, and a typo in a request is a 400, never a 502. Undoing a change gets at least double the time making it took |
| [`cluster_test.go`](../../internal/web/cluster_test.go) | Each question of the page gets its answer from the demo's pretend cluster, all the way through the Kubernetes API, including read-only journal, revision, evidence-chain, and reconciliation endpoints |

## Examples

They show how to call the main functions. Go runs them as tests and compares what they print, so they can't be out of date. `go doc` lists them too.

| File | Examples |
|---|---|
| [`guard/example_test.go`](../../internal/guard/example_test.go) | A preview without a cluster, the digest that notices a change, and a refusal in plain words |
| [`traffic/example_test.go`](../../internal/traffic/example_test.go) | A thousand connections become one line |
| [`alert/example_test.go`](../../internal/alert/example_test.go) | A message whose text an attacker chose |

## Old Kyverno policies

| File | What it makes sure of |
|---|---|
| [`rewrite_test.go`](../../internal/rewrite/rewrite_test.go) | Small old policies, one for each way to write one, refuse the pods they should. What can't be carried over gives a reason. No path, however broken, stops the program |
| [`corpus_test.go`](../../internal/rewrite/corpus_test.go) | Hundreds of policies that Kyverno publishes, judged by the last version that runs the old kind and one that only runs the new. It has the build tag `corpus`, and [`corpus.sh`](../../internal/rewrite/corpus.sh) starts it |

## The pretend cluster

[The browser demo](demo.md) has a cluster that's only pretend. If it behaved better than a real one, the demo would lie. So there are two answers to that. These tests check single parts:

| File | What it makes sure of |
|---|---|
| [`inside_test.go`](../../internal/play/inside_test.go) | Network rules let through what Kubernetes says they should, down to ranges of ports and exceptions. Programs in a pod behave as in their image |
| [`admission_test.go`](../../internal/play/admission_test.go) | Kyverno may change a new pod, a pod with a gate gets no node, and a policy knows who asks |
| [`commands_test.go`](../../internal/play/commands_test.go) | The commands that a visitor can run do what Helm and `kubectl` would, and no others work |
| [`legacy_test.go`](../../internal/play/legacy_test.go) | The demo's old policies are found, tried, replaced and taken out again |
| [`play_test.go`](../../internal/play/play_test.go) | The demo starts with something to find, every attack is stopped after the wizard, and Undo leaves nothing behind |
| [`continue_test.go`](../../internal/play/continue_test.go) | A negative or unreadable `continue` page is clamped or refused, never a panic |
| [`badshape_test.go`](../../internal/play/badshape_test.go) | An object the real API server would refuse — a pod without a spec, a deployment without a template — is refused here too, never a panic later. `cat` and `head` with no arguments end well |
| [`origin_test.go`](../../internal/play/origin_test.go) | The `exec` WebSocket only opens for a page from this computer |
| [`export_watcher_test.go`](../../internal/guard/export_watcher_test.go) | A watcher Deployment with no container is reported, not a panic, when an export reads it |

And [`demo/pretend.sh`](../../demo/pretend.sh) runs 21 tests for *real* clusters, and three walks through the page, against the pretend one. They were written without knowing about it.

That has a second use. Everything there runs with Go's race detector, which finds places where two parts of the program write to the same thing at once. It found two at once, and looking for the same mistake led to two more. Two could lose a result of a test, and two could stop the program.

## Real clusters

These have the build tag `cluster`, so `go test ./...` leaves them out. They change the cluster that they get, so use one that you can throw away. [CI](pipelines.md) gives each group a new cluster with exactly the tools that it needs.

Most follow the same pattern: see that something works, apply a plan, try the attack, see that it's refused, and see that the app *still* works. The last step matters most. Refusing everything is easy.

| File | What it does |
|---|---|
| [`cluster_test.go`](../../internal/guard/cluster_test.go) | The main promise: what the preview says is what the cluster does. Also undo, and that other people's policies are never touched |
| [`change_cluster_test.go`](../../internal/guard/change_cluster_test.go) | Changes the setup of a closed cluster while it keeps trying to get in. It must never be open, and allowed calls must go on |
| [`deny_cluster_test.go`](../../internal/guard/deny_cluster_test.go) | Closes every app namespace. If that breaks an app whose address nobody can see, everything goes back by itself |
| [`perapp_cluster_test.go`](../../internal/guard/perapp_cluster_test.go) | A rule for each app, with one connection that can only be seen while it's open |
| [`network_cluster_test.go`](../../internal/guard/network_cluster_test.go) | Separate namespaces, and a mesh without a control plane, which must be left alone |
| [`system_cluster_test.go`](../../internal/guard/system_cluster_test.go) | Closes the cluster's own namespaces, restarts everything in them, and sees that the cluster still works |
| [`calico_cluster_test.go`](../../internal/guard/calico_cluster_test.go) | A real Calico: first a trial that refuses nothing, then the real rules |
| [`names_cluster_test.go`](../../internal/guard/names_cluster_test.go) | An app with a name server of its own still finds names once everything is closed. Its neighbours can't ask that server |
| [`cilium_cluster_test.go`](../../internal/guard/cilium_cluster_test.go) | A real Cilium: websites by name, and Kubernetes by what it is |
| [`linkerd_cluster_test.go`](../../internal/guard/linkerd_cluster_test.go) | A real Linkerd: the same attacks, a database that speaks first, and a port that nobody mentions |
| [`debug_cluster_test.go`](../../internal/guard/debug_cluster_test.go) | A privileged container, or one that runs as root, can't be added to a running pod by `kubectl debug` or, from Kubernetes 1.38 on, by `pods/dynamic`. A good one can |
| [`ai_cluster_test.go`](../../internal/guard/ai_cluster_test.go) | The real Agent Sandbox: code without a sandbox, or with Kubernetes credentials, is refused. Code in gVisor runs |
| [`lock_cluster_test.go`](../../internal/guard/lock_cluster_test.go) | Kyverno is scaled to zero, and every attack is still refused. A good pod starts |
| [`legacy_cluster_test.go`](../../internal/guard/legacy_cluster_test.go) | After a real upgrade nothing runs the old policies. The new ones then refuse the same pods and Deployments, and let in what an exception lets in |
| [`move_cluster_test.go`](../../internal/guard/move_cluster_test.go) | A setup from another cluster, with another name for one namespace, leads to a plan that this one accepts |
| [`undo_cluster_test.go`](../../internal/guard/undo_cluster_test.go) | Undo puts every rule back, even if someone deleted one of the namespaces since |
| [`mutation_cluster_test.go`](../../internal/guard/mutation_cluster_test.go) | Real Lease contention and inspection, immutable journal and checkpoint records, read-only reconciliation, explicit resolution with UID/RV deletion, and retention age enforcement against server timestamps |
| [`control_plane_cluster_test.go`](../../internal/guard/control_plane_cluster_test.go) | Real-cluster non-empty drift induction, Ed25519-signed approval enforcement, unsigned/stale precondition refusal, governed restore under the mutation Lease with live `Precheck` and `Verify`, chained evidence + signed anchor, provenance persistence, and `CollectControlEvidence()` over live proofs |
| [`infra_cluster_test.go`](../../internal/guard/infra_cluster_test.go) | Real databases lose a copy behind closed doors, and their operators make a new one |
| [`mesh_cluster_test.go`](../../internal/guard/mesh_cluster_test.go) | A real Istio, in both modes: attacks from outside the mesh, and from an app in it |
| [`egress_cluster_test.go`](../../internal/guard/egress_cluster_test.go) | One website for one app through Istio's gateway, and tries to reach another one |
| [`ways_cluster_test.go`](../../internal/guard/ways_cluster_test.go) | Visitors through a real gateway or Ingress controller. Nobody gets around it, and closing the way closes it |
| [`tools_cluster_test.go`](../../internal/guard/tools_cluster_test.go) | cert-manager and Vault, closed. New certificates and new pods must still work |
| [`argo_cluster_test.go`](../../internal/guard/argo_cluster_test.go) | Argo CD, closed, must go on deploying from a real Git server, and then keep our own rules in the cluster |
| [`runtime_cluster_test.go`](../../internal/guard/runtime_cluster_test.go) | The guards with a real KubeArmor or Tetragon, a KubeArmor that switches itself off, and what happens when Tetragon has no room for more policies |
| [`images_cluster_test.go`](../../internal/guard/images_cluster_test.go) | Images that are signed, unsigned, or signed by a stranger. Kyverno and our preview agree about every signer and proof. A job that already runs must be able to finish |
| [`gate_cluster_test.go`](../../internal/guard/gate_cluster_test.go) | Kubernetes itself stops everyone but the watcher from letting a pod go, and stops the watcher from changing more. With a real scanner, a new image waits, is scanned and starts, also one that a tool adds to the pod |
| [`vuln_cluster_test.go`](../../internal/guard/vuln_cluster_test.go) | A real scanner looks at an old image, and Kyverno refuses it |
| [`exceptions_cluster_test.go`](../../internal/guard/exceptions_cluster_test.go) | What the makers of tools like Longhorn publish, on a cluster that refuses everything else |
| [`watcher_cluster_test.go`](../../internal/guard/watcher_cluster_test.go) | A real API server accepts every part of the watcher, also a second time, and settings that you don't use any more are gone |
| [`runs_cluster_test.go`](../../internal/guard/runs_cluster_test.go) | A nightly job is seen during one run, also the folder that it only makes near its end. Fixed, it does all its work with the rules on |
| [`nirmata_cluster_test.go`](../../internal/guard/nirmata_cluster_test.go) | With no Nirmata agent, step 2 says nothing. With its kind installed by a throwaway CRD and one Remediator, step 2 names it and warns while its pods are absent |
| [`fix_cluster_test.go`](../../internal/guard/fix_cluster_test.go) | A fixed app starts and works while the rules are on. An app that needs root is root in its pod, and an ordinary user on the node |
| [`reach_cluster_test.go`](../../internal/guard/reach_cluster_test.go) | What we say an app can reach is what it really reaches |
| [`verdict_cluster_test.go`](../../internal/guard/verdict_cluster_test.go) | Up to a dozen sets of rules for each network and mesh, one after the other. For every pair of apps and every port, a real web request must end the way we say |
| [`rights_cluster_test.go`](../../internal/guard/rights_cluster_test.go) | An app keeps only the permissions that the real audit log shows, and nothing else |
| [`diamond_cluster_test.go`](../../internal/guard/diamond_cluster_test.go) | The diamond follows what really changes, and never calls something protected too early |
| [`report_cluster_test.go`](../../internal/guard/report_cluster_test.go) | The report before and after the rules |
| [`review_cluster_test.go`](../../internal/guard/review_cluster_test.go) | Weakens policies in several ways. The check must find each one, also with an account that may only read |
| [`export_cluster_test.go`](../../internal/guard/export_cluster_test.go) | Removes everything, and brings it back from the exported files alone |
| [`denied_cluster_test.go`](../../internal/guard/denied_cluster_test.go) | With only the watcher's rights: a refused app is found by name, and Kubernetes counts what it refused itself |
| [`watch_cluster_test.go`](../../internal/guard/watch_cluster_test.go) | A deleted rule and a blocked shell each give exactly one message, also after a restart |
| [`nodes_cluster_test.go`](../../internal/guard/nodes_cluster_test.go) | Stops nodes with Docker while apps call each other and attacks go on. No door opens, and no app stops |
| [`nirmata_cluster_test.go`](../../internal/guard/nirmata_cluster_test.go) | Step 2 recognises a Nirmata Service Agent by its Remediator kind, and stays quiet without one |
| [`size_cluster_test.go`](../../internal/guard/size_cluster_test.go) | 2,000 apps on 200 pretend nodes: how long everything takes, and that closing and opening all of it works |

## The code itself

[`docs_test.go`](../../docs_test.go) keeps the explanations alive. It fails if:

- a type, or a function longer than a few lines, has no comment,
- a function of the page has none, or one of its files doesn't say what it's for,
- the guide of `internal/guard` forgets a file,
- **any file of this repository isn't explained in these pages,** or these pages name a function that doesn't exist,
- a job of the pipeline isn't explained with its variants and tests, or the image could be published without it.
