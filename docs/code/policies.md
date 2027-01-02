[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › Working out the policies

# Working out the policies

These files of `internal/guard` turn your answers into policies. They compute, and hardly ever read the cluster themselves: what they need comes in through `Facts`. So the same input always gives the same policies, and nearly all of it is tested without a cluster.

```mermaid
flowchart LR
  A[Your answers<br>Choices] --> B[plan.go<br>BuildPlan]
  F[Apps and Facts] --> B
  B --> R[rules.go, images.go, refuse.go<br>may it start?]
  B --> G[runtime.go, keeper.go, tetragon.go<br>what may it do?]
  B --> N[deny.go, perapp.go, cilium.go, …<br>who may connect?]
  B --> M[mesh.go<br>who is calling?]
  R & G & N & M --> P[Plan<br>policies, effect, digest]
```

## The plan

### intent.go

[`internal/guard/intent.go`](../../internal/guard/intent.go)

Defines the versioned, provider-independent `SecurityIntent` (`diamondkube.io/v1alpha1`) declaration of what an organization wants to protect across admission, network, identity, runtime, supply chain, exceptions, and remediation mode. `ParseSecurityIntent()` decodes strictly (rejecting unknown fields), `Validate()` checks names, scopes and enums, `Normalize()` fills defaults and sorts/deduplicates namespace lists idempotently, and `Digest()` hashes the canonical JSON so semantically equivalent intents share one digest.

### intent_compile.go

[`internal/guard/intent_compile.go`](../../internal/guard/intent_compile.go)

Compiles a `SecurityIntent` into concrete `Choices` based on detected cluster capabilities (`CapabilitiesFromFacts()`). `CompileIntent()` maps admission, network, identity, runtime, supply chain, and namespace scopes deterministically without hiding unsupported requirements: missing service meshes, runtime guards, scanners, or signing trust material are reported as explicit `IntentGap` entries with `Convergable: false`.

### reconcile_threeway.go

[`internal/guard/reconcile_threeway.go`](../../internal/guard/reconcile_threeway.go)

Separates reading live state (`ObserveThreeWay()`) from pure three-way comparison (`ReconcileThreeWay()`). Captures live `UID` and `ResourceVersion` preconditions alongside content fingerprints, detects Argo CD / Flux ownership via `gitOpsOwner()` so drifted GitOps-owned objects propose `propose-git` rather than competing in-cluster, provides `BuildPlanFromRecord()` for saved-setup reconciliation, and compares desired plan, last applied `Record`, and observed live cluster policies to distinguish `converged`, `desired-changed`, `retire`, `drift-detected`, `conflict-detected`, `ownership-conflict`, `orphaned-managed`, and `unknown-state`. Never modifies the cluster.

### remediation.go

[`internal/guard/remediation.go`](../../internal/guard/remediation.go)

Turns a `ThreeWayReport` into a deterministic, digest-bound `RemediationPlan` with impact-based risk levels (`low`, `moderate`, `high`, `critical`, `unknown`) and authorization decisions (`none`, `auto-eligible`, `approval-required`, `elevated-approval`, `stop`). Each step embeds the desired, applied, and observed content SHA-256 digests plus live `UID` and `ResourceVersion` preconditions so any payload edit or object replacement invalidates the approved plan digest. `VerifyDigest()` independently recomputes the plan digest, `PermitsAction()` enforces exact key/action matching and forbids direct execution on GitOps-owned or review-only steps, and `ParseRemediationPlan()` decodes and checks plan files strictly. `observe` mode stops every change, `controlled` mode permits `auto-eligible` only for low-risk monitoring restores, and `unknown`/conflicting states always stop for manual review.

### approval.go

[`internal/guard/approval.go`](../../internal/guard/approval.go)

Binds an immutable `PlanApproval` to an exact `RemediationPlan.Digest`, target cluster identity, optional namespace scope, expiration window, and approver identity. Supports detached Ed25519 signatures (`Sign()` / `VerifySignature()`), strict YAML/JSON file persistence (`ParsePlanApproval()`, `SavePlanApproval()`, `LoadPlanApproval()` via `os.Root` without overwriting), and optional `RequireSignature`/`TrustedApprovers`, `MinApprovers`, and `RequireValidExceptions` enforcement in `AuthorizeRemediation()`, which fails closed on `stop` decisions, unusable managed exceptions, missing/expired/tampered approvals, scope mismatches, missing elevated approval for critical changes, unauthorized approvers, and separation-of-duties violations.

### approval_quorum.go

[`internal/guard/approval_quorum.go`](../../internal/guard/approval_quorum.go)

Enforces M-of-N distinct-approver quorum authorization via `AuthorizeRemediationWithQuorum()`. Every approval must independently satisfy `AuthorizeRemediation()`, and duplicate approver identities or duplicate Ed25519 signing keys never count twice. Exposed offline via `diamondkube govern -verify-approval -extra-approvals -plan -cluster -quorum`.

### security_exception.go

[`internal/guard/security_exception.go`](../../internal/guard/security_exception.go)

Defines first-class, owned, expiring `SecurityException` (`diamondkube.io/v1alpha1`) objects with strict YAML/JSON parsing and canonical SHA-256 digests. `EvaluateSecurityExceptions()` deterministically flags expired, expiring-soon (within 14 days), unapproved, overly broad (wildcards, missing expiry, or lifetime over 1 year), and invalid exceptions, marking only `active` and `expiring-soon` exceptions usable.

### exception_sign.go

[`internal/guard/exception_sign.go`](../../internal/guard/exception_sign.go)

Wraps `SecurityException` with detached Ed25519 approval signatures (`Sign()`, `VerifySignature()`) and explicit revocation (`Revoke()`, `ExceptionRevoked`), reusing `matchTrustedEd25519()`, `writeExclusiveJSON()`, and `readBoundedFile()` from `approval.go`. Exposed offline via `diamondkube govern -verify-exception`.

### effective.go

[`internal/guard/effective.go`](../../internal/guard/effective.go)

Distinguishes `configured`, `operational`, `observed`, `verified`, and `unknown` protection for each security control. `CollectControlEvidence()` derives `ControlEvidence` records from a `ThreeWayReport`, provider readiness map, and live `Proof` outcomes; `EvaluateEffectiveSecurity()` never calls a control `verified` without a fresh passing proof and a ready provider, and downgrades any control whose live proof allowed a disallowed action to `unknown`.

### intent_inherit.go

[`internal/guard/intent_inherit.go`](../../internal/guard/intent_inherit.go)

Composes ordered `SecurityIntent` layers (organization → environment → cluster) via `InheritIntent()`. Inspects child layers before filling defaults so omitted fields inherit while explicit weaker values fail closed. Lower layers may strengthen protection controls, tighten exception policy, narrow namespace scope, and reduce remediation autonomy, never weaken or escalate above a parent baseline.

### rollout.go

[`internal/guard/rollout.go`](../../internal/guard/rollout.go)

Plans progressive fleet rollouts across `dev → staging → canary → production` via `EvaluateRollout()`, with strict YAML/JSON input decoding through `ParseRolloutInput()`. Unlocks the next stage only after every target in earlier stages has both succeeded and been verified, and halts all remaining targets immediately on any cluster failure.

### rollout_store.go

[`internal/guard/rollout_store.go`](../../internal/guard/rollout_store.go)

Persists digest-verified `RolloutState` records across invocations via `NewRolloutState()`, `UpdateRolloutTarget()`, `SaveRolloutState()`, and `LoadRolloutState()`, recomputing stage gates on every update and preventing silent recovery from failed targets.

### rollout_coordinator.go

[`internal/guard/rollout_coordinator.go`](../../internal/guard/rollout_coordinator.go)

Runs crash-safe, stage-gated fleet rollout passes via `CoordinateRollout()`. Executes only ready targets in the current unblocked stage (optionally capped by `MaxReady` or previewed with `DryRun`), persists `RolloutState` after every cluster attempt, halts immediately on the first failure for per-cluster failure isolation, and refuses to promote past unverified successes.

### fleet_posture.go

[`internal/guard/fleet_posture.go`](../../internal/guard/fleet_posture.go)

Aggregates read-only per-cluster reconciliation state, effective assurance tiers, weakest clusters, and cross-cluster compliance-supporting evidence via `AggregateFleetPosture()` and `CollectFleetPosture()` (reusing bounded concurrency and the orphan semaphore from `fleet.go`). Exposed via `diamondkube clusters -posture`.

### evidence.go

[`internal/guard/evidence.go`](../../internal/guard/evidence.go)

Links one cycle's intent digest, reconciliation status, remediation plan digest, approval digest, mutation outcome, journal reference, exception evaluations, and effective assurance level into a tamper-evident SHA-256 `EvidenceBundle`. `SealEvidence()` validates and seals the record (optionally chaining `PreviousDigest`), and `Verify()` detects any modification.

### evidence_store.go

[`internal/guard/evidence_store.go`](../../internal/guard/evidence_store.go)

Verifies ordered chains of `EvidenceBundle` records and stores them in an append-only local directory (`diamondkube-evidence/`). `VerifyEvidenceChain()` enforces per-entry integrity, single-cluster scope, contiguous `PreviousDigest` links, and non-decreasing timestamps. `AppendEvidence()` and `LoadEvidenceChain()` read and write through `os.Root`, refuse symlinks and unexpected entries, strictly decode JSON, verify deterministic filenames, and never overwrite existing files.

### evidence_anchor.go

[`internal/guard/evidence_anchor.go`](../../internal/guard/evidence_anchor.go)

Signs an evidence chain's cluster, length, head digest, and timestamp with Ed25519 (`AnchorEvidenceChain()` / `VerifyChain()`), detecting truncation or full chain replacement. Reuses `matchTrustedEd25519()`, `writeExclusiveJSON()`, and `readBoundedFile()` from `approval.go`.

### evidence_retention.go

[`internal/guard/evidence_retention.go`](../../internal/guard/evidence_retention.go)

Provides read-only retention planning (`PlanEvidenceRetention()`) and archive-before-delete pruning (`ArchiveAndPruneEvidence()`) for `diamondkube-evidence/`. Always preserves `keepMin` newest bundles and the chain head, verifies an exact `confirmDigest`, and writes an exclusive JSON archive before deleting files through `os.OpenRoot`.

### audit_report.go

[`internal/guard/audit_report.go`](../../internal/guard/audit_report.go)

Builds a deterministic, chronological `AuditReport` (`BuildAuditReport()`, `Text()`, `Markdown()`) uniting saved-setup revisions, evidence chain integrity, provenance chain integrity, rollout state, and compliance-supporting evidence with an explicit non-certification disclaimer. Exposed via `diamondkube govern -audit-report` and read-only MCP tool `diamondkube_build_audit_report`.

### audit_sink.go

[`internal/guard/audit_sink.go`](../../internal/guard/audit_sink.go)

Streams hash-chained `AuditEvent` records to a local append-only JSONL file (`JSONLAuditSink`, `VerifyAuditLog()`) through `os.OpenRoot` or an external HTTPS webhook signed with HMAC-SHA256 (`WebhookAuditSink`). Wired into `diamondkube reconcile -every -audit-log` and `diamondkube govern -verify-audit-log`.

### compliance.go

[`internal/guard/compliance.go`](../../internal/guard/compliance.go)

Defines versioned `CompliancePack` (`diamondkube.io/v1alpha1`) mappings and `BaselineCompliancePack()`. `EvaluateCompliancePack()` maps `EffectivePosture` into `technically-verified`, `partially-supported`, `administratively-dependent`, `not-evaluated`, or `not-applicable`, always carrying an explicit non-certification disclaimer.

### provenance.go

[`internal/guard/provenance.go`](../../internal/guard/provenance.go)

Binds intent digest, compiler version/capabilities, saved record digest, remediation plan, approval actor/digest, journal reference, evidence bundle digest, and assurance tier into one tamper-evident, hash-chained `ProvenanceRecord` store (`diamondkube-provenance/`). Provides `SealProvenance()`, `ProvenanceFromExecution()`, `VerifyProvenanceChain()`, `LoadProvenanceChain()`, and `AppendProvenance()`.

### provider.go

[`internal/guard/provider.go`](../../internal/guard/provider.go)

Standardizes capability reporting across supported enforcement providers (`kyverno`, `kubernetes-networkpolicy`, `calico`, `cilium`, `istio`, `linkerd`, `kubearmor`, `tetragon`, `trivy`) via `DefaultProviders()` and `EvaluateProviders()`, reusing `CollectControlEvidence()` and `EvaluateEffectiveSecurity()`.

### impact.go

[`internal/guard/impact.go`](../../internal/guard/impact.go)

Computes deterministic blast-radius indicators (`PlanImpact`) for a `RemediationPlan` via `AnalyzePlanImpact()`, counting direct writes, GitOps handoffs (`propose-git`), review-only steps, cluster-scoped changes, affected namespaces, exposed apps/attack paths from `Paths`, and explicit unknown effects when exposure data is absent or uncertain.

### impact_sim.go

[`internal/guard/impact_sim.go`](../../internal/guard/impact_sim.go)

Simulates graph-backed policy change impact (`SimulatePlanImpact()`) across a `RemediationPlan` before approval, tracing every step through `SecurityGraph` edges to highlight affected internet-exposed workloads, exploited CVEs, reachable cloud IAM roles, AI lethal-trifecta workloads, and explicit unknown effects (with a decision-support-only disclaimer).

### policy_conflicts.go

[`internal/guard/policy_conflicts.go`](../../internal/guard/policy_conflicts.go)

Detects static policy overlaps and writer tensions (`DetectPolicyConflicts()`) across a `ThreeWayReport`: mixed GitOps/direct writers, ownership conflicts, multi-provider network policy overlaps, and cluster-wide policies coinciding with retiring namespace policies. Included in `diamondkube reconcile -simulate`.

### security_graph.go

[`internal/guard/security_graph.go`](../../internal/guard/security_graph.go)

Unifies internet exposure, attack paths, RBAC permissions, cloud IAM identities, exploited CVEs, AI lethal-trifecta workloads, policy state, and effective control assurance into one deterministic, sorted `SecurityGraph` via `BuildSecurityGraph()`, with `BlastRadius()` (outgoing), `Incoming()` (reverse), and `CriticalWorkloads()` queries.

### investigate.go

[`internal/guard/investigate.go`](../../internal/guard/investigate.go)

Produces deterministic, prioritized `InvestigationBrief` summaries (`BuildInvestigationBrief()`) correlating `SecurityGraph.CriticalWorkloads()`, policy drift, effective assurance gaps, and unusable managed exceptions. Treats cluster labels/names strictly as untrusted data and exposes offline read-only MCP tool `diamondkube_investigate_graph`.

### gitops_plan.go

[`internal/guard/gitops_plan.go`](../../internal/guard/gitops_plan.go)

Builds deterministic, digest-linked GitOps pull request proposals (`GitOpsProposal`) via `BuildGitOpsProposal()`, scoping to `propose-git` steps when present (or the full plan otherwise), embedding intent/plan digests, bound live `UID`/`ResourceVersion` preconditions, blast-radius impact, and optional compliance summary with no direct cluster write.

### gitops_flux.go

[`internal/guard/gitops_flux.go`](../../internal/guard/gitops_flux.go)

Renders native Flux v1 `Kustomization` manifests (`RenderFluxKustomization()`, defaulting to `prune: false` and `wait: true`), digest-verified Kubernetes policy YAML plus `manifests/kustomization.yaml` (`BuildGitOpsArtifacts()`), and writes the resulting `GitOpsArtifactSet` safely through `os.OpenRoot` (`WriteGitOpsArtifacts()`). Used by `diamondkube reconcile -gitops-pr -flux-out/-flux-source` and `ProposeGitOpsRemediationWithArtifacts()`.

### proposal.go

[`internal/guard/proposal.go`](../../internal/guard/proposal.go)

Gates untrusted structured `AIProposal` suggestions behind deterministic checks before they can reach a human reviewer. `ParseAIProposal()` rejects unknown fields and malformed evidence SHA-256 links; `EvaluateAIProposal()` rejects `controlled` auto-execution requests, enforces non-weakening `InheritIntent()` against the baseline, compiles against real cluster capabilities, and always sets `RequiresApproval: true`.

### plan.go

[`internal/guard/plan.go`](../../internal/guard/plan.go)

`BuildPlan()` is the centre of the program. It takes the apps, your `Choices` and the `Facts`, asks each of the files below for its policies, and tests every app against them. The result is a `Plan`: the policies, what happens to each app, and a digest over both.

`policy()` writes one of Kyverno's policies for a rule. `policiesFor()` splits a rule in two where needed: one that refuses, and one that only reports in the namespaces that you want to go easy on.

**Good to know**

- The digest covers the *effect* as well as the policies. If a new app appears that would be refused, the policies are the same, but the digest isn't. You agreed to something else, so `Apply()` stops.
- Lists are sorted before they go into the plan. Otherwise the same answers could give another digest.
- `systemNamespaces` are left out of the rules for apps. A mistake there could stop the whole cluster.

## May it start?

### rules.go

[`internal/guard/rules.go`](../../internal/guard/rules.go)

The seven rules for a pod, such as "Apps don't run as root". Each `Rule` has an expression in CEL, the rule language of Kubernetes, and four more things: why it matters, how to fix it, which profiles use it, and an unsafe pod that breaks it.

**Good to know**

- The preview and Kyverno use the *same* expression. `Passes()` runs it here, so the two can't come to different answers.
- The unsafe pod of a rule may break only that rule. Otherwise step 6 could credit the wrong one. A test checks this.

### cloud.go, cloud_aws.go, cloud_other.go

[`internal/guard/cloud.go`](../../internal/guard/cloud.go), [`cloud_aws.go`](../../internal/guard/cloud_aws.go), [`cloud_other.go`](../../internal/guard/cloud_other.go)

[From an app into your cloud account](../cloud.md).

- `cloudFacts()` reads what the cluster knows: notes on accounts, pods that Amazon's agent serves, keys in settings, and which cloud the nodes run in.
- `readCloud()` reads the files of a person. It goes by what's in them, and not by their names. Several can follow one another.
- `judge()` puts both together.
- In `cloud_aws.go`, `allows()` works out what a role may do, and `trusts()` who may take it. In `cloud_other.go` the same is done for Google Cloud and Azure, where roles have fixed names.

**Good to know**

- To see whether a policy covers *everything* of a kind, it asks about a thing that nobody would have named, such as a bucket called `diamondkube-looks-whether-this-is-allowed`. If that's allowed, only a star can be the reason.
- A refusal with a condition isn't counted on. An allowance with one is, and the page says so.
- An app's own definition doesn't show EKS Pod Identity. Amazon adds it when a pod starts, so `usesPodIdentity()` looks at running pods.

### ai.go

[`internal/guard/ai.go`](../../internal/guard/ai.go)

[Apps with AI in them](../ai.md), and what a stranger's text could make them do.

- `aiOf()` says what kind of AI app one is. `aiServices()` finds AI services by the names of settings that hold a key.
- `aiApp()` puts the three dangerous things together. It asks nothing new: they come from [`reach.go`](reading.md#reachgo) and from the infrastructure list.
- `login()` says whether a model server asks who you are. It answers "no" unless it sees otherwise.
- `sandboxedAgents()` is the rule for code that agents wrote. It's the only rule that looks at a pod's labels, so its test pod needs one too.

**Good to know**

- The rule says `object.metadata`, and not `object.?metadata`. Kyverno only puts the path of a Deployment's pod in place of the first one.
- `strongHandlers` goes by the handler of a RuntimeClass. Its name could be anything.

### lock.go

[`internal/guard/lock.go`](../../internal/guard/lock.go)

The same rules a second time, for Kubernetes itself. They hold when somebody [switches Kyverno off](../production.md#the-second-lock).

- `secondLock()` turns each of Kyverno's rules that blocks into two objects: a policy, and a binding that switches it on. It skips rules that need more than the pod, such as a signature.
- `tryDeployment()` shows in step 6 that Kyverno works too. Kubernetes' copy only looks at pods, so whoever refuses a Deployment is Kyverno.
- `nameOf()` tells policies with the same name apart, for the list that you see while they're turned on.
- `readable()` tells an account that may not read these policies apart from policies that are gone.

**Good to know**

- The wizard's exceptions are part of each rule's expression, so both locks have the same ones. Kyverno's own exceptions are objects that Kubernetes doesn't know. `Facts` lists the rules that have one, and `BuildPlan()` leaves those to Kyverno.
- The fields that the API server would fill in are written out. Otherwise the check would find a difference that nobody made.

### exceptions.go

[`internal/guard/exceptions.go`](../../internal/guard/exceptions.go)

Some tools really need what the rules forbid. Longhorn manages the disks of your nodes, so it needs access to them. This file knows more than twenty such tools, and writes exceptions that are as narrow as possible.

`toolExceptions()` gives a tool only what it breaks today, and never more than its entry in `nodeTools` allows. `exempt()` writes the exception into the policy itself, with the reason. `validate()` does the same for your own exceptions: it refuses one without a reason, or one that's wider than it looks.

**Good to know**

- An exception names the namespace, the account *and* the images. `match()` wants every image of a pod to be covered. If one were enough, an attacker would only have to add a permitted container next to their own.
- `proveExceptions()` tries to misuse each one: the right place and the right account, but another image.

### refuse.go

[`internal/guard/refuse.go`](../../internal/guard/refuse.go)

Refuses images with a hole that attackers are known to use. Kyverno can't read a scanner's reports, so this file writes a list of such images into a config map, and the rule reads that list.

`refused()` works out the list for today, with an entry for each way to write an image. `exploitedImages()` writes the rule. The watcher calls `refreshRefused()` after each full check, so the list keeps up.

**Good to know**

- With "after two weeks", an image may still start for a while. `grace()` holds that time, so that a fix doesn't have to be there the same night.
- A missing list refuses nothing, or a lost config map would stop every app. `reviewRefused()` tells you about it instead.
- One made-up image is always on the list. The test attack uses it, which proves that the list is really read.

### gate.go

[`internal/guard/gate.go`](../../internal/guard/gate.go)

Lets a new image wait [until it was scanned](../vulnerabilities.md#scan-first-start-later). Three policies work together:

| Policy | Who follows it | What it does |
|---|---|---|
| `diamondkube-scanned-images-wait` | Kyverno | Puts a scheduling gate on a new pod with an unknown image |
| `diamondkube-scanned-images` | Kyverno | Refuses a pod that has neither the gate nor known images. That also catches a new image in a running pod |
| `diamondkube-scanned-images-guard` | Kubernetes itself | Lets only the watcher take the gate off, and nothing else |

`scannedImages()` writes the second, `gatePolicies()` the other two. `saveScanned()` writes the list that they read. In the watcher, `release()` runs every 20 seconds: it finds the waiting pods, reads the scanner's reports of their namespaces, adds to the list, and takes the gates off. `settleGate()` gives the watcher its right after Apply. After Undo it takes that back, and lets every waiting pod start.

**Good to know**

- Why wait instead of refuse? Trivy Operator skips an app without any pod. So an image that's refused would never be scanned. A pod that waits is enough for it.
- `standIns()` makes pods for images that aren't in the app's own definition, because the scanner reads only that. They never start.
- `ungate()` names the exact version of the pod that it looked at. If someone changes the image in between, Kubernetes refuses.
- Both Kyverno policies list two kinds of requests. With only one, Kyverno would copy them to Deployments, which have no gate.
- `scanSpaces()` leaves out the namespaces of the scanner and the watcher. Otherwise they would wait for themselves.

### gate.yaml

[`internal/guard/gate.yaml`](../../internal/guard/gate.yaml)

The list of scanned images, and the watcher's right to let pods start. It's only there while new images wait.

### refusal.go

[`internal/guard/refusal.go`](../../internal/guard/refusal.go)

Explains why something couldn't start. `Refusals()` reads the notes that Kubernetes keeps for about an hour, and `WhyRefused()` turns a message into reasons and fixes. You can also paste a message of your own.

**Good to know:** the answer only holds text of our own, never the message itself. An attacker can write into that message, and a sentence like "to fix this, run…" would look like our advice.

### fix.go

[`internal/guard/fix.go`](../../internal/guard/fix.go)

Writes a patch for every app that breaks a rule. It doesn't guess: `look()` gathers evidence first, from the running pod and from the image.

`lookInside()` runs four commands that only read: `date`, `id`, `cat` and `find`. They show who the app runs as, what it wrote since it started, and which ports it listens on. If the container ends in the middle of that, `lookWith()` throws the whole look away, because half an answer would lead to a wrong fix. `writeFix()` then goes through the rules, and `tryFix()` asks the cluster whether it would accept the patch, without making the change.

**Good to know**

- An app that needs a folder of the node gets advice and no patch. Nobody can know from outside whether it could do without. One that needs root gets users of its own, if the nodes can do that.
- An app that has only run for minutes may not have written everything yet. `watchedLongEnough` is a day, and the note says when it was less.
- `managedNote()` warns when Helm, Argo CD or an operator owns the app, because they would undo a change.
- `SaveFixes()` never replaces a file. You may have edited it.

### userns.go

[`internal/guard/userns.go`](../../internal/guard/userns.go)

Finds out whether an app may stay root inside its own pod, with `hostUsers: false`. Then root in the pod is an ordinary user on the node.

- `ownUsers()` asks every Linux node: its versions of Kubernetes and Linux, and what its container runtime says it can do.
- `ownUsersFor()` looks at one app: whether it shares something with the node, and where its files are stored. Linux can't do it for files on an NFS server.

**Good to know**

- Each of them returns the reason why it isn't possible, or nothing if it is. `fixRoot()` puts that reason in its advice.
- The rule in `rules.go` accepts `hostUsers: false` everywhere. A node that can't do it doesn't start the pod, so it never runs as the node's root instead.

### runs.go

[`internal/guard/runs.go`](../../internal/guard/runs.go)

Looks inside jobs while they run, for better fixes. `WaitForRuns()` asks every two seconds which pods of jobs run. `follow()` then looks inside one of them again and again until it ends, and `with()` adds up what each look found. `Runs` keeps it, and `look()` uses it.

**Good to know**

- **Kubernetes can't run a command in a container that has finished.** On a real cluster, the answer is "container not found". So a finished pod only tells which copy of the image it used.
- A job's pods often have no labels of their own. `lastRun()` and `appOfJob()` go by who owns a pod.
- What we saw belongs to one version of a job. `versionOf()` notices a change, and then it's not used any more.
- Reading a whole disk is work for the node. After each look, it rests five times as long as the look took.

## What may it do while it runs?

### runtime.go

[`internal/guard/runtime.go`](../../internal/guard/runtime.go)

The four guards: nobody opens a shell, installs packages, runs something from a temporary folder, or reads the app's Kubernetes credentials. `guardsFor()` decides for each app which ones fit, and `conflict` in a `Guard` holds one back if the app's own definition shows that it needs the thing.

It also attacks. `ProveRuntime()` runs harmless versions of these attacks in one pod of each app, and `confirm()` looks for the tool's own alert behind every refusal.

**Good to know**

- "Permission denied" alone isn't proof. A file can simply be unreadable. So `confirmed` in a `Proof` needs the tool to say that it stopped something.
- If the image has no shell, trying to open one proves nothing. The outcome is then `absent`, not `blocked`.
- KubeArmor's policies are written here too, in `armorPolicies()`.

### keeper.go

[`internal/guard/keeper.go`](../../internal/guard/keeper.go)

KubeArmor and Tetragon do the same job in different words. A `keeper` holds what differs: how to find the tool, write its policies, read them back, and get its alerts. Everything else in the program only knows guards.

`keeper()` finds the one that your cluster has. If it has both, that's the one which already holds our guards.

`armorQuit()` reads the last lines of KubeArmor's own log. KubeArmor can switch itself off while Kubernetes still calls its pod ready, and nothing else shows that.

### tetragon.go

[`internal/guard/tetragon.go`](../../internal/guard/tetragon.go)

How Tetragon keeps the guards. The comment at the top is the most important part: it lists what we measured, because much of it isn't in the documentation.

**Good to know**

- The cluster accepts policies that Tetragon can't load. `tetragonLoaded()` asks Tetragon on every node, and nothing counts as protected before that.
- The kernel takes at most 38 of a certain kind of program. One policy for each app would silently stop working at the 37th. So `tracingGroups()` lets apps with the same guards share one.
- Forbidden programs are stopped before their first instruction. Reading credentials is different: the app itself does that, so only the call is refused and the app goes on.
- An attack through `kubectl exec` is stopped before the program belongs to a pod, so the alert names none. Our policies report the ID of the container as well, and `containers()` finds the app that it belongs to.

## Who may connect?

The levels build on each other, and each one has its file: separate namespaces ([`network.go`](reading.md#networkgo)), deny by default (`deny.go`), and app by app (`perapp.go`). The files after those use what a certain network can do in addition.

### deny.go

[`internal/guard/deny.go`](../../internal/guard/deny.go)

"Deny by default": a namespace refuses everything that isn't on its list, coming in and going out.

`exits()` lists what a namespace may still connect to, each with a reason. `denyAll()` closes it. `forNewNamespaces()` has Kyverno give every future namespace the same start. And `stillWorks()` watches the apps for 40 seconds after a change, and names the first one that breaks. If someone updates an app just then, it waits up to 80 seconds longer for the new copies, and doesn't raise the alarm.

**Good to know**

- The cluster's own namespaces stay open here. `clusterSpace()` knows them, and closing one without care can stop everything. That's the work of `system.go`.
- `ours()` checks our label, and never only the name. Anyone can use a name.
- `outOfMemory()` exists because closing the network made a tool retry, need more memory and get stopped. The message says that, and not "the app broke".

### names.go

[`internal/guard/names.go`](../../internal/guard/names.go)

Where do pods look up names? `nameFacts()` finds the name servers that aren't pods behind a service: what the kubelets tell pods, a cache on the node, a service that leads outside, and servers that an app names itself. A closed namespace may ask those, and no others.

**Good to know**

- `kubelets()` needs the permission `nodes/proxy`, which also allows running commands in pods. So the check and the watcher don't have it. `noteServers()` writes the answer on our rules, and they read it there. Otherwise they'd want other rules than the wizard did.
- Cilium doesn't take the address of a node for an address. `serversOnCilium()` opens those another way.
- `asksCloud()` is for Google, where one address answers name lookups and hands out credentials. Only the ports differ.

### perapp.go

[`internal/guard/perapp.go`](../../internal/guard/perapp.go)

"App by app": each app gets a rule of its own, with who may call it and on which port.

`findCallers()` works out who calls whom from the apps' settings. What no setting shows can still be seen while it's open: `LiveConnections()` reads the list of connections that Linux keeps in every container. `appRules()` then writes the rules.

**Good to know**

- A namespace where an app can't be told from another gets no such rules, and `notByApp()` says why.
- `written()` only reads where a person writes addresses. The name of a container often equals that of a service, and that's no connection.

### connect.go

[`internal/guard/connect.go`](../../internal/guard/connect.go)

Opens one connection between two apps, at any level and also in or out of the mesh. This is behind "Open a connection" on the page.

A connection has two sides, and each may be closed by the network, by Istio, or not at all. `linkRules()` opens the network's part, and `admit()` Istio's. `linkStates()` explains each connection in words, also one that can't work.

**Good to know:** a rule that allows something also closes the rest, if it's the first rule for an app. So a side that isn't closed gets no rule at all.

### calico.go

[`internal/guard/calico.go`](../../internal/guard/calico.go)

With Calico, one rule can hold for the whole cluster. `refuseRest()` writes it, so that namespaces without rules are closed too. `tryOut()` turns rules into ones that Calico only reports on: a trial, where you see what would be refused before anything is.

**Good to know:** Calico accepts at most 1024 bytes in a selector. With many open namespaces the list becomes longer, so it's spread over several rules.

### cilium.go

[`internal/guard/cilium.go`](../../internal/guard/cilium.go)

With Cilium, websites can be allowed by name, and Kubernetes by what it is rather than by its address.

`readCilium()` finds out what this Cilium can do, and `useCilium()` turns off what wouldn't work. `toSites()` allows websites. `validSite()` refuses a name that's far too wide, such as `*.com`. After applying, `ciliumTook()` asks Cilium whether it understood our rules.

**Good to know:** Cilium learns the addresses of a website from the answers of your name servers, so it has to read those. That's why the first rule for a website is about name lookups.

### egress.go

[`internal/guard/egress.go`](../../internal/guard/egress.go)

Websites by name without Cilium, through a gateway of Istio in ambient mode. Apps may only reach the gateway, and the gateway only passes on what's allowed.

`byGateway()` tells whether this is the way to use here, and `noGateway()` says why not. `egress()` writes all parts, and `gatewayTook()` waits until it runs and knows every website, because apps would be cut off before that.

### system.go

[`internal/guard/system.go`](../../internal/guard/system.go)

Closes the cluster's own namespaces, such as `kube-system`, one at a time. Zero trust asks for that, but a mistake can take down the cluster.

So it only closes what it knows completely. `systemParts` lists the parts with everything they need, taken from their own source. If a namespace holds a single unknown part, it stays open. `systemWorks()` then tests the cluster: a new pod must start, and must be able to look up a name.

**Good to know:** `namesWork()` tries the pod and the name *before* the change too. If that was already broken, nothing is touched.

## Who is calling?

### linkerd.go

[`internal/guard/linkerd.go`](../../internal/guard/linkerd.go)

The same questions as `mesh.go`, answered with Linkerd's rules. `callersOf()` in `mesh.go` finds who calls what, for both meshes.

```mermaid
flowchart LR
  C["callersOf()<br>who calls what"] --> G["gatesOf()<br>who may use each port of each app"]
  G --> W["write()"]
  W --> A["MeshTLSAuthentication<br>who"] --> B["AuthorizationPolicy<br>may call"] --> S["Server<br>this port, and refuse the rest"]
```

`readLinkerd()` finds out how Linkerd is set up here. Some things that aren't obvious:

- `protocol()` repeats Linkerd's list of ports where the app speaks first. A rule replaces that list, and MySQL would break without it.
- `usual()` says what happens to a port without a rule. That was fixed when the pod started, so `rest()` can only tell you how to change it. It also finds the apps that have to name a port first.
- `CanRestore()` stops Undo before it cuts a namespace off. Whoever closed the ports that nobody mentions needs our rules, because Linkerd refuses everything else there. `closeRest()` leaves a note for that.
- `limits()` finds rules that someone else made. Where two name the same port, Linkerd uses the older one, so we leave such a namespace alone.
- Every call between apps in the mesh arrives at port 4143. `overMesh()` adds that to our network rules, and `reachLinkerd()` opens the way to its control plane.

### linkerd_review.go

[`internal/guard/linkerd_review.go`](../../internal/guard/linkerd_review.go)

What happens after the rules are on. `reviewLinkerd()` looks for what stops or undoes them. `judgeLinkerd()` judges the diamond's facet from every rule there is, not only ours. `portRules()` works out for each rule who gets in.

### mesh.go

[`internal/guard/mesh.go`](../../internal/guard/mesh.go)

Istio's rules: only encrypted calls, and only from callers that you know. An address can be taken over. An identity from Istio can't.

`readIstio()` finds out how Istio is set up here. `meshFor()` writes the rules for each namespace, and `callsToEach()` one for each app if you chose "App by app". `sharedAccounts()` finds the apps that Istio can't tell apart, because they use the same account.

**Good to know**

- In ambient mode, every call arrives at port 15008. `overMesh()` adds that to our network rules, or nothing would get through.
- The rules for the node's health checks must fit too. Without `allowHealthChecks()`, Kubernetes would restart healthy apps.
- `addSidecars()` adds Istio's own container to each app in the preview. Kyverno sees that one as well, and may refuse it.

## Infrastructure

### infra.go

[`internal/guard/infra.go`](../../internal/guard/infra.go)

What the apps stand on: databases, queues, storage and tools, in the cluster and outside. `Piece` answers three questions: what is it, where does it run, and who uses it? The rules follow from that, and not from the product.

`pieceOf()` recognises a piece by its image, with the table `stores` in this file and those of [`tools.go`](../../internal/guard/tools.go) and [`exceptions.go`](../../internal/guard/exceptions.go). `awayIn()` finds those outside, by the addresses in some text. `findPieces()` puts them together with who uses them.

**Good to know**

- A connection that no address shows becomes a `Link` with a reason, in `Network.given`. So it goes through the same code as one that a person opened.
- `gather()` makes one app of all the pods that an operator makes for one database. Their names change whenever one is replaced.
- `familyRules()` lets those pods talk to each other, also a job that only runs for a minute to copy the data.
- `allCopies()` makes a service point to all copies. The label of the one that writes moves to another pod when that takes over.
- `findCopies()` reads which databases make backups. `openForCopies()` keeps their namespaces open until someone allows a place for them.
- The table `runners` only has operators that the job `databases` runs for real. Add one there first.

## Next to other tools

### argo.go

[`internal/guard/argo.go`](../../internal/guard/argo.go)

Living with Argo CD. It brings strict network rules for its own parts. Rules add up, so one of ours for the whole namespace would open its Redis to every part. `argoOwn()` recognises those rules, and `besides()` leaves the parts out that they protect.

`argoApplication()` writes the file that lets Argo CD keep the exported policies in place. `repositoryOf()` finds your Git address for it, and leaves out a password if the address holds one.

### nirmata.go

[`internal/guard/nirmata.go`](../../internal/guard/nirmata.go)

Recognising the Nirmata agent, which opens pull requests with fixes for the rules it refuses. DiamondKube doesn't drive one: it needs an account at Nirmata, or your own language model and Git credentials. `remediator()` looks for a `Remediator` in the `nirmata` namespace, which needs both the kind and an object, because the chart alone decides nothing. `agentRunning()` checks the chart's own pod labels. `nirmataCheck()` is the line of step 2: quiet without an agent, and a warning with the install command while its pods are absent.
