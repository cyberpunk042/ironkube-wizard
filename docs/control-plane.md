[DiamondKube](../README.md#guides) › The security control plane

# From security assistant to declarative security control plane

DiamondKube was built to discover, harden, verify and continuously monitor Kubernetes with the security tools that already run there. The wizard, the eight-facet diamond, network traffic learning, the watcher, security proofs, reports, multi-cluster assessment and GitOps export are the starting point, not features that need to be replaced.

The next objective is to answer a harder question: **how do we keep an explicitly desired security posture working, across changing clusters, while making security changes safe, governed, observable and recoverable?**

This guide explains the architecture built through PR #79 (control-plane integrity, deployed observe-only controller recovery smoke testing in CI, fleet posture/rollout/audit tooling, multi-domain security graph and impact simulation, M-of-N quorum approvals and exception enforcement, hash-chained audit sinks, unified `ControlRevision` store, and the read-only Control-Plane UI panel), why each component exists, what operators can already use, and what is still a production-deployment or cloud-validation task. The [original plan](plan.md) remains useful for its original requirements and security coverage.

## The vision

DiamondKube is the **orchestration and assurance layer**. Kubernetes, Kyverno, Cilium, Calico, Istio, Linkerd, KubeArmor, Tetragon and other supported providers remain the enforcement layer. See [the tools it knows](tools.md) for the actual compatibility matrix.

The intent is to keep DiamondKube local-first, deterministic and useful on one cluster, while making a governed, optional continuous controller and fleet management possible. Neither a central service nor a language model should be required for a basic security assessment or for safe execution.

```mermaid
flowchart TD
    I["SecurityIntent: what must be protected"] --> C["Compile against observed cluster capabilities"]
    C --> D["Desired policy plan"]
    R["Saved Record, revisions, and provenance"] --> T["Three-way reconciliation + GitOps owner guard"]
    D --> T
    O["Live observed policies (UID/RV/digest)"] --> T
    T --> P["Risk-classified, digest-bound remediation plan + impact"]
    P --> A["Ed25519 approval, VerifyDigest, and authorization"]
    A --> M["ExecuteApprovedSteps + Lease + checkpoint"]
    M --> K["Kubernetes and security providers"]
    K --> O
    K --> E["Provider readiness, observations, and proofs"]
    E --> V["CollectControlEvidence + EvaluateEffectiveSecurity"]
    M --> J["Immutable mutation journal"]
    V --> EB["EvidenceBundle + Ed25519 EvidenceAnchor"]
    EB --> R
```

Solid arrows describe the implemented control-plane flow. The interactive wizard continues to work independently, `diamondkube reconcile -every` runs strictly observe-only with health/status/metrics endpoints, optional durable state (`-state-file`), namespace-scoped Lease leader election (`-leader-elect`), and coalesced policy watch triggers (`-watch`), and `ExecuteApprovedSteps()` enforces exact approved payloads and API-server preconditions with no arbitrary callback. Native Flux/Kustomize artifact rendering (`reconcile -gitops-pr -flux-out/-flux-source`) emits verified policy YAML alongside PR proposals. External HSM/KMS anchoring and managed-cloud validation remain deployment tasks.

## 1. What we built, and why

The offline remediation queue adds durable proposal and review staging without enabling automated writes. The continuous execution worker remains a separate future phase.

| Change | Why it matters | Current boundary |
|---|---|---|
| [Reliable mutation and recovery](#2-reliable-mutation-and-recovery) (through #27) | A security change must not leave a cluster unattended or be silently overwritten after a crash. | Protected mutation APIs, operator recovery, journal archive/prune, read-only HTTP inspection and real-cluster verification tests. |
| [Revision history](#3-security-revisions) (#28–30, #77–78) | A saved setup must be traceable and restorable without losing the previous version. | Local append-only saved-Record history, CLI list/show/diff, web save integration, guarded restore API, and unified `ControlRevision` store (`intent_revision.go`, `govern -intent-revisions`, read-only `/api/intent-revisions`, auto-appended by `ExecuteAndCommitApprovedSteps()`). |
| [Declarative intent and compilation](#4-declarative-security-intent) (#31–32) | Describe the protection desired, independently of the provider that implements it. | Strict file schema, deterministic compilation into existing Choices, explicit capability gaps. |
| [Three-way reconciliation](#5-three-way-reconciliation) (#33, #53) | Distinguish an intended change from drift, GitOps ownership, conflicts and missing evidence. | Read-only observation with live `UID`/`ResourceVersion` capture, Argo CD / Flux single-writer detection (`propose-git`), and deterministic report. |
| [Remediation and governance](#6-remediation-planning-and-governance) (#34–36, #44–46, #49–61, #74–75, #81) | Decide whether a possible change is safe and authorized before any resource write. | Plan integrity independently recomputed on authorization (`VerifyDigest()`) and `PermitsAction()` enforcement; zero-callback `ExecuteApprovedSteps()` executor enforcing exact `DesiredSHA256` payloads and API-server `UID`/`ResourceVersion` preconditions; mandatory live `Precheck`, immutable step snapshotting, honest post-verification (`Verified`/unknown without `Verify`), journal-ref linking, and automatic `EvidenceDir` + `ProvenanceDir` chaining; Ed25519-signed/file-backed `PlanApproval`, M-of-N distinct-signer quorum (`AuthorizeRemediationWithQuorum()`), `RequireValidExceptions` enforcement, and Ed25519-signed/revocable `SignedSecurityException` (`exception_sign.go`, `govern -verify-exception`); graph-backed impact simulation via `reconcile -simulate` and `/api/reconcile`; GitOps PR generator (`BuildGitOpsProposal()`); offline `diamondkube govern`; live `reconcile -providers/-compliance`; and read-only web APIs. |
| [Continuous loop and CLI](#7-continuous-reconciliation) (#37–38, #58–59, #65–66, #83) | Reuse one observation/planning/authorization sequence instead of creating competing paths. | Observe-only `Controller` loop via `diamondkube reconcile -every` with optional `-health-listen` (`/healthz`, `/status`, `/metrics`), `-evidence-dir` logging, `-audit-log`/`-audit-webhook`, `-otlp-endpoint` OTLP/JSON export, durable `-state-file`, namespace-scoped Lease `-leader-elect`, coalesced policy `-watch` triggers, and hardened read-only Deployment generator (`reconcile -manifest`). Live automated remediation remains a future phase. |
| [Effective assurance](#8-effective-security-assurance) (#39, #53, #82) | A rule that exists is not the same as a rule that works. | Deterministic `EvaluateEffectiveSecurity()`, `CollectControlEvidence()`, static `DetectPolicyConflicts()` (`reconcile -simulate`), and standardized `DefaultProviders()`/`EvaluateProviders()` status across supported enforcement providers. |
| [Inheritance and fleet rollout](#9-policy-inheritance-and-fleet-rollout) (#40–41, #48, #63, #67) | Make security baselines consistent across environments and limit rollout blast radius. | Non-weakening intent composition, strict `ParseRolloutInput()`, `EvaluateRollout()`, persistent digest-verified `RolloutState` store (`rollout_store.go`), crash-safe `CoordinateRollout()`, read-only fleet posture & cross-cluster compliance aggregation (`clusters -posture`), and offline `diamondkube govern -rollout/-rollout-state`; multi-cluster remote execution service remains a future phase. |
| [Evidence bundles](#evidence-bundles) (#42, #47–49, #54, #67, #76) | Link a cycle's reported intent, decision, execution and verification evidence. | Digest-sealed record, `VerifyEvidenceChain()`, append-only `diamondkube-evidence/` local store, Ed25519 `EvidenceAnchor` signing/verification, guarded archive-before-prune retention (`evidence_retention.go`, `govern -evidence -retain-days`), hash-chained JSONL & HTTPS HMAC webhook audit sinks (`audit_sink.go`, `reconcile -every -audit-log`, `govern -verify-audit-log`), chronological `AuditReport` (`govern -audit-report`, MCP `diamondkube_build_audit_report`), versioned `CompliancePack` evaluation with non-certification disclaimer, automatic chaining/persistence in `ExecuteApprovedPlan()` and `reconcile -evidence-dir`, and offline `diamondkube govern -evidence/-anchor/-compliance`. External HSM/KMS anchoring remains a deployment task. |

## 2. Reliable mutation and recovery

Security orchestration differs from an ordinary CRUD application. Applying a collection of network policies can temporarily break connectivity, and admission policies can prevent a workload from restarting. A failed API response also does not always mean the server did nothing. A process can crash after a write was accepted but before the client received the response.

We built a cooperative mutation boundary before adding automation:

```mermaid
flowchart TD
    P["Approved existing policy operation"] --> L["Local guard and exact cluster Lease"]
    L --> I["Confirm immutable intent record"]
    I --> B["Read policy before-state; confirm checkpoint"]
    B --> W["Policy and relevant image-list writes"]
    W --> R["Operation reports success or failure"]
    R --> O["Confirm immutable outcome"]
    O --> U["Request exact Lease deletion"]
    I -. "Intent unconfirmed: no callback" .-> X["Stop and inspect as needed"]
    B -. "Checkpoint unconfirmed: no policy writes" .-> X
    O -. "Outcome unconfirmed: do not release Lease" .-> X
    W -. "Crash: retained evidence" .-> Q["Read-only reconciliation"]
    Q --> H["Operator verifies stopped writer and intended live state"]
    H --> S["Confirm immutable resolution"]
    S --> U
```

The session uses a local exclusion guard and a cluster-wide Lease in `kube-system`, not a lease that another writer may simply take over after a timer expires. Permission preflight, exact identity checks, optimistic resource versions and conflict-aware rollback protect the mutation path. The original writer and external controllers must still be excluded during manual recovery: the Lease is cooperative exclusion, **not API-server fencing or a multi-resource transaction**.

### Evidence versus backups

The journal is a small collection of immutable ConfigMaps identified by the original Lease holder and UID.

| Record | What it says | What it does not say |
|---|---|---|
| Intent | Which operation was reserved and when | That policy writes ran |
| Before-state checkpoint | Observed policy identities, content fingerprints and image-list identities | A restorable policy backup or full cluster snapshot |
| Outcome | The mutation callback returned successfully (`completed`) or did not (`uncertain`) | That security is effective or every request succeeded |
| Resolution | An operator confirmed stopped-writer/reconciled-state conditions against reviewed evidence | That the Lease actually disappeared or the operator's human identity was authenticated |

A checkpoint hashes policy spec, labels and annotations and keeps resource identities and versions. It does not copy raw policy content or image lists. Large inventories retain a digest and count without pretending to retain complete per-policy detail. Snapshot timing is before policy-layer writes, not before every possible watcher or learner preparation operation.

### Inspect, resolve and retain

The normal diagnostic and retention commands are read-only:

```bash
diamondkube mutation-lock -context my-cluster
diamondkube mutation-journal -context my-cluster
diamondkube mutation-lock -context my-cluster -reconcile \
  -holder 'HOLDER' -uid 'LEASE_UID'
```

Explicit resolution requires the original Lease identity, a freshly matching reconciliation digest and the operator's stopped-writer confirmation. A failed or unconfirmed resolution write prevents deletion; a failed deletion leaves evidence intact. Older or incomplete journals have a separate manual recovery procedure with independent checks.

Journal pruning is deliberately not scheduled. An operator must save an exact archive, confirm it, select an old completed or explicitly resolved operation, and meet all eligibility conditions. Any active Lease, incomplete or unknown evidence, stale archive, changed identity or unconfirmed deletion stops cleanup. The default retention is 30 days. The local authenticated API additionally exposes read-only journal inspection, not HTTP recovery or pruning.

For the actual recovery procedures, permissions, commands and limits, read [the mutation and retention guide](code/applying.md#mutation_leasego). Relevant source files are [mutation_lease.go](../internal/guard/mutation_lease.go), [mutation_journal.go](../internal/guard/mutation_journal.go), [mutation_checkpoint.go](../internal/guard/mutation_checkpoint.go), [mutation_reconcile.go](../internal/guard/mutation_reconcile.go), [mutation_resolution.go](../internal/guard/mutation_resolution.go), and [mutation_retention.go](../internal/guard/mutation_retention.go). [Real-cluster verification tests](../internal/guard/mutation_cluster_test.go) cover the Lease, journal, checkpoint, resolution and retention timestamp boundary.

## 3. Security revisions

The journal answers **what happened to a particular operation**. Revision history answers a different question: **what security setup did we save, and what changed between saved versions?**

PRs #28–30 introduce an append-only local history of the existing `Record` (the saved setup and policies). The store lives in `diamondkube-revisions/` next to `diamondkube.yaml`. Each revision is linked to its predecessor by a digest; the store validates the entire chain, rejects mixed clusters and unexpected files, refuses symlinks, and does not overwrite existing entries. Web save records revisions; the Go `RestoreRevision` method validates the chain and target cluster before restoring saved policies through the protected mutation lifecycle.

```bash
diamondkube revisions -file diamondkube.yaml
diamondkube revisions -file diamondkube.yaml -show 2 -json
diamondkube revisions -file diamondkube.yaml -diff 1:2
```

These commands read local files, not a cluster. The diff exits with 0 for identical answers/policy contents, 1 for a difference, and 2 for an error. The CLI does not yet expose revision restoration as a flag. A revision contains the saved policies, so treat it as sensitive operational data and back it up. Hash chaining detects an inconsistent chain but does not replace a trusted signature or independently retained history.

See [revision.go](../internal/guard/revision.go) and [saved setup internals](code/applying.md#revisiongo). A future revision format should additionally bind declarative intent revisions, compiler capabilities, the exact generated artifacts, approval provenance and verification evidence; the current revision store preserves `Record`, not all of that proposed provenance.

## 4. Declarative security intent

A `SecurityIntent` describes protection in vocabulary that is independent of a specific provider. It is a strict, versioned YAML/JSON **input file**, not an installed Kubernetes CRD. It reuses the existing policy generator rather than introducing another policy engine.

Example `intent.yaml` supported by the current schema:

```yaml
apiVersion: diamondkube.io/v1alpha1
kind: SecurityIntent
metadata:
  name: payments
spec:
  scope:
    namespaces:
      - payments
  protection:
    admission: strict
    network: default-deny
    identity: required
    runtime: restricted
    supplyChain: verified
  exceptions:
    policy: explicit
  remediation:
    mode: observe
```

The five protection domains are deliberately smaller than the eight existing diamond facets. They express desired controls; the diamond continues to assess broader posture. Strict parsing rejects unknown fields and invalid enum values. Normalization fills defaults and sorts/deduplicates namespace lists; canonical JSON produces a SHA-256 intent digest.

```bash
# Entirely offline, no cluster connection
diamondkube reconcile -intent intent.yaml -validate -json
```

### Compile against the cluster

`CompileIntent` takes normalized intent, detected network/mesh/runtime/scanner capabilities, known namespaces, and optional saved Choices. It maps the desired controls to those Choices, then the existing `BuildPlan` function generates policies. This preserves the knowledge already in the wizard: providers, connection rules, fixes and signing-trust configuration.

For example, required identity with no supported service mesh, restricted runtime with no supported runtime guard, or verified supply chain without signing trust can yield explicit capability gaps. The compiler returns a `convergable` flag and reports the gaps; it does not install dependencies or invent trust material. Outside-scope known namespaces map to `AuditNamespaces`; this is not a guarantee that every generated resource is namespace-scoped. The exception policy is part of the input model, not a fully wired exception enforcement system.

See [intent.go](../internal/guard/intent.go) and [intent_compile.go](../internal/guard/intent_compile.go).

## 5. Three-way reconciliation

A two-way comparison tells us that desired and live states differ. It does not tell us whether the desired intent changed, somebody modified a live resource, or both happened.

```mermaid
flowchart LR
    D["Desired<br/>Generated Plan"] --> R["Reconcile by policy key and content digest"]
    A["Applied<br/>Saved Record"] --> R
    O["Observed<br/>Named reads and managed inventory"] --> R
    R --> S["Per-policy classifications and action proposals"]
```

| Desired | Applied | Observed | Interpretation |
|---|---|---|---|
| Same | Same | Same owned policy | Converged |
| New policy | Absent | Absent | Desired changed; propose create |
| New content | Old content | Old content | Desired changed; propose update |
| Same expected content | Same | Missing or modified | Drift; propose create/update |
| Removed | Old content | Old content, still owned | Retire; propose delete |
| Changed/removed | Old content | Independently changed | Conflict; review |
| Any | Any | Named policy is not managed by us | Ownership conflict; review |
| Absent | Absent | Extra managed policy | Orphaned managed; review |
| Any | Any | Missing observation, terminating or failed read | Unknown; review |

The observations include explicit named reads, even if a policy lost its management label, plus currently managed policies. The classifier is pure; the observer reads only. It compares policy content, not a transactionally consistent live snapshot, and not the full effective security posture.

Try it with a previously saved setup, or compile an intent against a cluster:

```bash
diamondkube reconcile -context my-cluster -file diamondkube.yaml
diamondkube reconcile -context my-cluster -file diamondkube.yaml \
  -intent intent.yaml -json
```

The command emits a reconciliation report and remediation proposal; with intent it also returns compiled Choices and capability gaps. Its live exit codes are 0 for converged policies and no compiler capability gaps, 1 for drift/conflict or unresolved capability gaps, and 2 for unknown/error. Policy equivalence alone does not establish that the intent is satisfiable. Without an explicit `-apply`, reconciliation does not write policies, even when `-mode controlled` is selected.

See [reconcile_threeway.go](../internal/guard/reconcile_threeway.go).

## 6. Remediation planning and governance

A finding is not permission to fix anything.

PR #34 made remediation proposals deterministic. Each non-converged item produces a step containing key, action, classification, reason, risk, required decision, and concise rollback/verification guidance. Plan-wide risk and decision reflect the strictest step. The existing modes are:

| Mode | Purpose |
|---|---|
| `observe` | Observe and explain; do not execute. |
| `recommend` | Propose a change; do not execute. |
| `approval-required` | Allow eligible changes only after approval. |
| `controlled` | Low-risk actions may be eligible for automation; other actions remain gated. |

Risk levels are low, moderate, high, critical and unknown. An unknown/conflict/ownership issue stops execution; critical changes require elevated approval in execution modes. Risk is currently a deterministic resource-kind/action classifier, not a complete impact simulation.

PR #35 added `PlanApproval`, scoped to a plan digest, cluster and optional namespaces, with expiration, reason, approver allowlists, elevated approval and an optional separation-of-duties policy. An approval expires (maximum seven days). This is a model and authorization validator; it is not a trusted identity provider or signed approval workflow.

**Important integration boundary:** the remediation digest binds reviewed policy content fingerprints, live identities and resource versions. The exact-step executor rechecks those values and uses Kubernetes write preconditions. It must not be treated as authorization to apply arbitrary manifests. Rebuild and re-authorize stale plans.

### Durable governed reconciliation

The explicit `reconcile -apply` path now commits the applied baseline only after independent live verification. For a previously reviewed and signed plan:

```bash
diamondkube reconcile -context my-cluster -file diamondkube.yaml \
  -intent intent.yaml -mode approval-required -apply \
  -approval approval.yaml -trusted-key approval.pub
```

The lifecycle is deliberately ordered:

1. Reject an unsatisfied compiled intent or an applied record belonging to another cluster.
2. Reserve an exclusive `diamondkube.yaml.reconcile-pending` marker and preserve the previous record in the revision store.
3. Execute exact authorized mutations under the protected mutation Lease.
4. Re-read live policy state and append evidence using the stable Kubernetes cluster UID.
5. Independently re-read and capture the verified record, append a new immutable revision if necessary, and atomically replace the saved setup.
6. Append provenance referencing the committed revision and evidence; only then remove the pending marker.

Evidence and provenance are persisted by default in `diamondkube-evidence/` and `diamondkube-provenance/` alongside the setup; use a separate directory per cluster. An unchanged, freshly verified no-op does not create another revision. Its evidence records a skipped mutation, not a successful write. Policy convergence does not mean behavioral proof: use `-prove` for additional live checks.

**Interrupted execution:** the pending marker remains if mutation or commit completion cannot be established. Reconciliation refuses to proceed rather than silently adopting live state on restart. Stop the previous writer and any competing writer; use `mutation-lock` and `mutation-journal` to inspect and resolve outstanding mutation evidence, then compare the saved record, revision history, evidence and provenance against the actual cluster. Archive the pending marker outside the setup directory only after an operator has established the correct baseline and reconciled the journal. Re-run a fresh observation and obtain a new approval for any remaining mutations. Do not remove the marker simply because a Lease has disappeared. Recovery is operator-mediated, not automatic rollback.

Existing observation chains created with a kubeconfig context name are not silently rewritten or mixed with UID-based chains. Preserve those old chains and select a new evidence directory when needed. The local marker is cooperative exclusion for the selected setup path; the Kubernetes Lease excludes cooperating cluster writers during mutations. This is not a distributed transaction, API-server fencing, or a guarantee against simultaneous independent changes or power loss.

### Durable remediation proposals and reviews

The local `diamondkube queue` lifecycle is an explicit staging area between planning and future worker execution. It stores a verified remediation plan with its normalized intent digest, stable Kubernetes cluster UID and proposal expiry (at most 24 hours). A queue is a local directory of immutable, sequenced, digest-linked events, not a Kubernetes resource or a distributed message broker.

1. Generate a fresh read-only reconciliation report in approval-required mode. Review the report and capability gaps; only use an executable explicit-approval plan with satisfied capabilities. Extract its `plan` and `compiled.intentDigest` fields from the JSON; the cluster UID is the UID of the target cluster's `kube-system` namespace.
2. Enqueue the plan, record the returned full ID, and have independent approvers sign the exact plan with the existing `govern -create-approval` workflow.
3. Review the proposal with explicitly configured trusted public keys and a distinct-approver quorum. Revalidation can increase but never lower the recorded quorum.
4. Regenerate the report from the same live cluster and intent. Recheck the new plan, cluster UID, intent digest, current trusted keys and quorum before any future live precheck. A changed plan, expired approval, revoked trust, cancellation or insufficient quorum fails closed.

```bash
diamondkube queue -dir ./remediation-queue -enqueue plan.json \
  -cluster "$CLUSTER_UID" -intent-digest "$INTENT_DIGEST" -ttl 1h
diamondkube queue -dir ./remediation-queue -review "$ID" \
  -approvals alice.json,bob.json -trusted-key alice.pub,bob.pub -quorum 2
diamondkube queue -dir ./remediation-queue -list
diamondkube queue -dir ./remediation-queue -check "$ID" -plan fresh-plan.json \
  -cluster "$CLUSTER_UID" -intent-digest "$INTENT_DIGEST" \
  -trusted-key alice.pub,bob.pub -quorum 2
diamondkube queue -dir ./remediation-queue -cancel "$ID" -reason "superseded by new intent"
```

A historical `reviewed` status is not authorization; `approval-expired` and `expired` are computed when listing. A valid fresh review may replace an expired approval set until the proposal expires, but cancellation is terminal. Duplicate cluster/plan pairs are rejected even after cancellation or expiry within the same queue; repeated proposals require a new queue or a different plan digest. An operator must not use a new queue to bypass review or recovery requirements.

The store bounds event count and size, refuses unexpected or broken chain files, and publishes complete events with an exclusive same-filesystem hard link. Use a private directory on a filesystem supporting hard links; ignore only unpublished staging files. The queue is not resistant to deletion/truncation or complete re-sealing by someone with filesystem write access and does not promise power-loss durability. Back it up and restrict write access. Approval signatures bind the exact plan and cluster, while the queue separately binds intent; this does not extend the signature schema to intent.

**Important:** these commands never contact Kubernetes, reserve execution, or apply policy. The offline eligibility result carries the observed queue head and is a distinct type from execution authorization. It is not live proof, authorization to write, or a claim that an independently supplied plan is fresh. The future worker must still validate the current compiled intent, trust and exception policy, obtain the existing mutation Lease, enforce exact approved payloads and live preconditions, and safely reconcile ambiguous outcomes. The deployed controller remains observe-only.

### First-class exceptions

PR #36 introduces a `SecurityException` file model with a workload, control, justification, owner, expiry, approval requirement and approver. Evaluation produces active, expiring-soon, overly-broad, unapproved, expired or invalid findings. Only usable records (active/expiring-soon) should qualify for a future governed exception workflow.

Example supported input shape (not a Kubernetes CRD or command to grant an exception):

```yaml
apiVersion: diamondkube.io/v1alpha1
kind: SecurityException
metadata:
  name: legacy-payments
spec:
  workload: payments/deployment/legacy-service
  control: non-root
  justification: Legacy dependency pending migration
  owner: payments-team
  expiresAt: "2027-03-01T00:00:00Z"
  approvalRequired: true
```

Without an approver, this example is not approved. The evaluator currently reports findings; it is not an automatic grant or revocation mechanism. Integration with authenticated approvals, actual policy generation, expiry reconciliation and a revocation/verification path remains to be built.

See [remediation.go](../internal/guard/remediation.go), [approval.go](../internal/guard/approval.go) and [security_exception.go](../internal/guard/security_exception.go).

## 7. Continuous reconciliation

PR #37 introduced a reusable `Controller` core. Instead of embedding policy decisions into each UI, watcher or scheduled job, it establishes a single order:

```mermaid
flowchart TD
    O["Observe: injected desired/applied/live inputs"] --> E["Evaluate: three-way report"]
    E --> P["Plan: risk-classified proposal"]
    P --> A["Authorize"]
    A --> G{"Execution mode, valid approval / eligibility, steps, and execute hook?"}
    G -- No --> R["Record cycle status"]
    G -- Yes --> X["Injected Execute hook"]
    X --> V["Optional Verify hook"]
    V --> R
    R --> W["Interval, coalesced trigger, or backoff"]
    W --> O
```

It defaults to observe, coalesces repeated triggers, backs off on errors and exposes status and a health signal. It never executes in observe/recommend mode or when authorization fails. PR #38 exposes the standalone read-only CLI described above.

The orchestration core is shared by the CLI and the deployed observe-only controller. Execution, verification and approval callbacks remain available at library level; the deployed controller does **not** wire execution hooks or accept autonomous remediation. Its durable state records bounded cycle history, not an approval queue or mutation journal.

### Deploy the observe-only controller

Use an image built from this release (prefer an immutable digest), a cluster with a provisionable PVC, and a validated intent. The generator does not contain credentials, access the cluster or apply anything.

```bash
diamondkube reconcile -intent intent.yaml -validate
diamondkube reconcile -manifest -image IMAGE_AT_DIGEST -every 5m \
  -leader-elect -watch > controller.yaml
kubectl create namespace diamondkube
kubectl -n diamondkube create secret generic diamondkube-reconciler-config \
  --from-file=intent.yaml=./intent.yaml
# If a saved setup exists, include --from-file=diamondkube.yaml=./diamondkube.yaml
# in the Secret creation above. Never copy an unresolved reconciliation marker
# as if the setup were a verified baseline.
kubectl apply -f controller.yaml
kubectl -n diamondkube rollout status deployment/diamondkube-reconciler
kubectl -n diamondkube port-forward deployment/diamondkube-reconciler 9464:9464
```

Inspect `http://127.0.0.1:9464/status`, `/metrics` and `/healthz`. The latter reflects reconciliation health, not enforcement or effective security. `/livez` indicates process availability, so a failed observation does not restart the pod. These endpoints are unauthenticated: no Service or Ingress is created, and network access to the pod should be restricted to trusted operators and monitoring.

- **Configuration:** the named Secret is mounted read-only at `/etc/diamondkube`, with required `intent.yaml` and optional `diamondkube.yaml` (the applied record). An intent-only deployment is supported. The intent is loaded on startup; restart the Deployment to adopt a changed intent. Use `-controller-config-secret NAME` to reference an existing named Secret. The saved record, if present, must belong to this cluster. Keep the baseline and intent under independent change control.
- **Persistence:** a dedicated 1 GiB ReadWriteOnce claim is generated by default; use `-controller-pvc NAME` for an existing claim. A compatible StorageClass/storage driver and writable volume ownership for UID/GID 65532 are required. Bounded state is replaced atomically; append-only evidence is stored separately on the same volume. A persistence error stops the loop instead of silently continuing. Evidence can grow over time: monitor capacity, back up and retain it under your own policy.
- **Identity and permissions:** `-in-cluster` requires the mounted service account; it never falls back to a kubeconfig. The ClusterRole grants read access to the workload, policy and discovery resources required for observation, not Secrets, node proxy, pod execution, port-forward or policy writes. Optional observations requiring these restricted resources or pod logs may be incomplete. No privilege escalation is granted. The optional Lease Role grants creation of Leases in the controller namespace (Kubernetes cannot scope create to a resource name), and get/update/delete only on the controller's named Lease; never deploy that Role in `kube-system`.
- **Leadership:** single-replica Recreate deployment prevents overlapping normal rollouts on the state claim. An optional 30-second Lease is renewed independently every 10 seconds, including during long cycles; loss cancels and stops the worker. This is cooperative ownership, not fencing against paused processes or external writers. Do not scale replicas or share the state claim between independent controllers.
- **Limitations:** the manifest is a deployable observe-only foundation, not a production availability or capacity guarantee. Live cluster installation depends on the chosen image, storage, installed APIs and security policies. No approvals, autonomous mutations, remote write API or fleet scheduler are deployed.

**Operational acceptance:** the isolated `controller` CI job installs Kyverno and loads the actual image into a disposable Kind cluster. [The smoke test](../demo/controller-smoke.sh) checks restricted Pod Security, absence of policy mutation privileges, real drift without remediation, Lease renewal, the first cycle after pod replacement, recovery from observation RBAC denial, process exit on a foreign Lease holder, and a read-only PVC mount. It then stops the writer and verifies the persisted evidence chain with the shipping CLI. The script requires the dedicated `kind-diamondkube-controller` context and deliberately injects faults; never run it against a production cluster. These checks do not establish network-partition tolerance, HA, cloud storage durability, or fencing.

See [controller.go](../internal/guard/controller.go), [controller_manifest.go](../internal/guard/controller_manifest.go) and [controller_leader.go](../internal/guard/controller_leader.go). The existing [watcher](watching.md) remains independently useful for checking and notifications.

## 8. Effective security assurance

A Kubernetes object may exist without being enforced. A provider may be ready but not observed enforcing a particular rule; an old proof may no longer be relevant.

PR #39 introduced an evaluator for supplied `ControlEvidence`:

| Level | Earned evidence |
|---|---|
| `unknown` | Control absent, provider known unready, failed live proof, or insufficient evidence. This is not protection. |
| `configured` | Policy present, provider readiness unknown. |
| `operational` | Policy configured and provider ready. |
| `observed` | Provider ready and enforcement behavior observed. |
| `verified` | A fresh independent proof blocked the disallowed action. |

The evaluator defaults to a 24-hour maximum proof age and reduces confidence when proof is stale; an explicitly allowed disallowed action overrides the evidence. Its input supplies the readiness, observation and proof data. It does not itself collect them, run active tests or prove effectiveness beyond the observed scope. The existing diamond's posture levels are separate; both views should complement each other.

See [effective.go](../internal/guard/effective.go) and [the existing security proof/report mechanisms](reports.md).

### Evidence bundles

PR #42 adds `EvidenceBundle` and `SealEvidence`. A bundle ties the supplied intent digest, reconciliation status, optional plan/approval digests, mutation outcome and journal reference, exception evaluations, and assurance tier to a cluster identifier and timestamp. It can optionally refer to a preceding bundle's digest. `Verify` validates the record's fields and recomputes its SHA-256 digest.

This is the shape of an audit trail, not a complete evidence service. The bundle seals the caller-supplied values; it does not independently fetch the referenced intent, approval or journal, prove that they belong together, validate continuity across a series of bundles, sign an operator's identity, or persist the chain. A hash can reveal changes relative to a trusted digest; it cannot prevent a party with write access from rebuilding an entire unanchored chain. Future integration must bind real cycle artifacts, verify references and chain ordering, and store or anchor the chain independently before claiming durable assurance.

See [evidence.go](../internal/guard/evidence.go).

## 9. Policy inheritance and fleet rollout

### Inheritance

PR #40 supports ordered composition of intent layers: organization, environment and cluster, for example. Omitted child controls inherit the parent value. Explicit weaker controls, looser exception policy or greater automation autonomy are rejected. The implementation rejects exclusions of explicitly required parent namespaces and widening an already bounded parent inclusion list; a child inclusion list may narrow the parent scope. The organization's mandatory coverage semantics should be made explicit before enforcing inheritance at the fleet level.

```mermaid
flowchart TD
    B["Organization baseline"] --> D["Development overlay"]
    B --> S["Staging overlay"]
    B --> P["Production overlay"]
    D --> C1["Compile against cluster A capabilities"]
    S --> C2["Compile against cluster B capabilities"]
    P --> C3["Compile against cluster C capabilities"]
```

The composition is a pure Go operation; a policy distribution/management service has not been installed.

### Coordinated rollout

PR #41 adds a pure progressive rollout evaluator. Given an intent digest and unique cluster targets with stages and status/verification evidence, it determines which targets are eligible next: development, staging, canary, production (skipping stages without targets). Later stages are held until all targets in prior represented stages report success and verification. Any failed target halts pending and ready targets. Already successful clusters are not automatically rolled back.

```mermaid
flowchart LR
    D["Dev"] -->|Succeeded and verified| S["Staging"]
    S -->|Succeeded and verified| C["Canary"]
    C -->|Succeeded and verified| P["Production"]
    D -. Failure .-> H["Halt remaining targets"]
    S -. Failure .-> H
    C -. Failure .-> H
    P -. Failure .-> H
```

The planner does not connect to clusters, dispatch jobs, authenticate target status, verify per-target plan material or perform a rollout. A fleet execution service must supply trustworthy revision-bound success/verification results, persist state and enforce gates before applying. See [intent_inherit.go](../internal/guard/intent_inherit.go) and [rollout.go](../internal/guard/rollout.go).

## 10. Remaining roadmap

We have implemented much of the domain model and the deterministic decision machinery. The priority is to connect and validate those components before adding more autonomous behavior. Phases are architectural workstreams, not release commitments.

| Workstream | Next deliverables | Definition of done |
|---|---|---|
| Safe end-to-end execution | Bind remediation to exact policy payloads, cluster identity and live preconditions; preserve capability gaps as blockers when required; integrate trusted approvals and a mutation-backed executor. | A stale, unauthorized, conflicting or incompletely observed plan cannot write; a reviewed plan can execute and be reverified with durable evidence. |
| Revision and governance integration | Version declarative intent, capability/compile output and actual applied state together; approval persistence; managed exception lifecycle with scoped grant, expiry, revocation and verification. | Each executed decision can be traced to exact approved artifacts, trusted actor and current exception state. |
| Persistent controller | Wire observe-first loop into optional runtime/CLI and watcher; durable cycle state, health/metrics, bounded queues, periodic resync, cancellation and error handling. | Restart and concurrency tests show no duplicate or unauthorized writes; optional deployment remains least-privilege and read-only by default. |
| Unified security intelligence | Extend existing attack-path and inventory capabilities into a relationship model spanning workloads, identities, permissions, network, images, vulnerabilities and evidence; add impact analysis. | Explain which controls affect a proposed change and which effects remain unknown; verify important predictions rather than treating simulation as proof. |
| Fleet and GitOps | Persist rollout and verification status, version per-cluster compilation, enforce inheritance semantics, design Git-owned versus directly managed resources, PR-based remediation, progressive rollouts. | A failed/unverified stage prevents later changes; no two writers compete over a managed resource; fleet review stays usable with offline clusters. |
| Continuous assurance and compliance | Feed existing discovery, readiness and tests into assurance evaluation; assemble bundles from real cycle artifacts, validate references and chain continuity; durable independently anchored storage, evidence freshness, historical control results and versioned control packs. | Every claimed assurance level links to evidence, scope, timestamp and limits; compliance support is not certification. |
| AI-assisted security | Structured evidence and proposals, safe local or optional remote LLM integration, read-only tools, untrusted-input handling. | `internal/assist/proposal.go` extracts and gates untrusted model output through `guard.EvaluateAIProposal()`, `BuildInvestigationBrief()` correlates graph/drift/assurance/exception evidence deterministically, and `diamondkube mcp` (`internal/mcp`) exposes 9 strictly read-only offline JSON-RPC tools with zero mutation access. |
| Production platform maturity | Validate EKS/GKE/AKS with access; long-running load and fault injection; provider upgrade matrix, bounded API use, RBAC, release provenance, backup/recovery and secure optional management plane. | Publish measured compatibility and failure-mode results, explicitly distinguish tested from untested environments. |

The [production guide](production.md) documents existing tests and untested managed-cloud, long-duration and larger-scale scenarios; the [managed-cloud validation runbook](cloud-validation.md) provides the step-by-step EKS/AKS/GKE, soak, and Sigstore release-provenance verification checklists. The [provider matrix](tools.md) lists actual integration coverage and missing features. Expanding providers is worthwhile when it strengthens the control plane; it should not displace safe execution and reliable evidence.

## 11. Architectural principles

- **Local-first:** keep the standalone CLI and wizard useful without a persistent controller, external service or AI.
- **Intent is not implementation:** compile against actual cluster capabilities and surface unsupported controls.
- **Deterministic decisions:** avoid policy generation or authorization by an untrusted model.
- **Observe before acting:** missing evidence, ownership conflicts and unsupported capabilities deserve explicit handling, not optimistic success.
- **One authoritative writer:** GitOps and direct writers must not fight; prefer proposals through the authoritative repository when it owns the resources.
- **Explicit authorization:** approval of an exact plan is distinct from possession of an API credential. Require independent confirmation for interrupted mutation recovery.
- **Recoverability before autonomy:** use the mutation boundary, immutable journal, validated saved revisions and explicit resolution; do not introduce automatic lock takeover or blind replay.
- **Evidence over claims:** distinguish configured, operational, observed and verified protection; report uncertainty and freshness.
- **Incremental delivery:** each new component should have a clear interface, failure behavior, tests, and a small reviewable change. Real-cluster integration and managed-cloud validation matter as much as pure unit tests.

The long-term goal is not to replace every Kubernetes security provider or turn the wizard into a mandatory centralized platform. It is to provide a trustworthy layer that can understand, coordinate, verify and continuously improve security using those tools. The next practical implementation focus is the safe, evidence-bound bridge between a remediation proposal and the existing protected mutation engine.
