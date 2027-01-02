[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › Applying, testing and watching

# Applying, testing and watching

These files of `internal/guard` change the cluster, prove that the change works, and notice when it stops working.

```mermaid
flowchart LR
  P[Plan] -->|the digest you saw| A[apply.go<br>Apply]
  A -->|fails| B[Recover previous state]
  A -->|works| R[record.go<br>the saved setup]
  A --> T[…_proof.go, runtime.go<br>real attacks]
  R --> V[review.go<br>compare]
  V --> W[watch.go<br>every minute]
  W --> X[Slack, email, Prometheus]
```

## Turning it on

### apply.go

[`internal/guard/apply.go`](../../internal/guard/apply.go)

The only way in which policies get into a cluster. `Apply()` builds the plan again and compares its digest with the one that you saw. Then it goes step by step. If a policy change fails, `Restore()` attempts to put the previous policies back. Recovery errors are reported separately from the original error.

`Apply()`, `Restore()`, `RemoveAll()` and `PutBack()` share a local guard and a cluster-wide Lease. An overlapping call on the same `Cluster` returns `ErrBusy` before accessing the cluster; other participating clients compete for the same Lease. Apply holds both through policy rollback and image-list recovery; RemoveAll holds both through list cleanup. Internal restore does not reacquire them.

Both image lists (refused and scanned) are read live by admission policies. Apply captures each list's namespace, name, UID and resource version (or confirmed absence) during its own planning read. The write rejects a change, disappearance, replacement or concurrent creation rather than overwriting newer evidence. A rejected write asks for a fresh preview; the API server checks the version again on update. The baseline is internal and does not change the plan digest. Apply remembers their previous managed data and attempts to restore each on every failure after its write, including failures before policy changes begin. Recovery runs in reverse write order, with an independent 20-second deadline per list, even if another recovery fails. Each restores only the exact version Apply wrote; concurrent watcher changes are left alone. A newly created list or an unconfirmed write is retained and reported instead of being deleted. Recovery does not put scheduling gates back on pods already released. Manual Undo of list contents and process-crash recovery remain outside this path.

The hard part is the time in between. Rules arrive one by one, and each works at once. Replace them carelessly, and apps lose connections for some seconds, or a closed namespace is open for a moment. `passageFor()` plans the way from the old rules to the new ones:

- Where something opens or closes, a temporary rule allows everything while the others are exchanged.
- Where a namespace stays closed, it's never opened. The old rules leave last, so what's allowed before and after stays connected.

**Good to know**

- `put()` makes a policy *exactly* what we want, and removes what others added to it. One extra condition can switch off a policy, without touching any field of ours.
- Kyverno's "ready" mark can be left over from an earlier version. `notLoaded()` looks at what the cluster really sends to Kyverno.
- `tryPod()` asks the real cluster about a pod in a dry run. Every check runs, but nothing is stored or started. `Prove()` uses it for the attacks of step 6.
- A policy with one of our names but without our label isn't ours. Then `Apply()` stops before it changes anything.

### execute.go

[`internal/guard/execute.go`](../../internal/guard/execute.go)

Bridges `AuthorizeRemediation()`, `WithMutationOperation()`, mandatory live precondition checks (`Precheck` / `VerifyPlanPreconditions()` on non-empty plans), post-execution verification, `SealEvidence()`, and optional `ProvenanceDir` persistence into one fail-closed call (`ExecuteApprovedPlan()`). Independently verifies the plan digest from its current contents and snapshots steps before authorization, refuses unauthorized plans before acquiring a Lease, re-checks bound policy digests and live `UID`/`ResourceVersion` preconditions under the Lease before running `Apply`, forbids direct execution on GitOps-owned or review-only steps, never claims `operational` assurance without post-execution verification (`Verified`), records the active mutation's `JournalRef()` (`holder/leaseUID`), and always returns a sealed, tamper-evident `EvidenceBundle`. When `EvidenceDir` or `ProvenanceDir` is set, it validates and auto-chains before mutating and appends sealed records afterward.

### reconcile_commit.go

[`internal/guard/reconcile_commit.go`](../../internal/guard/reconcile_commit.go) composes the constrained executor with the applied-state record and immutable revision chain. A local exclusive pending marker survives an interrupted commit; only verified policy convergence, saved state and persisted evidence/provenance clear it. Recovery is operator-mediated.

### execute_steps.go

[`internal/guard/execute_steps.go`](../../internal/guard/execute_steps.go)

Provides the constrained, zero-callback executor (`ExecuteApprovedSteps()`) on top of `ExecuteApprovedPlan()`. Accepts no caller-supplied `Apply` function: pre-verifies `DesiredSHA256` on every `create`/`update` payload, captures an immutable before-state checkpoint, enforces `PermitsAction()`, `ours()`, absence of a GitOps owner, and API-server `UID`/`ResourceVersion` preconditions on every update and delete, and runs live post-execution verification with optional `Proofs`.

### mutation_lease.go

[`internal/guard/mutation_lease.go`](../../internal/guard/mutation_lease.go)

`WithMutation()` acquires the instance-local guard first and then the Lease, before any preparation or policy changes. The four public mutation operations acquire both automatically via `WithMutationOperation()`, which records their operation kind. `WithMutation()` uses the same journal with an unspecified operation kind. The web wizard uses the session methods so watcher pause, restoration, removal, learner shutdown and watcher finalization all take place within the same lock. The session expires when the callback finishes. An outcome journal failure after the callback is reported separately as `MutationJournalError` and prevents a release attempt. A failed release is reported separately as `MutationReleaseError`; a completed mutation keeps its result and is not rolled back merely because release failed.

- Every participating writer uses the fixed Lease `kube-system/diamondkube-mutation`, regardless of policy brand. The stable system namespace avoids creating or removing a lock namespace as part of a change.
- Before creating the Lease, `mutationLeasePermissions()` uses two SelfSubjectAccessReviews: namespace-scoped create and name-scoped delete. The protected lifecycle also checks journal permissions before acquisition. Step 2 shows the checks separately. Denial, an evaluation error or an unavailable review blocks acquisition without a Lease write. Authorization can change after the check, so release errors still need to be handled.
- `AcquireMutationLease()` creates the Lease atomically with a unique holder identity and acquisition time. It never updates or takes over an existing Lease, and sets no expiry or renewal period. Contention is `ErrBusy`; permission errors and uncertain acquisition are reported separately.
- `InspectMutationLease()` performs a read-only `Get` of the Lease and returns `MutationLeaseInfo` (existence, holder, acquisition time, age, UID, resource version, ownership label, terminating state, and whether expiry/renewal fields are set). It never modifies or deletes the Lease, and age alone never proves a holder stopped. A generic API 404 or an inconclusive read is an error, not evidence of absence. The wizard shows a separate status row, and the authenticated local API exposes GET /api/mutation-lock.
- `Release()` requests deletion with both UID and resource-version preconditions from the successful Create response. It has its own 20-second deadline, even if the operation was cancelled. It does not retry a failed deletion or delete a replacement. A successful deletion request can still leave an object terminating until Kubernetes finishes removing it.
- The identity used for mutations needs permission to create and delete coordination.k8s.io Leases in `kube-system`. This integration adds no RBAC grants. A namespace-scoped Role can limit deletion to the fixed resource name; Kubernetes RBAC cannot restrict create permissions by resource name. An operator who inspects a lock also needs get permission.

**Manual orphan recovery:** Use the read-only command to inspect a specific cluster:

```bash
diamondkube mutation-lock -context my-cluster
```

If the command fails, the lock state is unknown. JSON with `"exists":false` means the lock was absent at the instant of inspection, not that a later acquisition is guaranteed. If it exists, retain the reported holder, UID and resourceVersion; age alone is never evidence of abandonment.

1. Independently confirm that the previous writer, any rollback and all in-flight requests have terminated. Exclude other operators and automation while recovering. Inspect live policies, lists, temporary resources and the watcher's saved setup; reconcile against the intended state before unlocking. For journal evidence, an authorized administrator can list ConfigMaps in `kube-system` with label `diamondkube.io/mutation-journal=v1` and match the holder and Lease UID in their record JSON. An absent or incomplete journal is not a guarantee of a stopped writer.
2. Only after these checks, an authorized operator may request deletion of the exact inspected Lease:

   ```bash
   diamondkube mutation-lock -context my-cluster -recover \
     -holder 'INSPECTED_HOLDER' -uid 'INSPECTED_UID' \
     -resource-version 'INSPECTED_VERSION' -confirm-stopped
   ```

3. Inspect again. If the identity changed, authorization failed, deletion was unconfirmed or the object is terminating, stop and investigate; do not retry with a replacement's identity without repeating the checks.

`RecoverMutationLease()` obtains the local mutation guard, makes a fresh bounded GET, rejects foreign, expired-style, terminating, missing or changed locks, then sends a single Delete with both UID and resource-version preconditions. It does not restore any policies, auto-release on age, take ownership, or grant permissions. A successful deletion request does not prove the object has disappeared. The operator needs named get and delete rights; the browser intentionally has no recovery endpoint.

This is cooperative mutual exclusion, not Kubernetes-enforced fencing. External writers, old clients and the watcher can still change resources; automatic takeover and policy replay remain outside this command.

### mutation_journal.go

[`internal/guard/mutation_journal.go`](../../internal/guard/mutation_journal.go)

The journal stores lifecycle evidence as part of every protected mutation, before preparation and after finalization. It uses two immutable ConfigMaps in `kube-system` per Lease, with a deterministic name derived from a hash of the holder and Lease UID. The full identity, the initial Lease resource version, the schema version, the operation kind and the timestamp are inside each record. A result additionally references the exact intent ConfigMap UID. No raw errors, workload details, configuration choices or credentials are written.

- `beginMutationJournal()` verifies the confirmed Lease and creates the intent. No operation may treat a failed or unconfirmed Create as a journal receipt.
- `finishMutationJournal()` verifies the same Lease and original intent, then creates one immutable result. A completed result means the callback reported success, not that all protections are effective; an uncertain result means the callback did not report success. Result recording has its own short, detached deadline.
- `readMutationJournal()` can pair the records after the Lease is gone. An intent without a result means no confirmed outcome was recorded; it is not proof that a mutation ran or stopped. Invalid, foreign, mismatched and unknown records fail closed.
- Both records are create-only. Repeated requests, lost responses and conflicts never cause fallback updates or deletion. Immutability protects the data from in-place changes, not from an authorized administrator deleting and replacing objects.

**Lifecycle:** `mutationJournalPermissions()` reviews exact-name Lease get and namespace-scoped ConfigMap create and get before acquiring the lock. A missing or unconfirmed intent stops the callback; the exact Lease can be released because no callback ran. After a callback starts, its result must be recorded before requesting Lease deletion, including an uncertain result after a returned error or panic. If recording fails, the local guard is unlocked but no Lease release is attempted. The UI keeps a completed policy result and reports the journal failure separately. Watcher finalization failures result in uncertain evidence rather than a successful callback record.

**Permissions and retention:** Journal names depend on the acquired Lease UID; the writer needs namespace-scoped `create` and `get` for ConfigMaps in `kube-system`, but no list, patch, update or delete permission for journal records. No grants are installed. Two lifecycle objects and one policy checkpoint are kept per operation (or fewer if startup, policy preparation or finalization failed), plus an immutable resolution if the operator explicitly resolves it; no automatic retention or garbage collection runs; explicit guarded pruning is available. Administrators may use the explicit archive and prune workflow below according to their retention policy; unresolved and unconfirmed evidence is protected. The lifecycle journal and policy checkpoint do not authorize automated replay or bypass the manual orphan-recovery procedure.

### mutation_checkpoint.go

[`internal/guard/mutation_checkpoint.go`](../../internal/guard/mutation_checkpoint.go)

Before the first policy or image-list write, the protected policy operation persists a third immutable ConfigMap with a before-state checkpoint, linked to the original intent ConfigMap UID and exact Lease identity. It records the existing observed policies' API identities, UID, resource version, and SHA-256 fingerprint of spec, labels and annotations, plus the full sorted inventory fingerprint and count. Raw manifests, image-list payloads, annotations, status and Secret contents are not copied. Hashes are evidence for comparison, not a backup, confidentiality guarantee or proof of effective protection.

- Apply uses the existing planning-time policy snapshot and the image-list identities it will write. Restore and Remove use the existing pre-restore policy read. Remove also observes the branded image-list locations before its policy writes.
- PutBack explicitly reads its repair targets. A named API NotFound is recorded as absence; an ambiguous read stops the operation.
- `persistMutationCheckpoint()` rechecks the Lease and original intent before a single immutable Create. Denied, changed or unconfirmed responses stop the policy operation; there is no retry or adoption. Each mutation session permits one policy checkpoint attempt. Internal Apply rollback uses the original before-state rather than replacing it.
- `readMutationCheckpoint()` verifies the linked record and detailed inventory digest. A record larger than 768 KiB explicitly omits the detailed list while retaining the full digest and count; it never saves a truncated list that looks complete.
- The managed-policy observation reflects the existing `managed()` discovery and read scope, not an exhaustive cluster scan. Optional API availability and external writers are not fenced, and image-list versions may change after observation. Watcher preparation, learner shutdown and other auxiliary resources are not part of this policy checkpoint. A missing checkpoint is not proof that no auxiliary writes occurred.

This evidence can support a later read-only recovery comparison. It cannot reconstruct lost policy bodies or restore list data after a process crash; use a trusted saved setup or other authorized backup for that. No additional RBAC grants are needed beyond the journal's existing ConfigMap create/get permissions.

## Proving it

Each test has a *control*: the same thing without the forbidden part, which must work. A connection that fails could also mean that the app is down. Only the difference proves the rule.


### mutation_reconcile.go

[`internal/guard/mutation_reconcile.go`](../../internal/guard/mutation_reconcile.go)

Use the inspected holder and Lease UID to read the immutable journal and compare the checkpoint with observations of current state. It also works after the Lease has been released:

```bash
diamondkube mutation-lock -context my-cluster -reconcile \
  -holder 'INSPECTED_HOLDER' -uid 'INSPECTED_UID'
```

- `ReconcileMutation()` validates the intent, optional outcome and checkpoint before any policy reads. Missing or invalid evidence is an error, not an empty inventory. The returned JSON records the outcome as completed, uncertain or not-recorded, and the Lease observed at the end.
- Each retained policy identity is fetched by name, including policies that lost their management labels. Results distinguish observed-match, still-absent, appeared, missing, replaced, content-changed, version-changed, terminating and unconfirmed. Unknown APIs, denied reads, ambiguous NotFound and unexpected identity responses remain unconfirmed. No raw objects are returned.
- Managed-policy scope also compares the count and digest of the same observable inventory used by the checkpoint; additions to a retained inventory are newly-observed, not proof of creation by that mutation. Optional API discovery may skip types. A digest-only checkpoint can compare managed-inventory fingerprints but cannot identify individual removed resources; a digest-only repair scope has no recoverable target identities. The report explicitly identifies whether details were retained in each inventory.
- Image lists are compared by UID and resource version only. A version change does not establish a payload change.
- The command makes read-only GET, LIST and discovery calls with a bounded context, needs journal/Lease get access plus relevant policy get/list and image-list get access, and never requests a Lease deletion or modifies a resource. Reads are sequential, not transactionally consistent. A matching digest is not a guarantee of correct protection, a stopped writer, absence of auxiliary changes or permission to unlock. Follow manual orphan recovery independently.



### mutation_resolution.go

[`internal/guard/mutation_resolution.go`](../../internal/guard/mutation_resolution.go)

For an interrupted operation with a confirmed checkpoint, prefer explicit resolution over the legacy manual unlock. First follow the independent stopped-writer and reconciliation checks above. Review the JSON from `-reconcile`, including the exact Lease identity and `evidenceSHA256`. Once the intended live state has been verified manually:

```bash
diamondkube mutation-lock -context my-cluster -resolve \
  -holder 'INSPECTED_HOLDER' -uid 'INSPECTED_UID' \
  -resource-version 'INSPECTED_VERSION' \
  -evidence 'REVIEWED_EVIDENCE_SHA256' -confirm-stopped
```

- `ResolveMutation()` holds the local mutation guard and rereads reconciliation. It requires the exact non-expiring, non-terminating Lease from the intent and a matching fresh evidence digest. The digest includes the validated intent, outcome and checkpoint identities, the checkpoint JSON hash, and reported policy/list observations; it excludes Lease age and any later resolution record. Differences may be accepted only by the operator: this is not automatic rollback.
- Missing evidence, digest-only inventories, unconfirmed or terminating resources, changed evidence, and an existing resolution stop the explicit resolution path. Optional discovery can still omit types; a matching digest is not a cluster-wide safety proof.
- The immutable `-resolution` ConfigMap records the operator's stopped-and-reconciled attestation, evidence digest, journal identities, observed outcome, and timestamp. The record does not claim the human's identity or that deletion succeeded. Kubernetes audit logs, if configured, identify the API caller.
- Journal identities are rechecked before and after appending the resolution, then the Lease is rechecked and deleted once with UID and resource-version preconditions. An unconfirmed Create never permits deletion; a failed or unconfirmed Delete retains the attestation. No automatic retry or adoption of an existing resolution occurs. Reconcile and inspect again; manual recovery remains a separate fallback for older, incomplete or already-attested operations, with all original independent confirmation requirements.
- The command uses existing journal ConfigMap create/get and named Lease get/delete permissions plus reconciliation policy and list read access; it installs no grants and never writes policies or replays a mutation. The resolution remains discoverable via `-reconcile` after Lease deletion. Reconciliation and resolution are bounded sequential observations, not fencing against outside writers.



### mutation_retention.go

[`internal/guard/mutation_retention.go`](../../internal/guard/mutation_retention.go)

Historical evidence is retained indefinitely unless an operator explicitly archives and prunes one operation. No background collector runs. The default minimum age is 30 days; an operator may choose 1–3650 days, according to the cluster's retention policy.

```bash
# Read-only discovery and classification
diamondkube mutation-journal -context my-cluster -retain-days 30

# Export validated exact record JSON and server identities. Keep this file securely.
diamondkube mutation-journal -context my-cluster -archive \
  -holder 'HOLDER' -uid 'LEASE_UID' > mutation-archive.json

# After verifying the archive is safely stored and reviewing the inventory:
diamondkube mutation-journal -context my-cluster -prune \
  -holder 'HOLDER' -uid 'LEASE_UID' -retain-days 30 \
  -archive-file mutation-archive.json -confirm-archived
```

- `ListMutationJournal()` reads labeled ConfigMaps in `kube-system` (including unknown journal versions), groups deterministic names, validates links and reports completed, resolved, active, unresolved, incomplete or invalid states. Unknown names and slots are never cleanup candidates. A list is an observation, not a deletion authorization. The authenticated local API exposes this read-only via `GET /api/mutation-journal` (optional `retainDays`, 1–3650, default 30), with no HTTP archive, prune, or resolution routes.
- `ArchiveMutationJournal()` independently confirms the selected operation's exact named slots, matches them to the list, and exports validated raw journal JSON, name, UID, resource version and server creation timestamp. The archive SHA-256 covers these deterministic contents, not the current age or Lease. Unresolved but valid records may be archived; invalid or orphaned records without an intent require independent manual preservation. The archive contains operational metadata, not full manifests; treat it as sensitive.
- `PruneMutationJournal()` requires the saved archive file (digest verified against fresh live evidence), an explicit cluster/holder/UID, confirmation, the retention threshold, and absence of **any** mutation Lease. Only a completed outcome with a linked checkpoint, or an explicit resolution matching the recorded outcome and checkpoint, is eligible. All recorded event and server creation times must meet the age threshold; absent server timestamps, finalizers, owner references, invalid or incomplete evidence and unknown slots block cleanup. Completed means callback success, not proof of protection; a resolution is an operator attestation, not proof of deletion.
- The operator must grant journal ConfigMap list/get for inspection and archive; prune additionally needs delete permission for the selected journal ConfigMaps. No new grants are installed and no permission is added to normal mutation or watcher identities. The command uses named get access to the mutation Lease, never Lease write access.
- Prune checks absence of a Lease before each individual Delete, uses exact UID and resource-version preconditions and orphan propagation, and confirms named absence before continuing. Resolution/result/checkpoint are removed before intent. This is not transactional: a failure, terminating object, changed identity, new Lease or uncertain response stops immediately and may leave a partially pruned group protected by its remaining evidence. Do not blindly retry; inspect and preserve the saved archive and remaining records. Nothing is automatically replayed or removed in bulk.
- Archive digest validation proves the selected contents match, not backup availability or authenticity. Store the archive independently before confirming cleanup. The command does not create or modify policies, acquire a Lease, or recover an orphaned lock.


### network_proof.go

[`internal/guard/network_proof.go`](../../internal/guard/network_proof.go)

Real connections between short-lived pods and your apps. `attackNetwork()` tries to get in from another namespace, `attackApps()` also from a pod right next to the app, and `attackOut()` tries to get data out. `tryNewNamespace()` makes a namespace the way anyone would, and sees whether it starts closed.

**Good to know**

- `connects()` opens a connection and closes it again. It never sends anything, so no app has to handle nonsense.
- For the control, a rule lets our own pod in for a moment. `isGuest()` recognises it, and it goes away afterwards.
- `removeTests()` also cleans up what an interrupted run left behind.

### mesh_proof.go

[`internal/guard/mesh_proof.go`](../../internal/guard/mesh_proof.go)

The same for the rules of Istio and Linkerd: from outside the mesh, and from an app in the mesh without permission. `ProveConnections()` runs this after the network's tests, for the button on the page.

**Good to know:** Istio accepts a connection first and judges it afterwards. So "connected" doesn't mean allowed. `answers()` sends a word to a pod of ours, and only counts it if the word comes back.

### images_proof.go

[`internal/guard/images_proof.go`](../../internal/guard/images_proof.go)

Tries to start an unsigned image from *your* registry, because one from elsewhere would be refused for another reason. The trick: a signature is stored next to its image, as an image that nobody signed. `signatureOf()` finds it, so there's always something unsigned to try.

## Keeping it

### record.go

[`internal/guard/record.go`](../../internal/guard/record.go)

The saved setup: one YAML file with your answers, the policies as the cluster holds them, and an ID that belongs to one cluster. `ParseRecord()` accepts only the kinds of policies that DiamondKube writes, because the file comes from a repository that others can change.

**Good to know:** `Save()` never overwrites a file, except an earlier save for the same cluster.

### review.go

[`internal/guard/review.go`](../../internal/guard/review.go)

Compares the cluster with that file, and finds what's missing or weaker. This is behind `diamondkube check`, and the watcher runs it every minute.

`reviewPolicies()` looks for policies that are gone or changed. That isn't enough, so others look for ways *around* an intact policy: `reviewNetwork()` for a loose rule that somebody added next to ours, `reviewExceptions()` for exceptions in Kyverno, and `reviewTools()` for a tool that no longer runs. `reviewApps()` finds apps that nothing covers yet.

**Good to know**

- Each `Notice` has a level: broken, unsure, a warning, or a tip. "Unsure" is for what couldn't be checked. It's never dropped, because silence would look like protection.
- `PutBack()` restores the saved policies that are missing or changed, and touches nothing else.
- `same()` compares through JSON, because a file and a cluster write the same number differently.

### revision.go

[`internal/guard/revision.go`](../../internal/guard/revision.go)

Stores an append-only chain of immutable `Record` revisions alongside `diamondkube.yaml` (`diamondkube-revisions/`). `SaveRevision()` validates the record strictly, links each entry to its predecessor by SHA-256 digest, refuses to mix clusters or overwrite existing files, and writes atomically with owner-only permissions. `ListRevisions()` and `LoadRevision()` read through `os.Root`, refuse symlinks and unexpected files, and verify every digest, filename, and chain link. `DiffRevisions()` compares answers via `Compare()` and policy contents via `policyContentDigest()` fingerprints. `RestoreRevision()` verifies the chain and cluster UID, then restores the saved policies through `Restore()` and its protected mutation lifecycle.

### intent_revision.go

[`internal/guard/intent_revision.go`](../../internal/guard/intent_revision.go)

Extends revision tracking to the full control-plane lifecycle (`diamondkube-intent-revisions/`) by binding `SecurityIntent`, compiler capabilities/gaps, generated plan digest, quorum approval digests/actors, journal reference, evidence digest, and assurance level inside one hash-chained `ControlRevision`. Provides `SealControlRevision()`, `VerifyControlRevisionChain()`, `LoadControlRevisionChain()`, `AppendControlRevision()`, and `DiffControlRevisions()`, exposed offline via `diamondkube govern -intent-revisions`.

### export.go

[`internal/guard/export.go`](../../internal/guard/export.go)

Writes your setup as files for an infrastructure repository: the policies in folders, a script that installs the same versions of the tools, and a README for the colleague who finds it. `exportFiles()` always gives the same files for the same setup, so Git only shows real changes.

**Good to know**

- `compareExport()` notices files that someone edited since the last export. If there's one, nothing is written.
- It never contains a secret. `secretHelp()` explains what you have to add yourself.
- Which charts are installed is read from labels, and not from Helm's own records, which can hold passwords.

### zip.go

[`internal/guard/zip.go`](../../internal/guard/zip.go)

Packs the same files for a download. `ExportZip()` adds the lock file, so a folder that you unpacked counts as an earlier export: the next one updates it, and still notices your edits. Fixes that you didn't save are in there too. If you saved one, that file wins, because you may have changed it. `ZipFixes()` packs only the fixes, with a README that has the commands.

### propose.go

[`internal/guard/propose.go`](../../internal/guard/propose.go)

Puts a setup or fixes on a branch of someone's repository. `propose()` is the frame for both: it clones into a temporary folder, lets `ProposeSetup()`, `ProposeGitOpsRemediation()`, or `fixInFiles()` change the copy, and returns the difference with a digest. Only a second call with the same digest pushes. So what a person agreed to is what goes out.

**Good to know**

- It runs the `git` of this computer and holds no token. `cleanAddress()` refuses an address with a password in it, one without encryption, and one that would start a program.
- Links inside a repository are checked out as plain files, and all files are read and written through `os.Root`. A repository can't make it touch anything outside the copy.
- The name of the branch comes from the digest. The same change finds its earlier branch, and nothing is ever overwritten.
- `keepImages()` leaves an image alone if the file names another one than what runs, because the file may be ahead of the cluster.
- `requestLink()` takes the link that the server printed, but only if it leads to the same server.

### edit.go

[`internal/guard/edit.go`](../../internal/guard/edit.go)

Changes a YAML file that a person wrote. Reading YAML and writing it again would lose the layout, and a reviewer would see every line change. So `editManifest()` reads where each part *stands*, collects small changes to the text, and makes those.

**Good to know**

- Two styles need two ways: `put()` adds lines where the author uses indentation, and `inBraces()` adds to a line like `{runAsUser: 5}`.
- **It checks its own work.** `sameAsKubernetes()` gives the old object and the patch to Kubernetes' own code, and compares that with the new text. All other objects in the file must be the same as before. If anything differs, the answer is `errTooClever`, and the file stays as it was. So a mistake in here can cost a fix, but never write a wrong one.

## Watching it

### controller.go

[`internal/guard/controller.go`](../../internal/guard/controller.go)

Runs the optional persistent control loop (`Observe → Evaluate → Plan → Authorize → Execute → Verify → Record`) on top of `ReconcileThreeWay()`, `BuildRemediationPlan()`, and `AuthorizeRemediation()`. Defaults to `observe`-only, never executes in `observe` or `recommend` mode or when authorization fails, coalesces repeated `Trigger()` signals, backs off exponentially on consecutive errors, and exposes `Status()`, `Healthy()`, and Prometheus `Metrics()`.

### controller_manifest.go

[`internal/guard/controller_manifest.go`](../../internal/guard/controller_manifest.go)

Generates a hardened, least-privilege, read-only multi-document Kubernetes manifest (`Namespace`, `ServiceAccount`, read-only `ClusterRole` with `get`/`list` — plus `watch` when `EnableWatch` is set — `ClusterRoleBinding`, `Deployment`) for `diamondkube reconcile -every` via `RenderControllerManifest()`. When `EnableLeaderElection` is set, it adds a namespace-scoped `Role` and `RoleBinding` for `leases` (never granting cluster-wide Lease access or access to `kube-system/diamondkube-mutation`).

### controller_watch.go

[`internal/guard/controller_watch.go`](../../internal/guard/controller_watch.go)

Runs resilient, read-only Kubernetes policy watches (`WatchForTriggers()`) that coalesce `Added`, `Modified`, and `Deleted` events through a debouncer into `Controller.Trigger()`. Missing CRDs (`404`/NoMatch) and denied optional resources (`403`) are skipped gracefully via `OnSkip`; bookmarks are ignored and closed streams reconnect with bounded exponential backoff.

### controller_state.go

[`internal/guard/controller_state.go`](../../internal/guard/controller_state.go)

Persists bounded, digest-verified `ControllerState` (cycle count, latest status, and up to 50 recent cycles) across restarts via `Snapshot()`, `RestoreState()`, `SaveControllerState()`, and `LoadControllerState()`.

### controller_leader.go

[`internal/guard/controller_leader.go`](../../internal/guard/controller_leader.go)

Coordinates single-active observe-only reconciler replicas using a time-bounded `coordination.k8s.io/v1` `Lease` (`diamondkube-reconciler-leader`, separate from `diamondkube-mutation`). `TryAcquireOrRenew()` acquires absent/expired leases or renews owned ones; `Release()` checks exact `UID`/`ResourceVersion` preconditions.

### watch.go

[`internal/guard/watch.go`](../../internal/guard/watch.go)

The watcher itself, and mostly the question *when to say something*. `Run()` checks every minute, and does the slower full check every fifteen. `learn()` compares the result with its notes, and `deliver()` sends what's due.

**Good to know**

- One problem gives one message, however long it lasts, and one more when it's over. If it keeps coming back, you hear it at most three times.
- Before it wakes anyone, `check()` looks again after a moment. Something may just be in the middle of an update.
- `summarize()` writes a message every day, also when all is well. If it doesn't come, the watcher itself has stopped.
- Our own test attacks are kept apart, so that step 6 doesn't alarm your colleagues.
- Messages are noted before they're sent. `stuck()` only counts those that have waited for more than a minute.

### hear.go

[`internal/guard/hear.go`](../../internal/guard/hear.go)

Who can say that a connection was refused? `HearInside()` finds Hubble Relay for the watcher in the cluster. `HearOutside()` does the same for one on your computer, where Calico works too. The meshes don't report anything, so `ztunnelRefused()` and `linkerdRefused()` read the logs of their proxies.

**Good to know**

- `readZtunnel()` and `readLinkerd()` read lines that were written for people. A new version of a mesh could word them differently, and then we'd hear nothing. So CI has a stranger refused by the real thing each time.
- `lines()` never keeps a whole log. A mesh writes a line for each connection.
- After 5000 reports between two looks, the rest is dropped. They would only count up.

### denied.go

[`internal/guard/denied.go`](../../internal/guard/denied.go)

What to say about a refused connection. `phonebook()` finds the apps behind the addresses, `knocked()` counts, and `callers()` writes one message an hour at most. After ten places, an app isn't told place by place any more: it looks around.

### turned.go

[`internal/guard/turned.go`](../../internal/guard/turned.go)

What to say about pods that weren't allowed to start. `turnedAway()` takes them from [`refusal.go`](policies.md#refusalgo), which also answers "Why was it refused?" in the wizard.

**Good to know**

- What Kubernetes itself refuses leaves no trace but a number. `lockCounts()` reads that from the API server. With several servers, each counts for itself, and each answer comes from another one. So `since()` remembers them apart, by the moment that they started.
- An app that tries again and again raises the same number. So `counted()` only speaks up if no app is known to do that.

### history.go

[`internal/guard/history.go`](../../internal/guard/history.go)

How the diamond changed. Only changes are kept, one for each facet that moved, so years fit in a small file. `Remember()` runs when someone opens the home screen, and writes to the file next to the setup. `look()` does the same for the watcher, into its notes. `merge()` puts both together: two who saw the same change count as one.

**Good to know**

- A facet that couldn't be read hasn't changed. Otherwise one network hiccup would look like lost protection.
- The watcher and a person must come to the same level, or the history would jump up and down. `TestDiamond` compares them each time. Watching is left out, because the watcher can't judge itself.
- If a rule is missing, there's already a message. So `moved()` stays quiet then, and only the summary mentions the level.

### watcher.go

[`internal/guard/watcher.go`](../../internal/guard/watcher.go)

Puts the watcher into the cluster, updates it, and tells the page how it's doing. `InstallWatcher()` first asks the cluster whether your own rules would accept the pod. `PauseWatcher()` keeps it quiet while the wizard changes something, and gives it the new setup afterwards. Before an extended rollback starts, `renewWatcherPause()` refreshes an active or recently expired pause on a short bounded timeout so a slow apply followed by rollback does not outlast the initial 25-minute lease; if renewal fails, rollback still runs and reports the warning.

**Good to know**

- `watcherRef()` uses the image that was built from the same commit as your program. So both always judge the same way.
- A config map holds 1 MB. `pack()` compresses the setup of a very large cluster.
- `WatcherState()` tells a watcher that's just starting from one that doesn't work.

### watcher.yaml

[`internal/guard/watcher.yaml`](../../internal/guard/watcher.yaml)

The watcher's objects. Its rights are the interesting part: it may read what a check needs, but no secrets. It may only write its own notes and the list of refused images. A test compares this file with what the documentation promises.

### metrics.go

[`internal/guard/metrics.go`](../../internal/guard/metrics.go)

The watcher's numbers for Prometheus, such as how many protections are broken and when the last check worked. `ServeHTTP()` also answers Kubernetes when it asks whether the watcher is alive. `label()` escapes names from the cluster, so that none can fake another number.

### prometheus.go

[`internal/guard/prometheus.go`](../../internal/guard/prometheus.go)

Connects those numbers to the Prometheus and Grafana that you have. A Prometheus silently ignores rules without the right labels, so `pick()` reads which ones yours accepts. `alertRules()` writes the alerts. The most important one says that the watcher is silent.

**Good to know:** afterwards, `prometheus()` asks Prometheus whether it really has loaded the rules.

### alertmanager.go

[`internal/guard/alertmanager.go`](../../internal/guard/alertmanager.go)

Reads whether an alert would reach a person. Alertmanager's configuration is a tree of routes, and an alert can end at a receiver that does nothing. `heardBy()` follows the alert through the tree. What it can't read counts as "nobody".

### otel_export.go

[`internal/guard/otel_export.go`](../../internal/guard/otel_export.go)

Renders zero-dependency OpenTelemetry OTLP/JSON `resourceMetrics` payloads (`FormatOTLPMetrics()`) covering reconciliation cycle/health/convergence, policy conflicts, and security-graph summary counts, and posts them over HTTPS (loopback HTTP allowed for tests) via `OTLPExporter`. Wired into `diamondkube reconcile -every -otlp-endpoint`.

### remediation_queue.go

[`internal/guard/remediation_queue.go`](../../internal/guard/remediation_queue.go)

Persists the offline remediation queue as sequenced, digest-linked events. `EnqueueRemediation()` binds an exact plan, cluster UID, intent digest and lifetime; `ReviewQueuedRemediation()` requires externally trusted signed approvals and a non-decreasing quorum; `CancelQueuedRemediation()` records terminal cancellation. `CheckQueuedRemediation()` re-evaluates review eligibility against the independently regenerated plan and current external trust, not a cached authorization. One exclusive hard link publishes each fully written event; a losing concurrent writer must reload. This is neither a live mutation worker nor distributed fencing.
