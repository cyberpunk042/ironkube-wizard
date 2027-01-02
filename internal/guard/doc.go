// Package guard is DiamondKube's core. It reads a cluster, works out what would protect it, shows what
// that would do, turns it on, and checks that it stays on.
//
// # The way of a change
//
// Every change goes the same way, and each step only trusts what the step before it can prove:
//
//	Connect ──► Cluster          the connection. Its methods read and write the cluster
//	Cluster.Workloads ──► apps   each app as it's defined, not each pod
//	Cluster.Facts ──► Facts      everything else a plan needs: who talks to whom, which tools run
//	BuildPlan ──► Plan           the policies and their effect. It only computes, and never reads the cluster
//	Cluster.Apply ──► Record     builds the plan again, and stops if its Digest isn't the one you saw
//	Cluster.Review ──► Review    compares the cluster with a Record, now or months later
//
// Because [BuildPlan] only computes, the preview is exactly what is applied, and nearly every decision
// can be tested without a cluster. Because Apply builds the plan again, a cluster that changed in the
// meantime is noticed.
//
// # Words
//
//   - App, or [Workload]: a Deployment, StatefulSet, DaemonSet, Job, CronJob or lone pod.
//   - [Rule]: what an app must look like before it may start. Kyverno enforces it.
//   - [Guard]: what an app may not do while it runs. A keeper enforces it: KubeArmor or Tetragon.
//   - [Link]: a connection between two apps that a person opened. [Way]: a way in for visitors.
//   - Front: a known Ingress controller or gateway, whose pods visitors come through.
//   - Passage: the temporary rules that keep apps connected while others are replaced.
//   - [Facet]: one side of the [Diamond], with a level of its own. The lowest one is the cluster's level.
//   - [Proof]: a real attack that we tried, and what happened to it.
//   - [Record]: the saved setup, which is one YAML file: your answers and the policies.
//
// # Rules for this code
//
//   - Reading never changes anything, and nothing is applied that wasn't in the preview.
//   - Only touch what has our label. A name alone proves nothing, see ours.
//   - Unknown is never safe. What can't be read is reported as unknown, never as protected.
//   - A policy that exists isn't yet one that works. Ask the tool, or try the attack.
//   - Every exception, and everything that stays open, has a reason that a person can read.
//
// # Where things are
//
// Reading the cluster:
//
//   - cluster.go: Connect, apps, installed tools, and the checks of step 2
//   - network.go: [Facts], and who needs whom, read from settings, services and webhooks
//   - tools.go: well-known tools, and connections of theirs that no setting shows
//   - nirmata.go: the Nirmata Service Agent, recognised in step 2, never driven
//   - ways.go: gateways and Ingress controllers, and ways in for visitors
//   - learn.go: listens to the network for days, see package traffic
//   - reach.go: which app could reach what, and how dangerous each one is
//   - verdict.go, selector.go: yes, no or "can't know", and how Calico picks apps
//   - reach_calico.go, reach_cilium.go, reach_mesh.go: the rules that others add to Kubernetes' own
//   - paths.go: the easiest ways from outside to what an attacker wants
//   - rights.go: what each app may do in Kubernetes, compared with an audit log
//   - cloud.go, cloud_aws.go, cloud_other.go: from an app into your cloud account, and what it may do there
//   - ai.go: apps with AI in them, and what a stranger's text could make them do
//   - images.go, newer.go: where images come from, signatures, and newer versions
//   - proofs.go: who may sign, from which branch, and what an image must prove about itself
//   - verify.go, notary.go: check signatures and proofs, with the same libraries as Kyverno
//   - dial.go, forward.go: how to reach the cluster, and a service in it
//   - dial_js.go, forward_js.go, verify_js.go: what's different in the browser demo
//   - vuln.go, kev.go: what the scanner found, and which of it is really being used by attackers
//
// Working out the policies:
//
//   - intent.go, intent_compile.go, intent_inherit.go, reconcile_threeway.go, remediation.go, approval.go, approval_quorum.go, security_exception.go, exception_sign.go, proposal.go: versioned SecurityIntent model, inheritance, compilation, three-way reconciliation, remediation planning, approval gates, multi-approver quorum verification, managed SecurityExceptions, Ed25519-signed/revocable exceptions, and AI proposal gating
//   - plan.go: [Choices], BuildPlan and [Plan]
//   - rules.go: the rules for starting an app
//   - exceptions.go: what well-known tools need that the rules forbid
//   - refuse.go, refusal.go: refusing images with known holes, and explaining any refusal
//   - runtime.go, keeper.go, tetragon.go: the guards, and the two tools that keep them
//   - deny.go, names.go, perapp.go, connect.go: closing namespaces, then apps, and opening one connection
//   - calico.go, cilium.go: one rule for the whole cluster, and websites by name
//   - egress.go: websites by name through Istio, without Cilium
//   - system.go: closing the cluster's own namespaces
//   - mesh.go: Istio's rules about who is calling
//   - infra.go: databases, queues and tools, in the cluster and outside, and who uses them
//   - linkerd.go: the same for Linkerd
//   - linkerd_review.go: whether Linkerd's rules still work, and how strict they are
//   - fix.go: patches for apps that break a rule
//   - userns.go: whether an app may stay root inside its own pod only
//   - runs.go: a look inside jobs while they run, for better patches
//   - argo.go: living together with Argo CD
//
// Turning them on and trying them:
//
//   - remediation_queue.go: bounded, append-only offline remediation proposals and signed review lifecycle; revalidation for live precheck
//   - apply.go, execute.go, execute_steps.go, reconcile_commit.go: Apply, Restore, the passage, unsafe pods, approved-plan execution with sealed evidence, and the zero-callback exact-step executor and verified saved-baseline commit
//   - mutation_lease.go: the cluster-wide mutation Lease and protected mutation lifecycle
//   - mutation_journal.go: immutable mutation intent and outcome storage
//   - mutation_checkpoint.go: durable before-state policy fingerprints and list identities
//   - mutation_reconcile.go: read-only comparison of checkpoint evidence with live state
//   - mutation_resolution.go: immutable operator attestation before exact Lease recovery
//   - mutation_retention.go: historical journal inventory, archives and guarded pruning
//   - images_proof.go, network_proof.go, mesh_proof.go: real tries, each with a control
//
// Afterwards:
//
//   - record.go, revision.go, intent_revision.go, provenance.go, review.go: the saved setup, immutable revision chain, unified intent/compile/approval revision store, unified provenance store, and the check
//   - watch.go, watcher.go, controller.go, controller_state.go, controller_leader.go, controller_watch.go, controller_manifest.go: the check that never sleeps, putting it into the cluster, the continuous control loop, durable cycle state, reconciler leader election, event-driven watch triggers, and its hardened observe-only Deployment manifest
//   - hear.go, denied.go, turned.go: who reports refused connections, and what the watcher says about those and refused pods
//   - history.go: how the diamond changed over time
//   - metrics.go, prometheus.go, alertmanager.go, otel_export.go: its numbers, who hears about them, and zero-dependency OTLP/JSON metric export
//   - export.go, gitops_plan.go, gitops_flux.go: everything as files for Git, digest-linked GitOps remediation PR proposals, and native Flux/Kustomize manifest artifacts
//   - propose.go: the same, and the fixes, as a branch for a pull request
//   - edit.go: changes a person's own YAML file, and only the lines that it must
//   - zip.go: the same files, packed for a download
//
// The overview:
//
//   - diamond.go, effective.go, evidence.go, evidence_store.go, evidence_anchor.go, evidence_retention.go, audit_report.go, audit_sink.go, compliance.go, provider.go, impact.go, impact_sim.go, policy_conflicts.go, security_graph.go, investigate.go: the facets, how each one is judged, effective assurance tiers, tamper-evident evidence bundles, append-only evidence store, Ed25519 chain anchors, guarded evidence retention, chronological audit reports, hash-chained JSONL/HTTPS webhook audit sinks, compliance-as-code packs, provider registry, plan blast-radius impact analysis, graph-backed impact simulation, static policy conflict detection, unified security graph, and deterministic investigation briefs
//   - ready.go: what else a cluster needs in production
//   - nirmata.go: recognising the Nirmata agent, which opens fix pull requests
//   - fleet.go, fleet_posture.go, rollout.go, rollout_store.go, rollout_coordinator.go: several clusters next to each other, fleet-wide posture and compliance aggregation, progressive fleet rollout gates, persistent rollout state, and crash-safe rollout coordination
//   - gate.go: new images that wait until they were scanned
//   - lock.go: the same rules a second time, for when somebody switches Kyverno off
//   - legacy.go: Kyverno's old kind of policy, that newer versions don't run
//   - move.go: a setup from another cluster, and where two setups differ
//   - report.go, report_page.go: the report for auditors
//   - brief.go: the same facts in plain text, for package assist
package guard
