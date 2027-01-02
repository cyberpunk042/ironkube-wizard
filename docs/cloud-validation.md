[DiamondKube](../README.md#guides) › Managed-cloud validation runbook

# Managed-cloud & production validation runbook

DiamondKube is tested automatically in CI on Kind clusters (including unit, cluster mutation/recovery, control-plane governed apply, and deployed observe-only controller smoke tests). **Managed cloud clusters (EKS, AKS, GKE), IPv6-only/dual-stack networks, combined CNI/mesh matrices, and multi-week production soak runs remain untested** until executed against real environments.

Use this checklist to validate a staging cluster safely (for example, a throwaway cluster provisioned from `deploy/cloud/`) before trusting DiamondKube with production policies.

## 1. Compatibility matrix (current honest status)

| Environment / Scenario | Status | Notes |
|---|---|---|
| Kind (single & 6-node HA + Kwok 2,000-app scale) | Tested in CI / documented in [production.md](production.md) | Includes mutation recovery, second lock, and `demo/controller-smoke.sh` |
| AWS EKS (VPC CNI, optional Calico/Cilium chaining, IRSA / Pod Identity) | **Untested** | Verify control-plane CIDR range and provider webhook coexistence |
| Azure AKS (Azure CNI, Azure Network Policy / Cilium, Workload Identity) | **Untested** | Verify managed system namespaces and network policy enforcement |
| Google GKE (Dataplane V1/V2, Autopilot / Standard, Workload Identity) | **Untested** | Verify Autopilot admission constraints and provider Kyverno discovery |
| Combined Cilium + Istio, IPv6 / dual-stack | **Untested** | Documented in [limits.md](limits.md) |
| Multi-week soak under real traffic and API-server throttling | **Untested** | Synthetic soak covered in `internal/guard/soak_test.go` |

## 2. Read-only validation sequence (zero cluster writes)

Run these steps first against any new staging cluster:

```bash
# 1. Confirm kubeconfig context and read-only fleet posture
diamondkube clusters -posture -compliance baseline -context <ctx>

# 2. Validate declarative SecurityIntent offline
diamondkube reconcile -intent intent.yaml -validate

# 3. Three-way reconcile + graph-backed impact simulation (read-only)
diamondkube reconcile -context <ctx> -intent intent.yaml -providers -compliance baseline -simulate

# 4. Generate least-privilege observe-only controller manifest
diamondkube reconcile -manifest \
  -image ghcr.io/cyberpunk042/diamondkube:<version>@sha256:<digest> \
  -leader-elect -watch > controller.yaml
```

Verify:
- `ClusterRole` contains only `get`, `list`, and `watch` (zero write verbs).
- Leader-election `Role` is namespace-scoped to the controller namespace only (never `kube-system/diamondkube-mutation`).
- Control-plane CIDR is explicitly documented if apps contact the Kubernetes API under default-deny.
- All capability gaps reported by `reconcile` are expected.

## 3. Continuous observe-only controller smoke checklist

Deploy with durable state and audit logging enabled:

- Confirm `/healthz` returns `200`, `/status` advances `cycle`, and `/metrics` exposes `diamondkube_reconcile_healthy 1`.
- Restart the controller pod and confirm `-state-file` resumes `cycle` without resetting history.
- Scale to 2 replicas with `-leader-elect` and confirm only one replica logs active cycles while the second stands by and takes over after termination.
- Verify the emitted JSONL audit log offline:

```bash
diamondkube govern -verify-audit-log /path/to/audit.jsonl
```

## 4. Governed remediation & recovery checklist (staging only)

Only after steps 2–3 pass:
1. Create a signed Ed25519 approval (`diamondkube govern -keygen` + `-create-approval`). For critical changes, require at least 2 distinct signers (`-quorum 2 -extra-approvals`).
2. Run `diamondkube reconcile -apply` with `-intent`, `-approval`, `-trusted-key`, and optional `-exceptions`, `-evidence-dir`, `-provenance-dir`.
3. Confirm `diamondkube govern -audit-report` validates both chains and produces the expected chronological timeline.
4. Confirm `diamondkube govern -evidence <dir> -retain-days 30` reports a read-only retention plan without deleting files.
5. Run step 6 real-connection and pod-admission tests to confirm provider enforcement matches configuration (especially on EKS VPC chaining, AKS network engine, and GKE Dataplane V2).
6. Record measured API latency, throttling events, memory/CPU usage, and Kubernetes/provider versions in a PR updating this matrix.

## 5. Release provenance verification

Official releases in [`.github/workflows/release.yml`](../.github/workflows/release.yml) sign `checksums.txt` and container images via keyless Sigstore `cosign` using GitHub Actions OIDC. Before deploying a release artifact:

```bash
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/cyberpunk042/diamondkube/.github/workflows/release.yml@refs/heads/main"
sha256sum -c checksums.txt
```
