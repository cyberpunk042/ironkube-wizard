[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › The rest of the repository

# The rest of the repository

Everything that isn't Go code: the demo clusters, the browser tests, the build, and the documentation.

- [Demo clusters](#demo-clusters)
- [The folder ui](#the-folder-ui)
- [Releases](#releases)
- [Continuous integration](#continuous-integration)
- [Files at the top](#files-at-the-top)
- [The documentation](#the-documentation)

## Demo clusters

The folder `demo` makes clusters to try things on. CI uses the same files, so they always work. Don't use any of them for real: some are weak on purpose, and some have passwords that everyone can read.

### Apps to try it on

| File | What it is |
|---|---|
| [`shop.yaml`](../../demo/shop.yaml) | A small shop with deliberate weaknesses. Most tests use it |
| [`old-image.yaml`](../../demo/old-image.yaml) | An app that nobody updated since 2023. Its image has two holes that attackers use |

### Clusters

| File | What it is |
|---|---|
| [`cilium-kind.yaml`](../../demo/cilium-kind.yaml) | A kind cluster without a network, for `cilium.sh` |
| [`calico-kind.yaml`](../../demo/calico-kind.yaml) | The same for `calico.sh`, with the addresses that Calico expects |
| [`nodes-kind.yaml`](../../demo/nodes-kind.yaml) | Three nodes for Kubernetes and three for apps, to see what happens when some of them stop |
| [`nodes-calico-kind.yaml`](../../demo/nodes-calico-kind.yaml) | The same nodes without a network, for Calico |
| [`newest-kind.yaml`](../../demo/newest-kind.yaml) | Kubernetes 1.38, with its new way to add containers to a running pod switched on |
| [`audited-kind.yaml`](../../demo/audited-kind.yaml) | A cluster that writes an audit log and encrypts its secrets |

### Scripts

| File | What it does |
|---|---|
| [`cilium.sh`](../../demo/cilium.sh) | Installs Cilium with Hubble Relay |
| [`calico.sh`](../../demo/calico.sh) | Installs Calico with Goldmane and Whisker |
| [`linkerd.sh`](../../demo/linkerd.sh) | Installs Linkerd, and puts the shop into the mesh |
| [`old-policies.sh`](../../demo/old-policies.sh), [`old-policies.yaml`](../../demo/old-policies.yaml) | Installs Kyverno 1.19 with policies of the old kind, sees them block, upgrades to 1.20, and sees that nothing blocks any more |
| [`databases.sh`](../../demo/databases.sh) | Runs PostgreSQL, RabbitMQ and Kafka, each by its operator, and an ordinary Redis, with an app that uses each one. RabbitMQ's operator needs cert-manager, so that comes along |
| [`istio.sh`](../../demo/istio.sh) | Installs Istio in ambient or sidecar mode, and puts the shop into the mesh |
| [`doors.sh`](../../demo/doors.sh) | Installs what lets visitors in: Traefik, Envoy Gateway, Contour, Kong, or a gateway of Istio |
| [`tools.sh`](../../demo/tools.sh) | Installs cert-manager and Vault, and an app that uses both |
| [`agents.sh`](../../demo/agents.sh) | Installs Agent Sandbox, and gVisor on the node |
| [`argo.sh`](../../demo/argo.sh) | Installs Argo CD. It fetches the images one after the other first, because a registry that refuses once makes Kubernetes wait for long |
| [`audited.sh`](../../demo/audited.sh) | Makes the audit policy and the key for `audited-kind.yaml`. Run it first |
| [`sign.sh`](../../demo/sign.sh) | Fills a registry with images that are signed in every way we support, unsigned, or signed by a stranger, some with proof of how they were built. Makes the keys |
| [`node-tools.sh`](../../demo/node-tools.sh) | Downloads what the makers of tools like Longhorn publish. It installs nothing: a test reads the files |
| [`controller-smoke.sh`](../../demo/controller-smoke.sh) | Deploys the shipping observe-only controller on a disposable kind cluster, injects API, leadership and storage faults, and verifies persistent evidence and absence of policy writes |
| [`pretend.sh`](../../demo/pretend.sh) | Runs tests for real clusters against the pretend one of [the browser demo](demo.md) |
| [`size.sh`](../../demo/size.sh) | Adds 200 pretend nodes and 2,000 pretend apps. Kwok plays the nodes, and everything else is real |

## The folder ui

It builds the page's styles, tests the page, and makes the pictures. Nothing here ends up in the program, except for the styles and the fonts.

### Clicking through it

Each of these starts the real program and a real Chrome, and clicks like a person. After each step it asks the *cluster*, not only the page, what's true now.

| File | What it walks through |
|---|---|
| [`e2e.js`](../../ui/e2e.js) | All seven steps of the wizard |
| [`e2e-apps.js`](../../ui/e2e-apps.js) | "App by app": it finds a connection that no setting mentions, allows it, and tries to connect from everywhere |
| [`e2e-infra.js`](../../ui/e2e-infra.js) | "Your infrastructure": who uses each database, and one click that lets another app in |
| [`e2e-learn.js`](../../ui/e2e-learn.js) | Learns from real traffic, closes everything else, and hears what's refused after that |
| [`e2e-holes.js`](../../ui/e2e-holes.js) | From a known hole to a cluster that refuses it, with a newer image at the end |
| [`e2e-watch.js`](../../ui/e2e-watch.js) | Starts the watcher, deletes a rule and opens shells. A stand-in for Slack counts the messages |
| [`e2e-ask.js`](../../ui/e2e-ask.js) | The page where you ask, with a stand-in for a model that works for an attacker. The cluster must not change |
| [`e2e-demo.js`](../../ui/e2e-demo.js) | [The browser demo](demo.md), as a visitor would. It also makes sure that nothing leaves the page. Give it an address, and it tests the published one |

### Small checks

| File | What it does |
|---|---|
| [`actions.js`](../../ui/actions.js) | Every button has an action, and no name is used twice. A second one would silently win |
| [`links.js`](../../ui/links.js) | Every link and picture in the documentation leads somewhere, and every picture is used |

### Pictures

| File | What it does |
|---|---|
| [`diagrams.js`](../../ui/diagrams.js) | Draws the diagrams, each for light and for dark screens. The example shop uses it too |
| [`capture.js`](../../ui/capture.js) | Takes the screenshots of the walkthrough, by really doing what that page says |

### ui/app.css

[The source of the styles](../../ui/app.css): Tailwind, the two fonts, and a few classes of our own such as `panel` and `btn-main`.

### The build of the styles

| File | What it is |
|---|---|
| [`tailwind.config.js`](../../ui/tailwind.config.js) | Which files use styles, and our fonts and dark colours |
| [`package.json`](../../ui/package.json) | The commands for `npm`: `build`, `lint`, and one for each walk |
| [`package-lock.json`](../../ui/package-lock.json) | The exact versions, so that every build gives the same result |
| [`eslint.config.mjs`](../../eslint.config.mjs) | ESLint for the browser code: undefined names and unused code only, never style. The page's scripts share one global scope, so the names each file defines for the others are declared here. It lives at the root, and `npm run lint` runs from there, so its `files` patterns match the page, the demo and the tests in `ui/` |

## Testing on a managed cloud cluster

The folders in `deploy/cloud` make a small, throwaway EKS, GKE or AKS cluster for testing DiamondKube on a managed control plane — the one environment [production.md](../../docs/production.md#a-managed-cloud-cluster) still hasn't tried. Credentials come from the environment only, and `terraform destroy` removes everything.

| File | What it is |
|---|---|
| [`deploy/cloud/README.md`](../../deploy/cloud/README.md) | Which provider to pick, what each one sets up, what it costs while it runs, and the order to test in |
| [`deploy/cloud/eks/main.tf`](../../deploy/cloud/eks/main.tf) | EKS: a VPC with public subnets, three nodes, and the control-plane range to name in step 4 |
| [`deploy/cloud/gke/main.tf`](../../deploy/cloud/gke/main.tf) | GKE: a regional cluster, with the master and pod ranges to name in step 4 |
| [`deploy/cloud/aks/main.tf`](../../deploy/cloud/aks/main.tf) | AKS: a resource group, system-assigned identity only |
| [`deploy/cloud/eks/.terraform.lock.hcl`](../../deploy/cloud/eks/.terraform.lock.hcl) | The provider versions pinned by `terraform init` for EKS |
| [`deploy/cloud/gke/.terraform.lock.hcl`](../../deploy/cloud/gke/.terraform.lock.hcl) | The provider versions pinned by `terraform init` for GKE |
| [`deploy/cloud/aks/.terraform.lock.hcl`](../../deploy/cloud/aks/.terraform.lock.hcl) | The provider versions pinned by `terraform init` for AKS |

## Releases

[A workflow](../../.github/workflows/release.yml) makes them. [The page about the pipeline](pipelines.md#releasing-a-version) explains each step. Its scripts also work on your computer:

| File | What it does |
|---|---|
| [`build.sh`](../../release/build.sh) | Builds the program for six kinds of computers, and packs each one with its licenses. The same commit gives the same archives |
| [`licenses.sh`](../../release/licenses.sh) | Collects the licenses of every library in the program. It fails if one has none |
| [`packages.sh`](../../release/packages.sh) | Writes what Homebrew and Krew need: where each archive is, and its checksum |
| [`try-packages.sh`](../../release/try-packages.sh) | Installs a version with both, before it's published |
| [`try.sh`](../../release/try.sh) | Opens a built program on this computer, with a pretend cluster: the page, the report and the list of clusters |
| [`notes.sh`](../../release/notes.sh) | The text of a release, from the changelog |

The release also writes [`Formula/diamondkube.rb`](../../Formula/diamondkube.rb) for Homebrew and [`plugins/diamondkube.yaml`](../../plugins/diamondkube.yaml) for Krew. Both look for a folder with exactly that name in a repository, so they can't be anywhere else.

## Continuous integration

[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs on every push. Each job makes a cluster of its own with real tools, and throws it away. [The page about the pipeline](pipelines.md) explains every job, how the image is published, and what to do when a job fails.

[`.github/dependabot.yml`](../../.github/dependabot.yml) opens a weekly pull request when a pinned GitHub Action has a newer version. It is the only ecosystem it tracks: Go dependencies stay pinned, and `govulncheck` is what forces a bump.

## Files at the top

| File | What it is |
|---|---|
| [`Dockerfile`](../../Dockerfile) | The watcher's image: the program alone, without a shell or an operating system around it |
| [`.dockerignore`](../../.dockerignore) | Only the built program may go into the image |
| [`.gitleaks.toml`](../../.gitleaks.toml) | The test fixtures gitleaks may skip, each by its exact path. Never a whole folder |
| [`.golangci.yml`](../../.golangci.yml) | `golangci-lint` for CI: errcheck, staticcheck and unused, plus the best-effort closes that aren't errors |
| [`.gitignore`](../../.gitignore) | What stays out of Git: the built program, libraries and screenshots of tests |
| [`.gitattributes`](../../.gitattributes) | The same line endings on every system |
| [`go.mod`](../../go.mod) | The Go version, and the libraries that we use |
| [`go.sum`](../../go.sum) | Their checksums, so that nobody can swap one |
| [`LICENSE`](../../LICENSE) | Apache 2.0 |
| [`CHANGELOG.md`](../../CHANGELOG.md) | What's new in each version |
| [`SECURITY.md`](../../SECURITY.md) | How to report a security problem |
| [`README.md`](../../README.md) | The front page: what DiamondKube is, how to start, and all the guides |

## The documentation

### Guides

| File | For whom |
|---|---|
| [`install.md`](../install.md) | The downloads, how to check them, and updates |
| [`walkthrough.md`](../walkthrough.md) | Your first time: from an open cluster to zero trust, with screenshots |
| [`diamond.md`](../diamond.md) | What the eight facets and the levels mean |
| [`how-it-works.md`](../how-it-works.md) | What happens in your cluster when you apply |
| [`apps.md`](../apps.md) | Protecting apps while they run, exceptions, and fixes |
| [`network.md`](../network.md) | All levels of the network, visitors, websites and single connections |
| [`infrastructure.md`](../infrastructure.md) | Databases, queues and tools, in the cluster and outside |
| [`identity.md`](../identity.md) | Istio, and who is calling |
| [`signatures.md`](../signatures.md) | Signed images |
| [`vulnerabilities.md`](../vulnerabilities.md) | Known holes, and refusing those that attackers use |
| [`learning.md`](../learning.md) | Learning from real connections |
| [`ask.md`](../ask.md) | Questions, permissions, and the language model |
| [`git.md`](../git.md) | Exporting to an infrastructure repository, and Argo CD |
| [`watching.md`](../watching.md) | The watcher, Slack, email and Prometheus |
| [`production.md`](../production.md) | What to look at before you rely on it |
| [`cloud-validation.md`](../cloud-validation.md) | Step-by-step EKS, AKS, GKE, soak, and Sigstore release-provenance validation runbook (all cloud scenarios marked untested until run) |
| [`clusters.md`](../clusters.md) | Several clusters |
| [`reports.md`](../reports.md) | The report for auditors |
| [`tools.md`](../tools.md) | Which tools it knows, and which were tested |
| [`limits.md`](../limits.md) | What it can't do. Read this before you trust it |
| [`demo.md`](../demo.md) | The demo in your browser: what's real in it, and what isn't |
| [`plan.md`](../plan.md) | Why it was built this way, and what comes next |
| [`control-plane.md`](../control-plane.md) | Architecture and rationale for mutation, revision, intent, governance and fleet evolution; actual integration status and next steps |
| [`check-access.yaml`](../check-access.yaml) | An account that may only read, for running `diamondkube check` every night |

### For the code

| File | What it explains |
|---|---|
| [`code.md`](../code.md) | Where to start, and what happens when |
| [`development.md`](../development.md) | How to run the tests, and rebuild the styles and pictures |
| [`code/reading.md`](reading.md) | The files that read a cluster |
| [`code/policies.md`](policies.md) | The files that work out policies |
| [`code/applying.md`](applying.md) | The files that apply, test and watch |
| [`code/overview.md`](overview.md) | The files that judge a cluster |
| [`code/packages.md`](packages.md) | The program, the page and the smaller packages |
| [`code/cloud.md`](cloud.md) | The Terraform clusters, and the validation pass to run on them |
| [`code/demo.md`](demo.md) | The browser demo, and its pretend cluster |
| [`code/tests.md`](tests.md) | Every test |
| [`code/pipelines.md`](pipelines.md) | The pipeline, job by job |
| [`code/repository.md`](repository.md) | This page |

### Pictures of the guides

The diagrams come from `ui/diagrams.js`, one for light and one for dark screens:

| Diagram | It shows |
|---|---|
| [`overview-light.svg`](../images/overview-light.svg), [`overview-dark.svg`](../images/overview-dark.svg) | DiamondKube between you and the tools |
| [`layers-light.svg`](../images/layers-light.svg), [`layers-dark.svg`](../images/layers-dark.svg) | The six guards that an app passes |
| [`diamond-light.svg`](../images/diamond-light.svg), [`diamond-dark.svg`](../images/diamond-dark.svg) | The facets and the levels |
| [`apply-light.svg`](../images/apply-light.svg), [`apply-dark.svg`](../images/apply-dark.svg) | How a change is applied, and goes back if it fails |
| [`code-light.svg`](../images/code-light.svg), [`code-dark.svg`](../images/code-dark.svg) | From a click to a policy |
| [`connections-light.svg`](../images/connections-light.svg), [`connections-dark.svg`](../images/connections-dark.svg) | Opening a connection, visitors and websites |
| [`mesh-light.svg`](../images/mesh-light.svg), [`mesh-dark.svg`](../images/mesh-dark.svg) | Calls in and out of the mesh |
| [`egress-light.svg`](../images/egress-light.svg), [`egress-dark.svg`](../images/egress-dark.svg) | Websites by name through Istio |
| [`gitops-light.svg`](../images/gitops-light.svg), [`gitops-dark.svg`](../images/gitops-dark.svg) | From the export through Git to the cluster |
| [`learning-light.svg`](../images/learning-light.svg), [`learning-dark.svg`](../images/learning-dark.svg) | Learning from real connections |
| [`watching-light.svg`](../images/watching-light.svg), [`watching-dark.svg`](../images/watching-dark.svg) | The watcher, and who hears from it |

[`demo.png`](../images/demo.png) comes from [the browser demo](../demo.md). `e2e-demo.js` leaves a new one in `shots/demo-cover.png`. The upper part of `shots/demo-download.png` is [`download.png`](../images/download.png), and the panel in `shots/demo-8-move.png` is [`move.png`](../images/move.png). `shots/demo-retired.png` is [`old-policies.png`](../images/old-policies.png). [`ai.png`](../images/ai.png) and [`cloud.png`](../images/cloud.png) come from the pretend cluster too: `e2e-ask.js` leaves them in `shots/ask/02-ai.png` and `02-cloud.png`. The middle of `shots/demo-0-paths.png` is [`paths.png`](../images/paths.png). All other screenshots come from real clusters:

| Screenshot | It shows |
|---|---|
| [`01-home.png`](../images/01-home.png), [`11-home-after.png`](../images/11-home-after.png) | The home screen, before and after |
| [`signers.png`](../images/signers.png) | Who signs your images, and what they must prove |
| [`02-attacker-before.png`](../images/02-attacker-before.png), [`12-attacker-after.png`](../images/12-attacker-after.png) | What an attacker could reach, before and after |
| [`03-connect.png`](../images/03-connect.png), [`04-choose.png`](../images/04-choose.png), [`05-preview.png`](../images/05-preview.png), [`06-fixes.png`](../images/06-fixes.png), [`07-connections.png`](../images/07-connections.png), [`08-apply.png`](../images/08-apply.png), [`09-prove.png`](../images/09-prove.png), [`10-keep.png`](../images/10-keep.png) | The steps of the walkthrough, in order |
| [`history.png`](../images/history.png), [`learning.png`](../images/learning.png), [`propose.png`](../images/propose.png), [`ready.png`](../images/ready.png), [`report.png`](../images/report.png), [`clusters.png`](../images/clusters.png), [`vulnerabilities.png`](../images/vulnerabilities.png), [`watcher.png`](../images/watcher.png) | The pages that the other guides are about |
