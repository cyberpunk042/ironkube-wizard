[DiamondKube](../README.md#guides) › Ready for production

# Ready for production

A test cluster can stop for a while. A real one loses nodes, gets upgrades and grows. This page says what your protection needs to survive that, and what we saw when we tried.

![The list on the home screen: what this cluster still needs before you rely on it](images/ready.png)

## The list

Under your diamond, **Ready for production?** looks at your cluster. It doesn't change the level, because a test cluster is fine without.

| Point | Why it matters |
|---|---|
| **Losing a node** | With one node, everything stops when it does |
| **Kyverno without a pause** | If Kyverno runs once and that copy crashes, then until it's back no app can start or move, or new ones start unchecked if you chose **Only report**. The list asks for at least two copies on different nodes that can't be stopped together, and shows the command for three |
| **Enough memory for Kyverno** | Kyverno's usual settings are meant for smaller clusters. See [a large cluster](#a-large-cluster) |
| **Protection on every node** | KubeArmor, Tetragon, Istio's ztunnel, Cilium and Calico only protect the node they run on. A node with a taint can be left out without a word |
| **Kubernetes at another address** | See below |

## When Kubernetes moves

Apps that use Kubernetes, such as operators, need a way to it once everything is closed. Ordinary network rules can only name an address. Some clouds change that address in an upgrade, and so does a new control plane node. Then those apps are cut off.

There are two ways to deal with that:

- **Name the range.** In the wizard's step 4, in the tab **Connections**, under **Where Kubernetes answers**, add the range that your provider uses for its control plane, such as `10.0.4.0/24`. Your apps can then reach all of it, but only on Kubernetes' own port. Ranges wider than a `/16` are refused.
- **Hear about it.** [The watcher and the check](watching.md) tell you when Kubernetes answers somewhere that your rules don't allow. Apply your setup again, and it's repaired.

With Cilium, you don't have to do anything. Its rules know Kubernetes by what it is.

## What we tried

A test with six nodes, three of them for the control plane, runs on every change to DiamondKube. Every connection is closed except those that apps need. While something goes wrong, apps keep calling each other, one app keeps trying to get in, and somebody keeps trying to start a privileged pod.

| What happens | What must hold |
|---|---|
| A control plane node joins at a new address | The check notices. After naming the range, every app reaches it |
| A node is drained and restarted, as in an upgrade | No dangerous pod gets in. Good ones still start |
| A node dies without a word | The same |
| Your setup changes, or you undo that | Closed namespaces stay closed the whole time. No connection that's allowed before and after is lost |
| Kyverno is restarted | The same as for a node |
| Kyverno crashes, and can't come back for a while | No dangerous pod gets in. Good ones have to wait too |
| Someone switches Kyverno off | The check says so at once. With [the second lock](#the-second-lock), no dangerous pod gets in |

**The last one used to be a real gap.** When Kyverno is scaled to zero or uninstalled, it takes away its own gate first, so that your cluster stays usable. From then on, any pod may start. In our test, 267 dangerous ones got in within 83 seconds. So there's now a second lock.

### The second lock

In step 3, answer "What if someone switches Kyverno off?" with **Kubernetes refuses too**. New setups start with that. DiamondKube then writes each rule twice: once for Kyverno, and once as a [ValidatingAdmissionPolicy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/), which the API server follows by itself. Nothing has to run for it.

| | Kyverno | Kubernetes itself |
|---|---|---|
| Unsafe pods, such as privileged ones | Refuses | Refuses |
| Containers added to a running pod | Refuses | Refuses |
| Images from places you don't know | Refuses | Refuses |
| Exceptions for tools, and yours from the wizard | Follows them | Follows the same ones |
| Kyverno's own `PolicyException` objects | Follows them, if you turned that on | Doesn't know them. A rule that has one when you turn the setup on is left to Kyverno |
| Unsafe Deployments, before they make a pod | Refuses | Lets them in, and refuses their pods |
| Unsigned images | Refuses | Can't check |
| Images that attackers know how to break into | Refuses | Can't check |
| Rules that only report | Reports | Isn't used |

A test on real clusters scales Kyverno to zero, waits until its gate is gone, and tries every attack. All are refused, and a good pod still starts. Step 6 tries both locks each time you use it.

- **It needs Kubernetes 1.30 or later.**
- **Kubernetes asks its own rules first.** So a pod is refused before Kyverno sees it, and Kyverno's reports don't mention it. The message names one rule at a time, even if the pod breaks several.
- **Whoever may change these policies can still switch them off.** That takes the right to change `validatingadmissionpolicies` or their bindings, which few people need. *What may apps do?* shows which apps have it.

And whether you use it or not:

- Limit who may change things in Kyverno's namespace. That's as powerful as cluster admin.
- Never upgrade it by removing it first. `helm upgrade` replaces the copies one by one, and that kept the gate shut.
- Turn on [Kubernetes' own check](diamond.md) for your namespaces too, with the label `pod-security.kubernetes.io/enforce`. That one doesn't need Kyverno either.

## A large cluster

Another test has 2,000 apps in 100 namespaces, with 6,000 pods. Kwok pretends to be the 200 nodes they run on, but Kubernetes and Kyverno are real. On four processor cores:

| What | Time |
|---|---|
| Open the home screen | 1 second |
| See who can reach what | 3 seconds |
| The preview, with rules for each app | 6 seconds |
| Close everything: 2,200 rules, with the 40 seconds that it watches your apps | 2 minutes |
| Check everything | 7 seconds |
| The watcher's quick look | 1 second |
| The memory it needs for a full check | 300 MB, of the 512 MB that it may use |
| Open it all again | 23 seconds |

Starting a pod took 5 milliseconds with all rules on, and 3 without.

**Kyverno needs more memory then.** Its chart gives the part that writes reports 128 MB. With 6,000 pods, that part needs a little more than that even when nothing happens, so it was stopped again and again. The list warns you from 1,500 pods on, and shows the command that allows it 512 MB. Kyverno's other parts stayed below 80 MB.

A setup of this size doesn't fit in a config map as text. DiamondKube packs it, in the cluster and in [the exported files](git.md).

## What we haven't tried

- **A managed cloud cluster,** such as EKS, GKE or AKS. Their control plane, network and upgrades differ from what we tested. See [a managed cloud cluster](#a-managed-cloud-cluster) for what DiamondKube does and doesn't touch there, and what to check first.
- **A cluster under real load for weeks.**
- **More than 6,000 pods.** The pretend nodes also don't enforce any rule, so the network itself wasn't measured at that size.

So try it on a copy of your cluster first, and begin with **Only report**. See the [managed-cloud validation runbook](cloud-validation.md) for step-by-step EKS, AKS, GKE, and release-provenance verification checklists.

## A managed cloud cluster

Nothing in DiamondKube needs root on a node or access to the control plane, and a managed cluster usually doesn't give either. What the code does there, read from it in December 2026:

- **It never writes to a node.** Nodes are only listed, to learn pod ranges and find the ones that lack protection. Cordon, drain and taint are never used. That matters because on EKS and GKE the worker nodes are yours to change, but the control plane isn't — and DiamondKube doesn't touch it anyway.
- **It finds Kyverno wherever it runs.** The wizard looks for Kyverno's admission controller by its labels, not by a namespace name, so a provider's own Kyverno (such as GKE's) is found too. Its policies are the same ones.
- **It checks its own permissions before anything changes.** Step 2 runs a self-subject access review for every kind of object it would write: Kyverno policies, network policies, image policies, test pods. On a locked-down cloud account, step 2 says what's missing instead of the wizard failing mid-way. What it can't do without: create pods (the tests in step 6), and the policy kinds above.
- **System namespaces stay as the provider left them.** `kube-system` and its friends are never covered by a policy, on any cluster. On EKS and GKE more of the cluster's own parts run there (the AWS Load Balancer Controller, GKE's own add-ons); they're skipped like the rest, and your apps' namespaces are what get closed.
- **The Kubernetes address is found, not assumed.** The wizard reads it from the `kubernetes` service and its endpoint slices, the same way on every cluster. On a managed cluster that address often belongs to the provider's network rather than a pod range, so **name the range** under "Where Kubernetes answers" (step 4) with the provider's control-plane range — EKS documents one per cluster, GKE has a `pod-ranges`/master range per cluster too. The watcher tells you when Kubernetes answers somewhere your rules don't allow.
- **Cloud credential paths aren't blocked.** EKS Pod Identity, GKE Workload Identity and AKS workload identity don't go through a network address your rules can name, so they keep working. That's noted in [the limits](limits.md), not fixed.

What genuinely differs, and why it's still untested:

- **The network layer.** Calico and Cilium on EKS/GKE/AKS often come from the provider, with their own chaining modes (AWS VPC chaining, GKE's Dataplane V1/eBPS, Azure's network policy engine). DiamondKube's rules are ordinary Kubernetes network policies, which those follow — but the enforcement path differs, so step 6's real-connection tests matter more there than anywhere.
- **Upgrades replace nodes under you.** The drain test above covers a node coming back; a managed upgrade also replaces the control plane's own address sometimes. Naming the Kubernetes range is the fix, and the check warns when it moves.
- **Admission webhooks the provider runs.** GKE and EKS run their own webhooks in the control plane. DiamondKube only adds Kyverno's, and never removes one it didn't make, so they coexist — but a provider webhook that refuses what Kyverno allows would show up as a confusing refusal in step 6.

If you try it: begin on a **copy** of your cluster, run step 2 first and read what it says about permissions, name the Kubernetes range before turning the network on, and keep "Only report" until step 6's tests pass on the real network.
