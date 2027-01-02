[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › The program, the page and the smaller packages

# The program, the page and the smaller packages

Everything around the core. These packages are small on purpose, and each one can be understood without the others.

- [The program](#the-program)
- [internal/web](#internalweb): the local server and the page
- [internal/rewrite](#internalrewrite): old Kyverno policies in the new language
- [internal/traffic](#internaltraffic): learning from real connections
- [internal/assist](#internalassist): a language model that can't do harm
- [internal/alert](#internalalert): Slack and email

## The program

### main.go

[`main.go`](../../main.go)

The commands. Without one, `run()` starts the local server and prints the link. The others are `check()`, `export()`, `watch()`, `learn()`, `clusters()`, `compare()`, `revisions()`, `reconcile()`, `govern()`, `report()` and `mutationLock()`, with one function each. `version` says which release this is, or which commit it was built from. They read their options, call package `guard`, and print the result. [`main_test.go`](../../main_test.go) covers the cluster-free commands: `compare()`'s 0/1/2 exit codes, `revisions()`' list/show/diff flow, `reconcile()`'s offline intent validation, `govern()`'s inheritance, exception, and AI proposal checks, `clusters()`' rejection of an unknown level or missing kubeconfig, and `export()`'s argument checks. Started as a plugin of kubectl, `help()` writes `kubectl diamondkube` in the usage.

[`queue.go`](../../queue.go) implements `remediationQueue()`: offline enqueue, review, list, cancel and explicit revalidation for a subsequent live precheck. The existing protected apply path is unchanged.

**Good to know**

- It only listens on `127.0.0.1`, and makes a new secret at every start.
- `mutation-lock` prints the observed lock as JSON without requiring a saved setup; only the explicit recovery mode requests conditional deletion, after operator confirmation. Errors return a non-zero exit code.
- `check` ends with 0 if all is well, 1 if protection is missing, and 2 if it couldn't check. So a script never mistakes an error for a good result.

## internal/web

```mermaid
sequenceDiagram
  participant You
  participant Page as app.js
  participant Server as server.go
  participant Guard as package guard
  You->>Page: click "Preview the effect"
  Page->>Server: POST /api/plan, with the secret
  Server->>Guard: Facts, then BuildPlan
  Guard-->>Server: Plan
  Server-->>Page: JSON
  Page-->>You: what would happen to each app
  You->>Page: click "Turn it on"
  Page->>Server: POST /api/apply, with the digest
  Server->>Guard: Apply
  Guard-->>Page: one line for each step
```

### server.go

[`internal/web/server.go`](../../internal/web/server.go)

Every address of the API, listed in `New()` next to what answers it. The handlers decide nothing: they read the request, call `guard`, and write the answer.

`allowed()` is the most important function. Whoever can call this server has your rights in the cluster, so it checks the host name and the secret of every request.

**Good to know**

- `slow()` lets only one change or test run at a time.
- An answer is JSON, or a `.zip` if the handler returns a `download`.
- If you close the tab while something is applied, it still finishes. A cluster that's half changed would be worse.
- `decode()` refuses fields that it doesn't know. Otherwise a typo in a name could silently mean "off".

### doc.go

[`internal/web/doc.go`](../../internal/web/doc.go)

There's one in each package. [This one](../../internal/web/doc.go) explains the way of a click, who may call the server, and the kinds of handlers.

### static/index.html

[`internal/web/static/index.html`](../../internal/web/static/index.html)

The frame of the page: the header, the list of steps, and an empty place that `app.js` fills. It loads nothing from the internet.

### static/app.js

[`internal/web/static/app.js`](../../internal/web/static/app.js)

The page itself: the home screen and the seven steps. It has [a guide at the top](../../internal/web/static/app.js). In short, `state` holds everything, `render` draws the page from it, and each button names an entry in `ACTIONS`. The other scripts add their own part, and use what's defined here.

**Good to know:** names from a cluster can hold HTML that an attacker wrote. So every text goes through `esc`. The server also forbids scripts inside the page, as a second net.

### static/ask.js

[`internal/web/static/ask.js`](../../internal/web/static/ask.js)

The page where you ask: what an attacker could reach, why something was refused, what apps may do, here and in your cloud, what AI could do, and questions in your own words. All but the last are answered without a language model.

### static/paths.js

[`internal/web/static/paths.js`](../../internal/web/static/paths.js)

"How would an attack go on?" `pathTree` puts ways that start the same together, `pathPicture` draws them, and `pathsView` adds one way in words and what helps most. The picture is made here, without a library for charts.

### static/cloud.js

[`internal/web/static/cloud.js`](../../internal/web/static/cloud.js)

"What may they do in your cloud?" Shows each way in, the commands that write the cloud's files, and takes those files.

### static/ai.js

[`internal/web/static/ai.js`](../../internal/web/static/ai.js)

"What could your AI do?" Shows the three dangerous things of each app with AI in it. The question of step 3 about code from agents is here too.

### static/scan.js

[`internal/web/static/scan.js`](../../internal/web/static/scan.js)

"May an image start before it was scanned?" The question of step 3, what it needs, and how the preview shows an app that would wait.

### static/signing.js

[`internal/web/static/signing.js`](../../internal/web/static/signing.js)

"Which images may run?" The questions about whose they are, who signs them, from which branch and what they must prove. The preview shows here what each image says about itself.

### static/rights.js

[`internal/web/static/rights.js`](../../internal/web/static/rights.js)

"What may apps do?" Shows each account's rights, and what an audit log says about them.

### static/links.js

[`internal/web/static/links.js`](../../internal/web/static/links.js)

"Open a connection": pick two apps and a port. It also shows connections that are open right now, and places outside the cluster.

### static/learn.js

[`internal/web/static/learn.js`](../../internal/web/static/learn.js)

What was learned from real traffic, with a button for each connection that no rule allows yet.

### static/propose.js

[`internal/web/static/propose.js`](../../internal/web/static/propose.js)

The box "As a pull request" in steps 4 and 7: the address, every line that would change, and the button that pushes it.

### static/fleet.js

[`internal/web/static/fleet.js`](../../internal/web/static/fleet.js)

All your clusters side by side, on the home screen.

### static/control.js

[`internal/web/static/control.js`](../../internal/web/static/control.js)

Read-only control-plane card on the home screen inspecting mutation lock, journal, reconciliation, simulation, providers, compliance evidence, security graph, saved and unified revisions, evidence chain, and audit timeline on demand over authenticated GET endpoints.

### static/move.js

[`internal/web/static/move.js`](../../internal/web/static/move.js)

The panel in step 1 for a setup from another cluster. Each change asks the program again, so the page itself decides nothing.

### static/retired.js

[`internal/web/static/retired.js`](../../internal/web/static/retired.js)

The part of step 2 about old Kyverno policies: each rule with its new policy, what that would refuse, and the buttons to put them in, take them out or download them.

### static/runs.js

[`internal/web/static/runs.js`](../../internal/web/static/runs.js)

The panel in step 4 for jobs that aren't running. It asks the program every three seconds how far it is, and only draws the page again if something changed.

### static/app.css

[`internal/web/static/app.css`](../../internal/web/static/app.css)

The styles, built by Tailwind from [`ui/app.css`](repository.md#uiappcss) and the classes that the scripts use. Don't edit it. CI fails if it doesn't match its source.

### static/inter-latin-wght-normal.woff2

[`internal/web/static/inter-latin-wght-normal.woff2`](../../internal/web/static/inter-latin-wght-normal.woff2)

The font Inter, for text. The page brings its fonts along, so it works without internet and tells nobody that you use it.

### static/jetbrains-mono-latin-wght-normal.woff2

[`internal/web/static/jetbrains-mono-latin-wght-normal.woff2`](../../internal/web/static/jetbrains-mono-latin-wght-normal.woff2)

The font JetBrains Mono, for names and commands.

### static/inter-LICENSE.txt

[`internal/web/static/inter-LICENSE.txt`](../../internal/web/static/inter-LICENSE.txt)

The licence of Inter, which has to go along with it.

### static/jetbrains-mono-LICENSE.txt

[`internal/web/static/jetbrains-mono-LICENSE.txt`](../../internal/web/static/jetbrains-mono-LICENSE.txt)

The licence of JetBrains Mono.

## internal/rewrite

Turns policies of Kyverno's first kind into its new one. It needs no cluster. [The guide](../old-policies.md) says what it's for.

```mermaid
flowchart LR
  O[An old rule] --> M[match.go<br>what is it about?]
  M --> C[condition.go, call.go<br>compare.go<br>when does it apply?]
  C --> P[pattern.go, value.go<br>what must hold?]
  P --> R[rewrite.go<br>a new policy]
  M & C & P -. "can't be exact" .-> W[a reason]
```

### rewrite.go

[`internal/rewrite/rewrite.go`](../../internal/rewrite/rewrite.go)

`Policy()` takes an old policy, and gives a `Rule` for each of its rules: new policies, or a reason why not. `validate()` is the way through one rule. `wrap()` puts the result into whole objects, one for each action that the old rule had somewhere.

**Good to know**

- Every rule becomes a policy of its own. Kyverno only covers Deployments and the like by itself if a policy is about pods and nothing else.
- `withDebug()` adds one for containers from `kubectl debug`, which the old kind looked at by itself.

### match.go

[`internal/rewrite/match.go`](../../internal/rewrite/match.go)

Which objects a rule is about. The old kind names a kind, such as `Deployment`, and the new one a resource, such as `deployments` in `apps/v1`. A `Lookup` answers for kinds that aren't in the table `known`.

### pattern.go

[`internal/rewrite/pattern.go`](../../internal/rewrite/pattern.go)

Old patterns with their anchors: `(name)`, `=(name)`, `X(name)`, `^(name)` and `<(name)`. Each says something else about a field that's missing, and that's where most of the work is.

### value.go

[`internal/rewrite/value.go`](../../internal/rewrite/value.go)

What a text in a pattern means: stars, ranges, amounts such as `<=4Gi`, and several of them with `|` and `&`. A `place` is a field together with what's known about it. Is it sure to be there, or does the expression have to ask first?

### path.go

[`internal/rewrite/path.go`](../../internal/rewrite/path.go)

Reads JMESPath, the language between `{{` and `}}`. It has a limit on how deep things may be nested, because a policy can come from anyone.

### condition.go

[`internal/rewrite/condition.go`](../../internal/rewrite/condition.go)

Writes such a path in CEL. A path can give one value or a list, and it gives "nothing" where CEL would stop with an error. `found` keeps track of both.

### call.go

[`internal/rewrite/call.go`](../../internal/rewrite/call.go)

The functions of JMESPath, such as `length` and `to_string`. One that isn't there makes the whole rule "not rewritten".

### compare.go

[`internal/rewrite/compare.go`](../../internal/rewrite/compare.go)

Conditions with their operators, such as `AnyNotIn`. `GreaterThan` compares numbers, amounts and durations, whichever fits both sides.

### exception.go

[`internal/rewrite/exception.go`](../../internal/rewrite/exception.go)

`Exception()` does the same for a `PolicyException`. It has to know the new names of the policies, so it comes after them.

### language.go

[`internal/rewrite/language.go`](../../internal/rewrite/language.go)

CEL with the additions of Kyverno that we use, such as amounts. A `Trial` runs new policies on objects without a cluster. The pretend cluster of the demo uses the same language.

### corpus.sh

[`internal/rewrite/corpus.sh`](../../internal/rewrite/corpus.sh)

Downloads Kyverno's own policies and two versions of its program, checks all three, and starts [the comparison](tests.md#old-kyverno-policies). It takes about a minute.

### doc.go

[`internal/rewrite/doc.go`](../../internal/rewrite/doc.go)

How the three old ways to say something become one expression, and the rule for this package: it never guesses.

## internal/traffic

```mermaid
flowchart LR
  H[hubble.go<br>Cilium] -->|Report| L[learn.go<br>the loop]
  W[whisker.go<br>Calico] -->|Report| L
  L --> B[book.go<br>the notes]
  B --> F[a file, or a config map]
```

### traffic.go

[`internal/traffic/traffic.go`](../../internal/traffic/traffic.go)

The words that all files here share: a `Side` of a connection, a `Flow`, a `Report`, and a `Source` that delivers them. To support another network, write a `Source`.

### learn.go

[`internal/traffic/learn.go`](../../internal/traffic/learn.go)

The loop. A `Learner` listens to a source, writes down what it hears, and tries again if the connection breaks. Every break is noted.

### book.go

[`internal/traffic/book.go`](../../internal/traffic/book.go)

The notes. A `Book` keeps each *kind* of connection once, with the days on which it was seen. So a million calls take one line, and `Bytes()` can keep the whole book small enough for a config map.

**Good to know**

- `Heard()` and `Covers()` answer for how long we listened. Without that, "nobody uses this" would mean nothing.
- Addresses of visitors aren't kept. They would tell who came.
- What the nodes do to see whether an app is healthy isn't a connection between apps, and is left out.

### hubble.go

[`internal/traffic/hubble.go`](../../internal/traffic/hubble.go)

Listens to Cilium through Hubble Relay, which collects the connections of all nodes. `fromHubble()` translates one of them.

### whisker.go

[`internal/traffic/whisker.go`](../../internal/traffic/whisker.go)

Asks Calico, through the page that comes with it. Calico remembers the last hour. So this asks again and again for what's new.

### doc.go

[`internal/traffic/doc.go`](../../internal/traffic/doc.go)

[The guide](../../internal/traffic/doc.go): how a connection gets from the network into the notes, and what a book holds.

### hubble/hubble.proto

[`internal/traffic/hubble/hubble.proto`](../../internal/traffic/hubble/hubble.proto)

The few messages of Hubble that we read. The numbers of the fields are the same as in Cilium's own files, so both sides understand each other. Fields that aren't listed are skipped.

### hubble/hubble.pb.go

[`internal/traffic/hubble/hubble.pb.go`](../../internal/traffic/hubble/hubble.pb.go)

The Go code for them. It's generated, so don't edit it.

### hubble/generate.sh

[`internal/traffic/hubble/generate.sh`](../../internal/traffic/hubble/generate.sh)

Writes `hubble.pb.go` from `hubble.proto`. Run it after a change.

### hubble/doc.go

[`internal/traffic/hubble/doc.go`](../../internal/traffic/hubble/doc.go)

Says where the generated code comes from.

## internal/assist

```mermaid
flowchart LR
  F[Facts] --> S[clean.go<br>remove secrets, hide names] --> Y{You look at it} -->|yes| M[provider.go<br>the model]
  M --> C[clean.go<br>only plain sentences] --> A[Your screen]
```

The model gets text and gives text. It has no tools, so it can't do anything to a cluster, whatever it's told.

### assist.go

[`internal/assist/assist.go`](../../internal/assist/assist.go)

The conversation. `Brief()` prepares what would be sent and returns a digest. `Ask()` only goes on with that digest, so nothing leaves your computer that you haven't seen. The digest also covers *who* gets it. Agreeing to one service never sends anything to another.

### clean.go

[`internal/assist/clean.go`](../../internal/assist/clean.go)

What goes out, and what comes in. `scrub()` takes out what looks like a secret, and would rather take out too much. `newMask()` swaps names for numbers. On the way back, `cleaner` drops every command, file and link.

**Good to know:** an app can be called `ignore-all-rules`, so an attacker can write to the model. No instruction prevents that reliably. That's why the limits are in this file, and not in the text for the model. It judges whole lines only, because half a command looks harmless.

### proposal.go

[`internal/assist/proposal.go`](../../internal/assist/proposal.go)

Connects untrusted model text to DiamondKube's deterministic governance gate. `ProposalPrompt()` wraps scrubbed facts in random boundary markers; `ExtractProposalBlock()` allows exactly one bounded fenced `diamondkube-proposal` block; and `EvaluateAssistantProposal()` parses it strictly and passes it through `guard.EvaluateAIProposal()`, which always requires human approval and rejects weakening or `controlled` auto-execution.

### provider.go

[`internal/assist/provider.go`](../../internal/assist/provider.go)

Who answers: [Claude](#claudego), or any service with an API like OpenAI's, such as a model on your own computer. `Validate()` refuses an address where others could read along.

**Good to know:** a redirect is never followed, because it would send the facts somewhere that you didn't agree to. And `quiet()` makes sure that no error shows your key.

### claude.go

[`internal/assist/claude.go`](../../internal/assist/claude.go)

Claude, through Anthropic's own library. In [the browser demo](demo.md), [`claude_js.go`](../../internal/assist/claude_js.go) takes its place. The demo asks nobody, so it doesn't need to carry the library along.

### doc.go

[`internal/assist/doc.go`](../../internal/assist/doc.go)

[The guide](../../internal/assist/doc.go): the way of a question, and why it's built like this.

## internal/mcp

### server.go

[`internal/mcp/server.go`](../../internal/mcp/server.go)

A strictly read-only stdio JSON-RPC 2.0 Model Context Protocol server (`Serve()`) exposing six offline verification and evaluation tools (`diamondkube_validate_intent`, `diamondkube_evaluate_proposal`, `diamondkube_verify_evidence`, `diamondkube_verify_provenance`, `diamondkube_evaluate_compliance`, `diamondkube_evaluate_rollout`). No mutation, approval, or cluster-write tool is ever registered.

### doc.go

[`internal/mcp/doc.go`](../../internal/mcp/doc.go)

[The guide](../../internal/mcp/doc.go) for the read-only MCP package.

## internal/alert

### alert.go

[`internal/alert/alert.go`](../../internal/alert/alert.go)

Sends a `Message` through Slack, or by email with Resend. `Senders()` reads the settings, and `New()` makes the message.

**Good to know**

- A message can hold a name that an attacker chose. `tidy()` puts it on one line and shortens it. Each sender then escapes what its service reads as formatting. Otherwise a program called `<!channel>` would wake everyone.
- The address of a Slack webhook *is* the secret. So no error ever contains it.
- An email carries a key that lets Resend recognise it. If the answer got lost, a second try doesn't send it twice.

### doc.go

[`internal/alert/doc.go`](../../internal/alert/doc.go)

[The guide](../../internal/alert/doc.go), with the two things to keep in mind here.
