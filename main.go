// Command diamondkube is an assistant for Kubernetes security. It runs on your computer.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // the watcher's image has no time zones of its own

	"github.com/cyberpunk042/diamondkube/internal/alert"
	"github.com/cyberpunk042/diamondkube/internal/guard"
	"github.com/cyberpunk042/diamondkube/internal/mcp"
	"github.com/cyberpunk042/diamondkube/internal/traffic"
	"github.com/cyberpunk042/diamondkube/internal/web"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const usage = `Usage:
  diamondkube          open the assistant, with your diamond and the wizard
  diamondkube mutation-lock  inspect, reconcile, resolve, or explicitly recover a mutation lock
  diamondkube mutation-journal  inspect, archive or explicitly prune historical mutation evidence
  diamondkube check    see whether the cluster is still protected the way you saved it
  diamondkube export   write your saved setup as files for an infrastructure repository
  diamondkube watch    keep checking, and tell you by Slack or email
  diamondkube learn    listen to which apps really connect to each other
  diamondkube clusters see all your clusters side by side, the weakest first
  diamondkube compare  see where two saved setups differ
  diamondkube revisions list, inspect or diff saved setup revisions
  diamondkube reconcile validate, reconcile, or run a read-only reconciliation loop with health/evidence
  diamondkube govern   evaluate inheritance, exceptions, proposals, rollouts, approvals, compliance or evidence offline
  diamondkube queue    record and inspect offline approval-bound remediation proposals
  diamondkube mcp      run the read-only stdio JSON-RPC MCP server for external AI agents
  diamondkube report   write a report for an auditor, with what the cluster really does
  diamondkube version  say which version this is

Add -h to any of them for its options.
`

// help is the usage, with the name that you started it by. As a plugin of kubectl, that's two words.
func help(started string) string {
	if !strings.HasPrefix(filepath.Base(started), "kubectl-") {
		return usage
	}
	return strings.ReplaceAll(usage, "\n  diamondkube", "\n  kubectl diamondkube")
}

// main picks the subcommand. Without one, it opens DiamondKube in your browser.
func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "mutation-journal" {
		if err := mutationJournal(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube mutation-journal:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 && args[0] == "mutation-lock" {
		if err := mutationLock(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube mutation-lock:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 && args[0] == "check" {
		os.Exit(check(args[1:]))
	}
	if len(args) > 0 && args[0] == "export" {
		if err := export(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube export:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 && args[0] == "watch" {
		if err := watch(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube watch:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 && args[0] == "learn" {
		if err := learn(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube learn:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 && args[0] == "clusters" {
		os.Exit(clusters(args[1:]))
	}
	if len(args) > 0 && args[0] == "compare" {
		os.Exit(compare(args[1:]))
	}
	if len(args) > 0 && args[0] == "revisions" {
		os.Exit(revisions(args[1:]))
	}
	if len(args) > 0 && args[0] == "reconcile" {
		os.Exit(reconcile(args[1:]))
	}
	if len(args) > 0 && args[0] == "govern" {
		os.Exit(govern(args[1:]))
	}
	if len(args) > 0 && args[0] == "queue" {
		os.Exit(remediationQueue(args[1:]))
	}
	if len(args) > 0 && args[0] == "mcp" {
		if len(args) > 1 {
			fmt.Fprintf(os.Stderr, "diamondkube mcp: unexpected %q\n", args[1])
			os.Exit(2)
		}
		if err := mcp.Serve(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube mcp:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 && args[0] == "report" {
		if err := report(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube report:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 && args[0] == "version" {
		fmt.Printf("DiamondKube %s (%s, %s/%s)\n", guard.Version(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return
	}
	if err := run(args); err != nil {
		fmt.Fprintln(os.Stderr, "diamondkube:", err)
		os.Exit(1)
	}
}

// options are the flags that every subcommand has.
type options struct{ kubeconfig, context, file string }

func (o *options) flags(f *flag.FlagSet) {
	f.StringVar(&o.kubeconfig, "kubeconfig", "", "kubeconfig file (default: the usual kubectl rules)")
	f.StringVar(&o.context, "context", "", "cluster context (default: the current one)")
	f.StringVar(&o.file, "file", "diamondkube.yaml", "the file with your saved setup")
}

// run serves DiamondKube on this computer until you stop it.
func run(args []string) error {
	var o options
	f := flag.NewFlagSet("diamondkube", flag.ExitOnError)
	o.flags(f)
	port := f.Int("port", 0, "local port (default: any free port)")
	f.Usage = func() { fmt.Fprint(f.Output(), help(os.Args[0])+"\nOptions:\n"); f.PrintDefaults() }
	_ = f.Parse(args) // exits on a mistake
	if f.NArg() > 0 {
		return fmt.Errorf("unknown command %q. The commands are check, export, watch, learn, clusters, compare, revisions, reconcile, govern, queue, mcp, report, mutation-lock, mutation-journal and version", f.Arg(0))
	}
	file, err := filepath.Abs(o.file)
	if err != nil {
		return err
	}
	c, err := guard.Connect(o.kubeconfig, o.context)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		return err
	}
	token, host := rand.Text(), l.Addr().String()
	fmt.Printf("Cluster: %s\nOpen:    http://%s/#%s\n\nThis link gives access to your cluster. Don't share it. Press Ctrl+C to stop.\n", c.Context, host, token)
	// No ReadTimeout or WriteTimeout: apply streams for up to 20 minutes and ask
	// for up to 10, and a write deadline would cut a long answer off mid-stream.
	// IdleTimeout only closes connections nobody is using.
	srv := &http.Server{Handler: web.New(c, o.kubeconfig, token, host, file), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, stop, srv, l)
}

// serve answers until ctx ends. Then it lets a change that is running finish, because half of the rules is worse than
// a short wait. Pressing Ctrl+C again stops at once.
func serve(ctx context.Context, again func(), srv *http.Server, l net.Listener) error {
	ended := make(chan error, 1)
	go func() { ended <- srv.Serve(l) }()
	select {
	case err := <-ended:
		return err
	case <-ctx.Done():
	}
	again() // from now on, Ctrl+C works as usual
	// Turning rules on may take 20 minutes, see internal/web/server.go.
	shutdown, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	slow := time.AfterFunc(time.Second, func() {
		fmt.Println("Finishing what's running. Press Ctrl+C again to stop at once, which can leave it half done.")
	})
	defer slow.Stop()
	return srv.Shutdown(shutdown) // Serve returns right away, so this is what waits
}

// export writes the saved setup to a folder, and says what it did to each file.
func export(args []string) error {
	var o options
	f := flag.NewFlagSet("diamondkube export", flag.ExitOnError)
	o.flags(f)
	dry := f.Bool("dry-run", false, "only show what would change")
	repository := f.String("propose", "", "put it in this `repository` instead, on a branch of its own. FOLDER is a folder in there")
	f.Usage = func() {
		fmt.Fprint(f.Output(), "Usage:\n  diamondkube export [options] FOLDER\n\nOptions:\n")
		f.PrintDefaults()
	}
	_ = f.Parse(args)
	if f.NArg() != 1 {
		return errors.New("name one folder, after the options. For example: diamondkube export infra")
	}
	dir := f.Arg(0)
	r, err := guard.LoadRecord(o.file)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("there is no %s here. Run the wizard and save your setup in the last step, or name the file with -file", o.file)
	}
	if err != nil {
		return err
	}
	c, err := guard.Connect(o.kubeconfig, o.context)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if *repository != "" {
		return proposeExport(ctx, c, r, *repository, dir, filepath.Join(filepath.Dir(o.file), web.FixesFolder), !*dry)
	}
	files, err := c.Export(ctx, r, dir, filepath.Join(filepath.Dir(o.file), web.FixesFolder), !*dry)
	if err != nil {
		return err // don't print files that may not have been written
	}
	same := 0
	for _, x := range files {
		if x.State == guard.FileSame {
			same++
			continue
		}
		fmt.Printf("%-8s %s\n", x.State, x.Path)
	}
	switch {
	case same == len(files):
		fmt.Println("Nothing changed.")
	case *dry:
		fmt.Println("\nNothing was written.")
	default:
		fmt.Printf("\nWritten to %s. Look at the changes, then commit them.\n", dir)
	}
	return nil
}

// proposeExport puts the setup on a branch of a repository, or only shows the difference.
func proposeExport(ctx context.Context, c *guard.Cluster, r *guard.Record, repository, folder, fixes string, push bool) error {
	p, err := c.ProposeSetup(ctx, r, repository, folder, fixes, nil, "")
	if err != nil {
		return err
	}
	if len(p.Files) == 0 {
		fmt.Println("Nothing changed.")
		return nil
	}
	if !push {
		fmt.Print(p.Diff, "\nNothing was pushed.\n")
		return nil
	}
	if p, err = c.ProposeSetup(ctx, r, repository, folder, fixes, nil, p.Digest); err != nil {
		return err
	}
	fmt.Printf("%s\n\nPushed to the branch %s.\n", strings.Join(p.Files, "\n"), p.Branch)
	if p.Link != "" {
		fmt.Println(map[bool]string{true: "The request is open: ", false: "Open the pull request here: "}[p.Opened] + p.Link)
	}
	return nil
}

// compare shows where two saved setups differ. It ends with 0 if they're the same, 1 if not, and 2 if it can't tell.
func compare(args []string) int {
	f := flag.NewFlagSet("diamondkube compare", flag.ExitOnError)
	asJSON := f.Bool("json", false, "write JSON")
	f.Usage = func() {
		fmt.Fprint(f.Output(), "Usage:\n  diamondkube compare [options] FILE FILE\n\nIt compares the answers of two saved setups, and needs no cluster.\n\nOptions:\n")
		f.PrintDefaults()
	}
	_ = f.Parse(args)
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "diamondkube compare:", err)
		return 2
	}
	if f.NArg() != 2 {
		return fail(errors.New("name two files, such as staging/diamondkube.yaml and production/diamondkube.yaml"))
	}
	a, err := guard.LoadRecord(f.Arg(0))
	if err != nil {
		return fail(err)
	}
	b, err := guard.LoadRecord(f.Arg(1))
	if err != nil {
		return fail(err)
	}
	l := guard.Compare(a, b)
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(l); err != nil {
			return fail(err)
		}
	} else {
		fmt.Print(guard.CompareText(f.Arg(0), f.Arg(1), l))
	}
	if len(l) > 0 {
		return 1
	}
	return 0
}

// revisions lists, inspects or diffs immutable revisions from the local revision store.
// Exit codes match compare: 0 when identical/ok, 1 when a diff exists, 2 on error.
func revisions(args []string) int {
	f := flag.NewFlagSet("diamondkube revisions", flag.ContinueOnError)
	file := f.String("file", "diamondkube.yaml", "the file with your saved setup (used to locate diamondkube-revisions)")
	dir := f.String("dir", "", "explicit revision store directory (default: diamondkube-revisions next to -file)")
	show := f.Int("show", 0, "show the full revision with this sequence number")
	diffSpec := f.String("diff", "", "compare two revisions as FROM:TO")
	asJSON := f.Bool("json", false, "write JSON")
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "diamondkube revisions:", err)
		return 2
	}
	if err := f.Parse(args); err != nil {
		return 2
	}
	if f.NArg() > 0 {
		return fail(fmt.Errorf("unexpected %q", f.Arg(0)))
	}
	if *show > 0 && *diffSpec != "" {
		return fail(errors.New("use either -show or -diff, not both"))
	}
	store := *dir
	if store == "" {
		store = guard.RevisionsNextTo(*file)
	}
	writeJSON := func(v any) int {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(v); err != nil {
			return fail(err)
		}
		return 0
	}
	if *show > 0 {
		rev, err := guard.LoadRevision(store, *show)
		if err != nil {
			return fail(err)
		}
		if *asJSON {
			return writeJSON(rev)
		}
		fmt.Printf("Revision %d (%s)\n  Cluster: %s\n  Digest:  %s\n  Parent:  %s\n  Note:    %s\n  Policies: %d\n",
			rev.Seq, rev.At.Format(time.RFC3339), rev.Cluster, rev.Digest, rev.ParentDigest, rev.Note, len(rev.Record.Policies))
		return 0
	}
	if *diffSpec != "" {
		fromRaw, toRaw, ok := strings.Cut(*diffSpec, ":")
		if !ok {
			return fail(fmt.Errorf("invalid -diff %q: use FROM:TO", *diffSpec))
		}
		fromSeq, err1 := strconv.Atoi(fromRaw)
		toSeq, err2 := strconv.Atoi(toRaw)
		if err1 != nil || err2 != nil || fromSeq < 1 || toSeq < 1 {
			return fail(fmt.Errorf("invalid -diff %q: sequence numbers must be positive integers", *diffSpec))
		}
		a, err := guard.LoadRevision(store, fromSeq)
		if err != nil {
			return fail(err)
		}
		b, err := guard.LoadRevision(store, toSeq)
		if err != nil {
			return fail(err)
		}
		diff, err := guard.DiffRevisions(a, b)
		if err != nil {
			return fail(err)
		}
		if *asJSON {
			if code := writeJSON(diff); code != 0 {
				return code
			}
		} else {
			fmt.Print(diff.Text())
		}
		if !diff.Empty() {
			return 1
		}
		return 0
	}
	list, err := guard.ListRevisions(store)
	if err != nil {
		return fail(err)
	}
	if *asJSON {
		if list == nil {
			list = []guard.RevisionSummary{}
		}
		return writeJSON(list)
	}
	if len(list) == 0 {
		fmt.Println("No revisions saved.")
		return 0
	}
	for _, s := range list {
		note := ""
		if s.Note != "" {
			note = "  " + s.Note
		}
		fmt.Printf("#%-4d %s  %s  (%d policies)%s\n", s.Seq, s.At.Format(time.RFC3339), s.Digest[:12], s.Policies, note)
	}
	return 0
}

// loadEd25519PublicKey reads a single base64-encoded Ed25519 public key from path.
func loadEd25519PublicKey(path string) ([]ed25519.PublicKey, error) {
	kb, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(kb)))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("trusted key file must contain a base64 Ed25519 public key")
	}
	return []ed25519.PublicKey{ed25519.PublicKey(raw)}, nil
}

// reconcile validates a SecurityIntent offline (-validate), runs read-only reconciliation
// and deterministic remediation planning against a cluster, or loops on -every with optional
// evidence-chain logging and a read-only health/status server. It never modifies the cluster.
// Exit codes: 0 converged/valid, 1 drift or conflict, 2 unknown or error.
func reconcile(args []string) int {
	var o options
	f := flag.NewFlagSet("diamondkube reconcile", flag.ContinueOnError)
	o.flags(f)
	intentPath := f.String("intent", "", "SecurityIntent YAML/JSON file for three-way reconciliation or offline validation")
	validateOnly := f.Bool("validate", false, "validate and normalize -intent offline without connecting to a cluster")
	mode := f.String("mode", "", "remediation mode: observe, recommend, approval-required or controlled (default: intent mode or observe)")
	every := f.Duration("every", 0, "optional observe-only loop interval, such as 5m (0 runs once)")
	stateFile := f.String("state-file", "", "optional durable ControllerState JSON file for -every")
	inCluster := f.Bool("in-cluster", false, "use only the pod service account configuration")
	leaderNamespace := f.String("leader-namespace", "", "namespace for the reconciler Lease (requires -leader-elect)")
	configSecret := f.String("controller-config-secret", "", "existing config Secret for -manifest")
	statePVC := f.String("controller-pvc", "", "existing state PVC for -manifest")
	leaderElect := f.Bool("leader-elect", false, "coordinate single-active replicas via a namespace Lease during -every")
	watchEvents := f.Bool("watch", false, "trigger -every reconciliation on Kubernetes policy watch events (coalesced)")
	evidenceDir := f.String("evidence-dir", "", "optional append-only diamondkube-evidence directory (requires -intent)")
	auditLog := f.String("audit-log", "", "optional append-only hash-chained JSONL audit log file for -every")
	auditWebhook := f.String("audit-webhook", "", "optional HTTPS audit webhook URL for -every (secret from DIAMONDKUBE_AUDIT_WEBHOOK_SECRET)")
	otlpEndpoint := f.String("otlp-endpoint", "", "optional HTTPS OTLP/JSON HTTP /v1/metrics endpoint for -every")
	healthListen := f.String("health-listen", "", "optional HTTP address for read-only /healthz and /status (requires -every)")
	showProviders := f.Bool("providers", false, "include standardized per-provider status in the output")
	complianceFlag := f.String("compliance", "", "optional CompliancePack YAML/JSON file (or 'baseline') to evaluate live")
	gitopsPR := f.Bool("gitops-pr", false, "emit a deterministic GitOps remediation PR proposal without writing to the cluster")
	manifest := f.Bool("manifest", false, "emit a hardened observe-only controller YAML manifest offline (requires -image)")
	image := f.String("image", "", "container image for -manifest (prefer a pinned digest)")
	brand := f.String("brand", "", "optional brand/namespace name for -manifest")
	applyApproved := f.Bool("apply", false, "execute exact approved steps and commit verified baseline (requires -intent, -approval, -trusted-key)")
	approvalFile := f.String("approval", "", "signed PlanApproval file for -apply")
	extraApprovals := f.String("extra-approvals", "", "optional comma-separated additional signed PlanApproval files for -apply quorum")
	quorum := f.Int("quorum", 0, "optional minimum distinct valid approvals required for -apply")
	exceptionsFlag := f.String("exceptions", "", "optional comma-separated SecurityException YAML/JSON files enforced during -apply")
	trustedKey := f.String("trusted-key", "", "base64 Ed25519 public key file(s) for -apply (comma-separated for quorum)")
	simulate := f.Bool("simulate", false, "include graph-backed policy impact simulation in reconcile output")
	provenanceDir := f.String("provenance-dir", "", "optional append-only diamondkube-provenance directory for -apply")
	prove := f.Bool("prove", false, "run live attack proofs during -apply post-execution verification")
	gitopsRepo := f.String("gitops-repo", "", "optional Git repository URL to preview or push a -gitops-pr proposal")
	gitopsDir := f.String("gitops-dir", ".", "subdirectory inside -gitops-repo")
	gitopsConfirm := f.String("gitops-confirm", "", "preview digest confirming push to -gitops-repo")
	fluxOut := f.String("flux-out", "", "optional local directory to write rendered policy YAML, kustomization.yaml and Flux Kustomization (requires -gitops-pr)")
	fluxSource := f.String("flux-source", "", "optional Flux sourceRef name (emits flux-kustomization.yaml with -flux-out or -gitops-repo)")
	fluxPath := f.String("flux-path", "", "optional repository path for Flux Kustomization (default: -gitops-dir/manifests)")
	asJSON := f.Bool("json", false, "write JSON")
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "diamondkube reconcile:", err)
		return 2
	}
	if err := f.Parse(args); err != nil {
		return 2
	}
	if f.NArg() > 0 {
		return fail(fmt.Errorf("unexpected %q", f.Arg(0)))
	}
	if *manifest {
		if *inCluster || *leaderNamespace != "" || *intentPath != "" || *stateFile != "" || *validateOnly || *healthListen != "" || *evidenceDir != "" || *showProviders || *complianceFlag != "" || *gitopsPR || *applyApproved {
			return fail(errors.New("-manifest cannot be combined with cluster reconciliation, -apply or -validate flags"))
		}
		doc, err := guard.RenderControllerManifest(guard.ControllerManifestConfig{
			Image:                *image,
			Interval:             *every,
			Brand:                *brand,
			EnableLeaderElection: *leaderElect,
			EnableWatch:          *watchEvents,
			ConfigSecret:         *configSecret,
			StatePVC:             *statePVC,
		})
		if err != nil {
			return fail(err)
		}
		fmt.Print(doc)
		return 0
	}
	if *image != "" || *brand != "" || *configSecret != "" || *statePVC != "" {
		return fail(errors.New("-image, -brand, -controller-config-secret and -controller-pvc require -manifest"))
	}
	if *inCluster && (o.kubeconfig != "" || o.context != "" || *validateOnly || *every <= 0) {
		return fail(errors.New("-in-cluster requires -every and cannot be combined with kubeconfig, context or validation"))
	}
	if *leaderNamespace != "" && (!*leaderElect || *leaderNamespace == "kube-system") {
		return fail(errors.New("-leader-namespace requires -leader-elect and must not be kube-system"))
	}
	if *applyApproved {
		if *intentPath == "" || *approvalFile == "" || *trustedKey == "" {
			return fail(errors.New("-apply requires -intent, -approval and -trusted-key"))
		}
		if *validateOnly || *every > 0 || *gitopsPR || *gitopsRepo != "" {
			return fail(errors.New("-apply cannot be combined with -validate, -every, -gitops-pr or -gitops-repo"))
		}
	} else if *approvalFile != "" || *extraApprovals != "" || *quorum > 0 || *exceptionsFlag != "" || *trustedKey != "" || *provenanceDir != "" || *prove {
		return fail(errors.New("-approval, -extra-approvals, -quorum, -exceptions, -trusted-key, -provenance-dir and -prove require -apply"))
	}
	if *quorum < 0 {
		return fail(errors.New("-quorum must be non-negative"))
	}
	if *gitopsRepo != "" && !*gitopsPR {
		return fail(errors.New("-gitops-repo requires -gitops-pr"))
	}
	if *gitopsConfirm != "" && *gitopsRepo == "" {
		return fail(errors.New("-gitops-confirm requires -gitops-repo"))
	}
	if *fluxOut != "" && !*gitopsPR {
		return fail(errors.New("-flux-out requires -gitops-pr"))
	}
	if (*fluxSource != "" || *fluxPath != "") && *fluxOut == "" && *gitopsRepo == "" {
		return fail(errors.New("-flux-source and -flux-path require -flux-out or -gitops-repo"))
	}
	if *every < 0 {
		return fail(errors.New("-every must be positive"))
	}
	if (*healthListen != "" || *stateFile != "" || *leaderElect || *watchEvents || *auditLog != "" || *auditWebhook != "" || *otlpEndpoint != "") && *every == 0 {
		return fail(errors.New("-health-listen, -state-file, -leader-elect, -watch, -audit-log, -audit-webhook and -otlp-endpoint require -every"))
	}
	if *auditWebhook != "" && *auditLog == "" {
		return fail(errors.New("-audit-webhook requires -audit-log so webhook events are durably chained locally first"))
	}
	if *evidenceDir != "" && *intentPath == "" {
		return fail(errors.New("-evidence-dir requires -intent"))
	}
	if *validateOnly && (*every > 0 || *healthListen != "" || *evidenceDir != "" || *showProviders || *complianceFlag != "" || *gitopsPR || *simulate) {
		return fail(errors.New("-validate cannot be combined with -every, -health-listen, -evidence-dir, -providers, -compliance, -gitops-pr or -simulate"))
	}
	writeJSON := func(v any) int {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(v); err != nil {
			return fail(err)
		}
		return 0
	}

	var intent *guard.SecurityIntent
	var intentDigest string
	if *intentPath != "" {
		b, err := os.ReadFile(*intentPath)
		if err != nil {
			return fail(err)
		}
		if intent, err = guard.ParseSecurityIntent(b); err != nil {
			return fail(err)
		}
		if intentDigest, err = intent.Digest(); err != nil {
			return fail(err)
		}
	}
	if *validateOnly {
		if intent == nil {
			return fail(errors.New("-validate requires -intent FILE"))
		}
		if *asJSON {
			return writeJSON(map[string]any{"digest": intentDigest, "intent": intent})
		}
		fmt.Printf("Valid %s %s (digest %s)\n", intent.Kind, intent.Metadata.Name, intentDigest[:12])
		return 0
	}

	if err := guard.CheckReconciliationPending(o.file); err != nil {
		return fail(err)
	}
	applied, err := guard.LoadRecord(o.file)
	if err != nil && (!errors.Is(err, os.ErrNotExist) || intent == nil) {
		return fail(err)
	}
	if errors.Is(err, os.ErrNotExist) {
		applied = nil
	}
	var c *guard.Cluster
	if *inCluster {
		c, err = guard.ConnectInCluster()
	} else {
		c, err = guard.Connect(o.kubeconfig, o.context)
	}
	if err != nil {
		return fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *every > 0 {
		if applied != nil {
			c.SetBrand(applied.Answers.Name)
		}
		if err := runReconcileLoop(ctx, c, o.file, intent, intentDigest, *every, *evidenceDir, *healthListen, *stateFile, *auditLog, *auditWebhook, *otlpEndpoint, *leaderElect, *watchEvents, *leaderNamespace); err != nil && !errors.Is(err, context.Canceled) {
			return fail(err)
		}
		return 0
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	clusterID, err := c.ClusterID(ctx)
	if err != nil {
		return fail(err)
	}
	if applied != nil {
		same, err := c.Is(ctx, applied)
		if err != nil {
			return fail(err)
		}
		if !same {
			return fail(errors.New("saved setup belongs to another cluster"))
		}
	}
	var (
		compiled *guard.CompiledIntent
		desired  *guard.Plan
		report   *guard.ThreeWayReport
		caps     guard.IntentCapabilities
	)
	planMode := *mode
	if intent != nil {
		if planMode == "" {
			planMode = intent.Spec.Remediation.Mode
		}
		ws, err := c.Workloads(ctx)
		if err != nil {
			return fail(err)
		}
		var base guard.Choices
		if applied != nil {
			base = applied.Answers
		}
		nsSet := map[string]bool{}
		for _, w := range ws {
			nsSet[w.Namespace] = true
		}
		namespaces := make([]string, 0, len(nsSet))
		for ns := range nsSet {
			namespaces = append(namespaces, ns)
		}
		slices.Sort(namespaces)
		var facts guard.Facts
		compiled, facts, err = c.CompileLiveIntent(ctx, intent, ws, namespaces, base)
		if err != nil {
			return fail(err)
		}
		caps = compiled.Capabilities
		desired, err = guard.BuildPlan(ws, compiled.Choices, facts)
		if err != nil {
			return fail(err)
		}
		observed, err := c.ObserveThreeWay(ctx, desired, applied)
		if err != nil {
			return fail(err)
		}
		report, err = guard.ReconcileThreeWay(desired, applied, observed)
		if err != nil {
			return fail(err)
		}
	} else {
		report, err = c.ReconcileRecord(ctx, applied)
		if err != nil {
			return fail(err)
		}
		if *showProviders {
			ws, err := c.Workloads(ctx)
			if err != nil {
				return fail(err)
			}
			facts, err := c.Facts(ctx, ws, applied.Answers)
			if err != nil {
				return fail(err)
			}
			caps = c.Capabilities(facts)
		}
	}
	plan, err := guard.BuildRemediationPlan(report, planMode)
	if err != nil {
		return fail(err)
	}
	if *applyApproved {
		if err := guard.RequireConvergableIntent(compiled); err != nil {
			return fail(err)
		}
		if planMode != guard.IntentRemediationApprovalRequired && planMode != guard.IntentRemediationControlled {
			return fail(fmt.Errorf("-apply requires -mode approval-required or controlled (got %q)", planMode))
		}
		var keys []ed25519.PublicKey
		for _, p := range strings.Split(*trustedKey, ",") {
			k, err := loadEd25519PublicKey(strings.TrimSpace(p))
			if err != nil {
				return fail(err)
			}
			keys = append(keys, k...)
		}
		appr, err := guard.LoadPlanApproval(*approvalFile)
		if err != nil {
			return fail(err)
		}
		var extras []*guard.PlanApproval
		if *extraApprovals != "" {
			for _, p := range strings.Split(*extraApprovals, ",") {
				ex, err := guard.LoadPlanApproval(strings.TrimSpace(p))
				if err != nil {
					return fail(err)
				}
				extras = append(extras, ex)
			}
		}
		var exList []*guard.SecurityException
		if *exceptionsFlag != "" {
			for _, p := range strings.Split(*exceptionsFlag, ",") {
				eb, err := os.ReadFile(strings.TrimSpace(p))
				if err != nil {
					return fail(err)
				}
				ex, err := guard.ParseSecurityException(eb)
				if err != nil {
					return fail(err)
				}
				exList = append(exList, ex)
			}
		}
		var proofsFn func(context.Context) ([]guard.Proof, error)
		if *prove {
			proofsFn = c.Prove
		}
		pol := guard.AuthorizationPolicy{
			RequireSignature:       true,
			TrustedApprovers:       keys,
			MinApprovers:           *quorum,
			Exceptions:             exList,
			RequireValidExceptions: len(exList) > 0,
		}
		execRes, err := c.ExecuteAndCommitApprovedSteps(ctx, o.file, guard.ExecuteStepsRequest{
			IntentDigest:   intentDigest,
			Desired:        desired,
			Applied:        applied,
			Plan:           plan,
			Approval:       appr,
			ExtraApprovals: extras,
			Policy:         pol,
			EvidenceDir:    *evidenceDir,
			ProvenanceDir:  *provenanceDir,
			Compiled:       compiled,
			Proofs:         proofsFn,
		})
		if *asJSON {
			if code := writeJSON(execRes); code != 0 {
				return code
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube reconcile:", err)
			return 1
		}
		if !*asJSON {
			fmt.Printf("Executed=%v Verified=%v Reconciliation=%s Assurance=%s\n",
				execRes.Executed, execRes.Verified, execRes.Evidence.Reconciliation, execRes.Evidence.VerificationLevel)
			if execRes.Revision != nil {
				fmt.Printf("Committed revision %d (%s)\n", execRes.Revision.Seq, execRes.Revision.Digest)
			}
		}
		if execRes.PostReport != nil && execRes.PostReport.Status == guard.ThreeWayConverged && execRes.Verified && execRes.Revision != nil {
			return 0
		}
		return 1
	}

	posture := guard.EvaluateEffectiveSecurity(guard.CollectControlEvidence(guard.EvidenceSnapshot{Report: report}), report.At)
	if *evidenceDir != "" {
		level := posture.LowestLevel
		if compiled != nil && guard.RequireConvergableIntent(compiled) != nil {
			level = guard.AssuranceUnknown
		}
		if _, err := appendCycleEvidence(clusterID, *evidenceDir, intentDigest, intentReconciliation(report.Status, compiled), plan.Digest, level, report.At); err != nil {
			return fail(err)
		}
	}
	var (
		providers  []guard.ProviderStatus
		compliance *guard.ComplianceReport
		proposal   *guard.GitOpsProposal
		pushedPR   *guard.Proposal
		simulation *guard.PlanSimulation
		conflicts  *guard.ConflictReport
	)
	if *simulate {
		conflicts = guard.DetectPolicyConflicts(report)
		gin := guard.GraphInput{Report: report, Posture: posture}
		if paths, pErr := c.Paths(ctx, ""); pErr == nil {
			gin.Paths = paths
		}
		if rights, rErr := c.Rights(ctx); rErr == nil {
			gin.Rights = rights
		}
		if cloud, cErr := c.Cloud(ctx, nil); cErr == nil {
			gin.Cloud = cloud
		}
		if vulns, vErr := c.Vulnerabilities(ctx); vErr == nil {
			gin.Vulns = vulns
		}
		if ai, aErr := c.AIApps(ctx); aErr == nil {
			gin.AI = ai
		}
		simulation = guard.SimulatePlanImpact(plan, guard.BuildSecurityGraph(gin))
	}
	if *showProviders {
		providers = guard.EvaluateProviders(caps, report, nil, nil, nil, report.At)
	}
	if *complianceFlag != "" {
		var pack *guard.CompliancePack
		if *complianceFlag == "baseline" {
			pack = guard.BaselineCompliancePack()
		} else {
			pb, err := os.ReadFile(*complianceFlag)
			if err != nil {
				return fail(err)
			}
			if pack, err = guard.ParseCompliancePack(pb); err != nil {
				return fail(err)
			}
		}
		if compliance, err = guard.EvaluateCompliancePack(pack, posture); err != nil {
			return fail(err)
		}
	}
	if *gitopsPR {
		if proposal, err = guard.BuildGitOpsProposal(intentDigest, plan, guard.AnalyzePlanImpact(plan, nil), compliance); err != nil {
			return fail(err)
		}
		var fluxCfg *guard.FluxKustomizationConfig
		if *fluxSource != "" {
			path := *fluxPath
			if path == "" {
				path = strings.TrimSuffix(strings.TrimPrefix(*gitopsDir, "./"), "/") + "/manifests"
				path = strings.TrimPrefix(path, "/")
			}
			fluxCfg = &guard.FluxKustomizationConfig{
				Name:       "diamondkube-policies",
				SourceName: *fluxSource,
				Path:       path,
			}
		}
		var artifacts *guard.GitOpsArtifactSet
		if *fluxOut != "" || *gitopsRepo != "" {
			if artifacts, err = guard.BuildGitOpsArtifacts(proposal, desired, fluxCfg); err != nil {
				return fail(err)
			}
		}
		if *fluxOut != "" {
			if err := guard.WriteGitOpsArtifacts(*fluxOut, artifacts); err != nil {
				return fail(err)
			}
		}
		if *gitopsRepo != "" {
			if pushedPR, err = guard.ProposeGitOpsRemediationWithArtifacts(ctx, *gitopsRepo, *gitopsDir, proposal, artifacts, *gitopsConfirm); err != nil {
				return fail(err)
			}
		}
	}
	if *asJSON {
		out := map[string]any{"report": report, "plan": plan, "posture": posture}
		if compiled != nil {
			out["compiled"] = compiled
		}
		if providers != nil {
			out["providers"] = providers
		}
		if compliance != nil {
			out["compliance"] = compliance
		}
		if proposal != nil {
			out["gitopsProposal"] = proposal
		}
		if pushedPR != nil {
			out["gitopsPush"] = pushedPR
		}
		if simulation != nil {
			out["simulation"] = simulation
		}
		if conflicts != nil {
			out["conflicts"] = conflicts
		}
		if code := writeJSON(out); code != 0 {
			return code
		}
	} else {
		if compiled != nil && len(compiled.Gaps) > 0 {
			fmt.Printf("Capability gaps (%d):\n", len(compiled.Gaps))
			for _, g := range compiled.Gaps {
				fmt.Printf("  %-12s %-10s %s\n", g.Domain, g.Desired, g.Reason)
			}
			fmt.Println()
		}
		fmt.Print(report.Text())
		fmt.Println()
		fmt.Print(plan.Text())
		if conflicts != nil {
			fmt.Println()
			fmt.Print(conflicts.Text())
		}
		if simulation != nil {
			fmt.Println()
			fmt.Print(simulation.Text())
		}
		if providers != nil {
			fmt.Println("\nProviders:")
			for _, p := range providers {
				fmt.Printf("  %-12s %-25s available=%-5v level=%s\n", p.Domain, p.Name, p.Available, p.Level)
			}
		}
		if compliance != nil {
			fmt.Println()
			fmt.Print(compliance.Text())
		}
		if proposal != nil {
			fmt.Println()
			fmt.Print(proposal.Body)
		}
		if pushedPR != nil {
			fmt.Printf("\nGitOps PR branch=%s pushed=%v digest=%s link=%s\n", pushedPR.Branch, pushedPR.Pushed, pushedPR.Digest, pushedPR.Link)
		}
	}
	if compiled != nil && guard.RequireConvergableIntent(compiled) != nil && report.Status != guard.ThreeWayUnknownState {
		return 1
	}
	switch report.Status {
	case guard.ThreeWayConverged:
		if compliance != nil && (compliance.Counts[guard.CompliancePartial] > 0 || compliance.Counts[guard.ComplianceNotEvaluated] > 0) {
			return 1
		}
		return 0
	case guard.ThreeWayUnknownState:
		return 2
	default:
		return 1
	}
}

// intentReconciliation distinguishes policy equality from satisfaction of the
// declared security intent. A required capability gap is never converged evidence.
func intentReconciliation(status string, compiled *guard.CompiledIntent) string {
	if status == guard.ThreeWayConverged && compiled != nil && guard.RequireConvergableIntent(compiled) != nil {
		return guard.ThreeWayUnknownState
	}
	return status
}

// appendCycleEvidence seals and appends one read-only reconciliation cycle bundle,
// auto-chaining from the latest entry stored in dir.
func appendCycleEvidence(cluster, dir, intentDigest, recon, planDigest, level string, at time.Time) (*guard.EvidenceEntry, error) {
	existing, err := guard.LoadEvidenceChain(dir)
	if err != nil {
		return nil, err
	}
	prev := ""
	if len(existing) > 0 {
		prev = existing[len(existing)-1].Digest
	}
	bundle, err := guard.SealEvidence(guard.EvidenceBundle{
		Cluster:           cluster,
		At:                at,
		PreviousDigest:    prev,
		IntentDigest:      intentDigest,
		Reconciliation:    recon,
		PlanDigest:        planDigest,
		MutationOutcome:   "skipped",
		VerificationLevel: level,
	})
	if err != nil {
		return nil, err
	}
	return guard.AppendEvidence(dir, bundle)
}

// reconcileHealthHandler serves read-only /healthz and /status endpoints for a Controller loop.
func reconcileHealthHandler(ctrl *guard.Controller) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/livez", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		if ctrl.Healthy() {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok\n")
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "unhealthy\n")
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ctrl.Status())
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = io.WriteString(w, ctrl.Metrics())
	})
	return mux
}

// runReconcileLoop runs a strictly observe-only Controller loop until ctx is cancelled.
func runReconcileLoop(ctx context.Context, c *guard.Cluster, recordPath string, intent *guard.SecurityIntent, intentDigest string, every time.Duration, evidenceDir, healthListen, stateFile, auditLog, auditWebhook, otlpEndpoint string, leaderElect, watchEvents bool, leaderNamespace string) error {
	if leaderElect {
		return c.NewLeaderElector(leaderNamespace, "", 0).RunAsLeader(ctx, func(worker context.Context) error {
			return runReconcileLoop(worker, c, recordPath, intent, intentDigest, every, evidenceDir, healthListen, stateFile, auditLog, auditWebhook, otlpEndpoint, false, watchEvents, "")
		})
	}
	var (
		auditSink *guard.JSONLAuditSink
		hookSink  *guard.WebhookAuditSink
		otlpExp   *guard.OTLPExporter
	)
	if otlpEndpoint != "" {
		var err error
		if otlpExp, err = guard.NewOTLPExporter(otlpEndpoint, 10*time.Second); err != nil {
			return fmt.Errorf("configure OTLP exporter: %w", err)
		}
	}
	if auditLog != "" {
		var err error
		if auditSink, err = guard.OpenJSONLAuditSink(auditLog); err != nil {
			return fmt.Errorf("open audit log: %w", err)
		}
	}
	if auditWebhook != "" {
		secret := os.Getenv("DIAMONDKUBE_AUDIT_WEBHOOK_SECRET")
		var err error
		if hookSink, err = guard.NewWebhookAuditSink(auditWebhook, []byte(secret), 10*time.Second); err != nil {
			return fmt.Errorf("configure audit webhook: %w", err)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var persistErr error
	clusterID, err := c.ClusterID(ctx)
	if err != nil {
		return err
	}
	var (
		lastReport *guard.ThreeWayReport
		lastGaps   []guard.IntentGap
		ctrl       *guard.Controller
	)
	ctrl, err = guard.NewController(guard.ControllerConfig{
		Cluster:  clusterID,
		Mode:     guard.IntentRemediationObserve,
		Interval: every,
	}, guard.ControllerHooks{
		Gaps: func() []guard.IntentGap { return lastGaps },
		Observe: func(octx context.Context) (*guard.Plan, *guard.Record, map[string]guard.ObservedPolicy, error) {
			if err := guard.CheckReconciliationPending(recordPath); err != nil {
				return nil, nil, nil, err
			}
			lastGaps = nil
			octx, cancel := context.WithTimeout(octx, 2*time.Minute)
			defer cancel()
			applied, err := guard.LoadRecord(recordPath)
			if err != nil && (!errors.Is(err, os.ErrNotExist) || intent == nil) {
				return nil, nil, nil, err
			}
			if errors.Is(err, os.ErrNotExist) {
				applied = nil
			}
			if applied != nil {
				same, err := c.Is(octx, applied)
				if err != nil {
					return nil, nil, nil, err
				}
				if !same {
					return nil, nil, nil, errors.New("saved setup belongs to another cluster")
				}
			}
			var desired *guard.Plan
			if intent != nil {
				ws, err := c.Workloads(octx)
				if err != nil {
					return nil, nil, nil, err
				}
				var base guard.Choices
				if applied != nil {
					base = applied.Answers
				}
				nsSet := map[string]bool{}
				for _, w := range ws {
					nsSet[w.Namespace] = true
				}
				namespaces := make([]string, 0, len(nsSet))
				for ns := range nsSet {
					namespaces = append(namespaces, ns)
				}
				slices.Sort(namespaces)
				compiled, facts, err := c.CompileLiveIntent(octx, intent, ws, namespaces, base)
				if err != nil {
					return nil, nil, nil, err
				}
				lastGaps = compiled.Gaps
				if desired, err = guard.BuildPlan(ws, compiled.Choices, facts); err != nil {
					return nil, nil, nil, err
				}
			} else {
				// Observe-only record mode compares live state against the saved Record.
				desired, err = guard.BuildPlanFromRecord(applied)
				if err != nil {
					return nil, nil, nil, err
				}
			}
			observed, err := c.ObserveThreeWay(octx, desired, applied)
			if err != nil {
				return nil, nil, nil, err
			}
			lastReport, err = guard.ReconcileThreeWay(desired, applied, observed)
			return desired, applied, observed, err
		},
		Record: func(s guard.CycleStatus) {
			if ctx.Err() != nil {
				return
			}
			fmt.Printf("%s cycle=%d stage=%s reconciliation=%s converged=%v err=%q\n",
				s.At.Format(time.RFC3339), s.Cycle, s.Stage, s.Reconciliation, s.Converged, s.Err)
			if evidenceDir != "" && s.Err == "" && lastReport != nil {
				posture := guard.EvaluateEffectiveSecurity(guard.CollectControlEvidence(guard.EvidenceSnapshot{Report: lastReport}), s.At)
				status, level := s.Reconciliation, posture.LowestLevel
				if len(s.Gaps) > 0 {
					status, level = intentReconciliation(status, &guard.CompiledIntent{Gaps: s.Gaps}), guard.AssuranceUnknown
				}
				if _, err := appendCycleEvidence(clusterID, evidenceDir, intentDigest, status, s.PlanDigest, level, s.At); err != nil {
					persistErr = fmt.Errorf("append controller evidence: %w", err)
					cancel()
					return
				}
			}
			if stateFile != "" {
				if snap, sErr := ctrl.Snapshot(); sErr != nil {
					persistErr = fmt.Errorf("snapshot controller state: %w", sErr)
					cancel()
				} else if err := guard.SaveControllerState(stateFile, snap); err != nil {
					persistErr = fmt.Errorf("save controller state: %w", err)
					cancel()
				}
			}
			var emitted *guard.AuditEvent
			if auditSink != nil {
				outcome := s.Reconciliation
				if s.Err != "" {
					outcome = "error"
				}
				var err error
				if emitted, err = auditSink.Emit(guard.AuditEvent{
					At:      s.At,
					Cluster: clusterID,
					Kind:    "cycle",
					Ref:     s.PlanDigest,
					Outcome: outcome,
					Detail:  s.Err,
				}); err != nil {
					persistErr = fmt.Errorf("append audit log: %w", err)
					cancel()
					return
				}
			}
			if hookSink != nil && emitted != nil {
				if err := hookSink.Emit(ctx, emitted); err != nil {
					fmt.Fprintln(os.Stderr, "diamondkube reconcile: audit webhook:", err)
				}
			}
			if otlpExp != nil {
				var conflicts *guard.ConflictReport
				if lastReport != nil {
					conflicts = guard.DetectPolicyConflicts(lastReport)
				}
				if err := otlpExp.ExportMetrics(ctx, guard.OTLPInput{
					Cluster:   clusterID,
					Status:    s,
					Healthy:   s.Err == "",
					Conflicts: conflicts,
					At:        s.At,
				}); err != nil {
					fmt.Fprintln(os.Stderr, "diamondkube reconcile: OTLP metrics:", err)
				}
			}
		},
	})
	if err != nil {
		return err
	}
	if stateFile != "" {
		prev, err := guard.LoadControllerState(stateFile)
		if err != nil {
			return fmt.Errorf("load controller state: %w", err)
		}
		if prev != nil {
			if err := ctrl.RestoreState(prev); err != nil {
				return fmt.Errorf("restore controller state: %w", err)
			}
		}
	}
	if healthListen != "" {
		if host, _, err := net.SplitHostPort(healthListen); err != nil || !loopbackHost(host) {
			fmt.Fprintf(os.Stderr, "Warning: -health-listen %q serves /healthz, /status and /metrics without authentication. Bind it on 127.0.0.1.\n", healthListen)
		}
		l, err := net.Listen("tcp", healthListen)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: reconcileHealthHandler(ctrl), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute}
		defer func() {
			shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shut)
		}()
		go func() {
			if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintln(os.Stderr, "diamondkube reconcile: health listener failed:", err)
			}
		}()
	}
	if watchEvents {
		wctx, wcancel := context.WithCancel(ctx)
		defer wcancel()
		go func() {
			_ = c.WatchForTriggers(wctx, guard.ControllerWatchConfig{
				OnSkip: func(gvr schema.GroupVersionResource, err error) {
					fmt.Fprintf(os.Stderr, "diamondkube reconcile: watch skipped %s/%s: %v\n", gvr.Group, gvr.Resource, err)
				},
			}, ctrl.Trigger)
		}()
	}
	err = ctrl.Run(ctx)
	if persistErr != nil {
		return persistErr
	}
	return err
}

// govern runs offline deterministic governance checks for intent inheritance, managed
// SecurityExceptions, untrusted AIProposals, rollout gates, approvals, compliance packs,
// provenance chains and evidence chains.
// Exit codes: 0 accepted/usable/valid, 1 rejected/unusable/halted/invalid, 2 error.
func govern(args []string) int {
	f := flag.NewFlagSet("diamondkube govern", flag.ContinueOnError)
	inherit := f.String("inherit", "", "comma-separated SecurityIntent YAML/JSON files (organization,environment,cluster)")
	exceptions := f.String("exceptions", "", "comma-separated SecurityException YAML/JSON files to evaluate")
	proposal := f.String("proposal", "", "AIProposal YAML/JSON file to validate and evaluate")
	baseline := f.String("baseline", "", "optional baseline SecurityIntent file for -proposal")
	rollout := f.String("rollout", "", "RolloutInput YAML/JSON file to evaluate progressive stage gates")
	rolloutState := f.String("rollout-state", "", "persistent RolloutState JSON/YAML file to inspect or update")
	updateCluster := f.String("update-cluster", "", "cluster name to update in -rollout-state")
	updateStatus := f.String("update-status", "", "new target status for -update-cluster (pending, ready, succeeded, failed, halted)")
	updateVerified := f.Bool("update-verified", false, "mark -update-cluster as independently verified")
	updateReason := f.String("update-reason", "", "optional reason for -update-cluster")
	evidence := f.String("evidence", "", "directory containing a diamondkube-evidence bundle chain to verify")
	provenance := f.String("provenance", "", "directory containing a diamondkube-provenance chain to verify")
	anchor := f.String("anchor", "", "optional signed EvidenceAnchor file for -evidence")
	compliance := f.String("compliance", "", "CompliancePack YAML/JSON file to evaluate (or 'baseline')")
	postureFile := f.String("posture", "", "optional EffectivePosture JSON file for -compliance")
	verifyApproval := f.String("verify-approval", "", "PlanApproval YAML/JSON file to verify offline")
	verifyAuditLog := f.String("verify-audit-log", "", "JSONL audit log file to verify offline")
	verifyException := f.String("verify-exception", "", "SignedSecurityException YAML/JSON file to verify and evaluate offline")
	signException := f.String("sign-exception", "", "SecurityException YAML/JSON file to wrap and sign with Ed25519 (requires -sign-key, -out)")
	revokeException := f.String("revoke-exception", "", "SignedSecurityException YAML/JSON file to revoke offline (requires -reason, -out)")
	maxReady := f.Int("max-ready", 0, "optional dry-run batch cap for -rollout-state preview via CoordinateRollout")
	intentRevisions := f.String("intent-revisions", "", "directory containing a diamondkube-intent-revisions ControlRevision chain to verify offline")
	retainDays := f.Int("retain-days", 0, "optional read-only retention preview age in days for -evidence")
	keepMin := f.Int("keep-min", 1, "minimum newest bundles to keep for -evidence -retain-days")
	archivePath := f.String("archive", "", "output JSON archive file for confirmed -evidence -retain-days pruning")
	confirmDigest := f.String("confirm-digest", "", "plan digest confirming -evidence -retain-days -archive pruning")
	extraApprovals := f.String("extra-approvals", "", "optional comma-separated additional PlanApproval files for -quorum verification")
	quorum := f.Int("quorum", 0, "optional minimum distinct valid approvals required with -verify-approval and -plan")
	planFile := f.String("plan", "", "optional RemediationPlan JSON/YAML file for quorum verification with -verify-approval")
	keygenDir := f.String("keygen", "", "write a new Ed25519 key pair (approval.key and approval.pub) exclusively into DIR")
	createApproval := f.String("create-approval", "", "RemediationPlan JSON/YAML file to turn into a PlanApproval (requires -cluster, -approver, -out)")
	anchorEvidence := f.String("anchor-evidence", "", "diamondkube-evidence directory to sign into an EvidenceAnchor (requires -sign-key, -out)")
	clusterID := f.String("cluster", "", "target cluster identity for -create-approval")
	approver := f.String("approver", "", "approver identity for -create-approval")
	namespaces := f.String("namespaces", "", "optional comma-separated namespace scope for -create-approval")
	ttl := f.Duration("ttl", time.Hour, "approval validity duration for -create-approval (max 168h)")
	elevated := f.Bool("elevated", false, "mark approval elevated for critical changes in -create-approval")
	reason := f.String("reason", "", "optional justification for -create-approval")
	signKey := f.String("sign-key", "", "file containing a base64 Ed25519 private key for signing approvals or anchors")
	outPath := f.String("out", "", "output file path for -create-approval or -anchor-evidence (never overwrites)")
	trustedKey := f.String("trusted-key", "", "optional file containing a base64 Ed25519 public key for -verify-approval or -anchor")
	auditReport := f.Bool("audit-report", false, "build a chronological AuditReport from local stores (combines -evidence, -provenance, -rollout-state, -compliance, -revisions-file)")
	revisionsFile := f.String("revisions-file", "", "optional saved setup file whose sibling diamondkube-revisions store is included in -audit-report")
	asMarkdown := f.Bool("markdown", false, "write Markdown output (for -audit-report)")
	asJSON := f.Bool("json", false, "write JSON")
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
		return 2
	}
	if err := f.Parse(args); err != nil {
		return 2
	}
	if f.NArg() > 0 {
		return fail(fmt.Errorf("unexpected %q", f.Arg(0)))
	}
	if *asMarkdown && !*auditReport {
		return fail(errors.New("-markdown requires -audit-report"))
	}
	if *revisionsFile != "" && !*auditReport {
		return fail(errors.New("-revisions-file requires -audit-report"))
	}
	if (*extraApprovals != "" || *quorum > 0 || *planFile != "") && *verifyApproval == "" {
		return fail(errors.New("-extra-approvals, -quorum and -plan require -verify-approval"))
	}
	if *quorum < 0 {
		return fail(errors.New("-quorum must be non-negative"))
	}
	if *retainDays > 0 && *evidence == "" {
		return fail(errors.New("-retain-days requires -evidence"))
	}
	if *retainDays < 0 {
		return fail(errors.New("-retain-days must be positive"))
	}
	if (*archivePath != "" || *confirmDigest != "") && (*evidence == "" || *retainDays == 0 || *archivePath == "" || *confirmDigest == "") {
		return fail(errors.New("-archive and -confirm-digest must both be provided with -evidence and -retain-days"))
	}
	if *maxReady < 0 {
		return fail(errors.New("-max-ready must be non-negative"))
	}
	if *maxReady > 0 && *rolloutState == "" {
		return fail(errors.New("-max-ready requires -rollout-state"))
	}
	modes := 0
	for _, s := range []string{*inherit, *exceptions, *proposal, *rollout, *rolloutState, *evidence, *provenance, *verifyApproval, *verifyAuditLog, *verifyException, *signException, *revokeException, *intentRevisions, *compliance, *keygenDir, *createApproval, *anchorEvidence} {
		if s != "" {
			modes++
		}
	}
	if *auditReport {
		if modes > 0 && (*inherit != "" || *exceptions != "" || *proposal != "" || *rollout != "" || *verifyApproval != "" || *verifyAuditLog != "" || *verifyException != "" || *signException != "" || *revokeException != "" || *intentRevisions != "" || *keygenDir != "" || *createApproval != "" || *anchorEvidence != "") {
			return fail(errors.New("-audit-report only combines with -evidence, -provenance, -rollout-state, -compliance, -posture, -revisions-file and -cluster"))
		}
		if *asJSON && *asMarkdown {
			return fail(errors.New("use either -json or -markdown, not both"))
		}
	} else if modes != 1 {
		return fail(errors.New("specify exactly one of -inherit, -exceptions, -proposal, -rollout, -rollout-state, -evidence, -provenance, -verify-approval, -verify-audit-log, -verify-exception, -sign-exception, -revoke-exception, -intent-revisions, -compliance, -keygen, -create-approval, -anchor-evidence or -audit-report"))
	}
	loadTrustedKey := loadEd25519PublicKey
	loadPrivateKey := func(path string) (ed25519.PrivateKey, error) {
		kb, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(kb)))
		if err != nil || len(raw) != ed25519.PrivateKeySize {
			return nil, errors.New("signing key file must contain a base64 Ed25519 private key")
		}
		return ed25519.PrivateKey(raw), nil
	}
	if *anchor != "" && *evidence == "" {
		return fail(errors.New("-anchor requires -evidence"))
	}
	if *postureFile != "" && *compliance == "" {
		return fail(errors.New("-posture requires -compliance"))
	}
	if *trustedKey != "" && *verifyApproval == "" && *verifyException == "" && *anchor == "" {
		return fail(errors.New("-trusted-key requires -verify-approval, -verify-exception or -anchor"))
	}
	writeJSON := func(v any) int {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(v); err != nil {
			return fail(err)
		}
		return 0
	}

	if *auditReport {
		ai := guard.AuditReportInput{Cluster: *clusterID}
		if *revisionsFile != "" {
			revs, err := guard.ListRevisions(guard.RevisionsNextTo(*revisionsFile))
			if err != nil {
				return fail(err)
			}
			ai.Revisions = revs
		}
		if *evidence != "" {
			chain, err := guard.LoadEvidenceChain(*evidence)
			if err != nil {
				ai.EvidenceErr = err.Error()
			} else {
				ai.Evidence = chain
			}
		}
		if *provenance != "" {
			chain, err := guard.LoadProvenanceChain(*provenance)
			if err != nil {
				ai.ProvenanceErr = err.Error()
			} else {
				ai.Provenance = chain
			}
		}
		if *rolloutState != "" {
			rs, err := guard.LoadRolloutState(*rolloutState)
			if err != nil {
				return fail(err)
			}
			ai.Rollout = rs
			ai.IntentDigest = rs.IntentDigest
		}
		if *compliance != "" {
			var pack *guard.CompliancePack
			if *compliance == "baseline" {
				pack = guard.BaselineCompliancePack()
			} else {
				pb, err := os.ReadFile(*compliance)
				if err != nil {
					return fail(err)
				}
				if pack, err = guard.ParseCompliancePack(pb); err != nil {
					return fail(err)
				}
			}
			var posture *guard.EffectivePosture
			if *postureFile != "" {
				jb, err := os.ReadFile(*postureFile)
				if err != nil {
					return fail(err)
				}
				posture = &guard.EffectivePosture{}
				if err := json.Unmarshal(jb, posture); err != nil {
					return fail(err)
				}
			}
			var err error
			if ai.Compliance, err = guard.EvaluateCompliancePack(pack, posture); err != nil {
				return fail(err)
			}
		}
		rep, err := guard.BuildAuditReport(ai)
		if err != nil {
			return fail(err)
		}
		switch {
		case *asJSON:
			if code := writeJSON(rep); code != 0 {
				return code
			}
		case *asMarkdown:
			fmt.Print(rep.Markdown())
		default:
			fmt.Print(rep.Text())
		}
		if !rep.EvidenceValid || !rep.ProvenanceValid {
			return 1
		}
		return 0
	}

	if *inherit != "" {
		var layers []*guard.SecurityIntent
		for _, p := range strings.Split(*inherit, ",") {
			b, err := os.ReadFile(strings.TrimSpace(p))
			if err != nil {
				return fail(err)
			}
			in, err := guard.ParseRawSecurityIntent(b)
			if err != nil {
				return fail(err)
			}
			layers = append(layers, in)
		}
		merged, err := guard.InheritIntent(layers...)
		if err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
			return 1
		}
		digest, err := merged.Digest()
		if err != nil {
			return fail(err)
		}
		if *asJSON {
			return writeJSON(map[string]any{"digest": digest, "intent": merged})
		}
		fmt.Printf("Inherited %s %s (digest %s)\n", merged.Kind, merged.Metadata.Name, digest[:12])
		return 0
	}

	if *exceptions != "" {
		var list []*guard.SecurityException
		for _, p := range strings.Split(*exceptions, ",") {
			b, err := os.ReadFile(strings.TrimSpace(p))
			if err != nil {
				return fail(err)
			}
			ex, err := guard.ParseSecurityException(b)
			if err != nil {
				return fail(err)
			}
			list = append(list, ex)
		}
		evals := guard.EvaluateSecurityExceptions(list, time.Now().UTC())
		if *asJSON {
			if code := writeJSON(evals); code != 0 {
				return code
			}
		} else {
			for _, ev := range evals {
				fmt.Printf("%-14s usable=%-5v %s\n", ev.Status, ev.Usable, ev.Name)
			}
		}
		for _, ev := range evals {
			if !ev.Usable {
				return 1
			}
		}
		return 0
	}

	if *rolloutState != "" {
		st, err := guard.LoadRolloutState(*rolloutState)
		if err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
			return 1
		}
		if *maxReady > 0 {
			if *updateCluster != "" {
				return fail(errors.New("-max-ready cannot be combined with -update-cluster"))
			}
			dry, err := guard.CoordinateRollout(context.Background(), guard.RolloutCoordinatorConfig{
				State:    st,
				MaxReady: *maxReady,
				DryRun:   true,
			})
			if err != nil {
				return fail(err)
			}
			if *asJSON {
				if code := writeJSON(dry); code != 0 {
					return code
				}
			} else {
				fmt.Printf("Dry-run rollout batch (max-ready=%d): %v (halted=%v complete=%v)\n",
					*maxReady, dry.Attempted, dry.Halted, dry.Complete)
			}
			if dry.Halted {
				return 1
			}
			return 0
		}
		if *updateCluster != "" {
			if *updateStatus == "" {
				return fail(errors.New("-update-cluster requires -update-status"))
			}
			st, err = guard.UpdateRolloutTarget(st, *updateCluster, *updateStatus, *updateVerified, "", *updateReason, time.Now().UTC())
			if err != nil {
				return fail(err)
			}
			if err := guard.SaveRolloutState(*rolloutState, st, true); err != nil {
				return fail(err)
			}
		} else if *updateStatus != "" || *updateVerified || *updateReason != "" {
			return fail(errors.New("-update-status, -update-verified and -update-reason require -update-cluster"))
		}
		if *asJSON {
			if code := writeJSON(st); code != 0 {
				return code
			}
		} else {
			fmt.Print(st.Plan.Text())
		}
		if st.Plan.Halted || (!st.Plan.Complete && len(st.Plan.Ready) == 0) {
			return 1
		}
		return 0
	}

	if *rollout != "" {
		b, err := os.ReadFile(*rollout)
		if err != nil {
			return fail(err)
		}
		in, err := guard.ParseRolloutInput(b)
		if err != nil {
			return fail(err)
		}
		plan, err := guard.EvaluateRollout(in.IntentDigest, in.Targets)
		if err != nil {
			return fail(err)
		}
		if *asJSON {
			if code := writeJSON(plan); code != 0 {
				return code
			}
		} else {
			fmt.Print(plan.Text())
		}
		if plan.Halted || (!plan.Complete && len(plan.Ready) == 0) {
			return 1
		}
		return 0
	}

	if *intentRevisions != "" {
		chain, err := guard.LoadControlRevisionChain(*intentRevisions)
		if err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
			return 1
		}
		if *asJSON {
			if chain == nil {
				chain = []*guard.ControlRevision{}
			}
			return writeJSON(chain)
		}
		if len(chain) == 0 {
			fmt.Println("No intent revisions saved.")
			return 0
		}
		for _, r := range chain {
			fmt.Printf("Revision %d (%s) cluster=%s intent=%s assurance=%s approvers=%v\n",
				r.Seq, r.At.Format(time.RFC3339), r.Cluster, r.IntentDigest[:12], r.VerificationLevel, r.Approvers)
		}
		return 0
	}

	if *verifyAuditLog != "" {
		events, err := guard.VerifyAuditLog(*verifyAuditLog)
		if err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
			return 1
		}
		if *asJSON {
			if events == nil {
				events = []guard.AuditEvent{}
			}
			return writeJSON(events)
		}
		fmt.Printf("Verified %d audit event(s) in %s\n", len(events), *verifyAuditLog)
		return 0
	}

	if *signException != "" {
		if *signKey == "" || *outPath == "" {
			return fail(errors.New("-sign-exception requires -sign-key and -out"))
		}
		eb, err := os.ReadFile(*signException)
		if err != nil {
			return fail(err)
		}
		ex, err := guard.ParseSecurityException(eb)
		if err != nil {
			return fail(err)
		}
		se, err := guard.NewSignedSecurityException(ex)
		if err != nil {
			return fail(err)
		}
		priv, err := loadPrivateKey(*signKey)
		if err != nil {
			return fail(err)
		}
		if err := se.Sign(priv); err != nil {
			return fail(err)
		}
		if err := guard.SaveSignedSecurityException(*outPath, se); err != nil {
			return fail(err)
		}
		if *asJSON {
			return writeJSON(se)
		}
		fmt.Printf("Signed exception %s (%s) to %s\n", ex.Metadata.Name, se.Digest[:12], *outPath)
		return 0
	}

	if *revokeException != "" {
		if *reason == "" || *outPath == "" {
			return fail(errors.New("-revoke-exception requires -reason and -out"))
		}
		se, err := guard.LoadSignedSecurityException(*revokeException)
		if err != nil {
			return fail(err)
		}
		if err := se.Revoke(*reason, time.Now()); err != nil {
			return fail(err)
		}
		if err := guard.SaveSignedSecurityException(*outPath, se); err != nil {
			return fail(err)
		}
		if *asJSON {
			return writeJSON(se)
		}
		fmt.Printf("Revoked exception %s to %s\n", se.Exception.Metadata.Name, *outPath)
		return 0
	}

	if *verifyException != "" {
		se, err := guard.LoadSignedSecurityException(*verifyException)
		if err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
			return 1
		}
		var keys []ed25519.PublicKey
		if *trustedKey != "" {
			if keys, err = loadTrustedKey(*trustedKey); err != nil {
				return fail(err)
			}
		}
		ev := se.Evaluate(time.Now(), keys)
		if *asJSON {
			if code := writeJSON(ev); code != 0 {
				return code
			}
		} else {
			fmt.Printf("Exception %s status=%s usable=%v\n", ev.Name, ev.Status, ev.Usable)
		}
		if !ev.Usable {
			return 1
		}
		return 0
	}

	if *evidence != "" {
		if *retainDays > 0 {
			if *archivePath != "" {
				arch, rp, err := guard.ArchiveAndPruneEvidence(*evidence, *archivePath, *retainDays, *keepMin, *confirmDigest, time.Now())
				if err != nil {
					return fail(err)
				}
				if *asJSON {
					return writeJSON(map[string]any{"archive": arch, "plan": rp})
				}
				count := 0
				if arch != nil {
					count = arch.Count
				}
				fmt.Printf("Archived and pruned %d evidence bundle(s) to %s\n", count, *archivePath)
				return 0
			}
			rp, err := guard.PlanEvidenceRetention(*evidence, *retainDays, *keepMin, time.Now())
			if err != nil {
				return fail(err)
			}
			if *asJSON {
				return writeJSON(rp)
			}
			fmt.Print(rp.Text())
			return 0
		}
		chain, err := guard.LoadEvidenceChain(*evidence)
		if err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
			return 1
		}
		if *anchor != "" {
			if *trustedKey == "" {
				return fail(errors.New("-anchor requires -trusted-key"))
			}
			keys, err := loadTrustedKey(*trustedKey)
			if err != nil {
				return fail(err)
			}
			a, err := guard.LoadEvidenceAnchor(*anchor)
			if err != nil {
				fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
				return 1
			}
			if err := a.VerifyChain(chain, keys); err != nil {
				fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
				return 1
			}
		}
		if *asJSON {
			if chain == nil {
				chain = []*guard.EvidenceBundle{}
			}
			return writeJSON(chain)
		}
		if len(chain) == 0 {
			fmt.Println("No evidence bundles.")
			return 0
		}
		last := chain[len(chain)-1]
		fmt.Printf("Verified %d evidence bundle(s) for cluster %s (head %s)\n", len(chain), last.Cluster, last.Digest[:12])
		return 0
	}

	if *provenance != "" {
		chain, err := guard.LoadProvenanceChain(*provenance)
		if err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
			return 1
		}
		if *asJSON {
			if chain == nil {
				chain = []*guard.ProvenanceRecord{}
			}
			return writeJSON(chain)
		}
		if len(chain) == 0 {
			fmt.Println("No provenance records.")
			return 0
		}
		last := chain[len(chain)-1]
		fmt.Printf("Verified %d provenance record(s) for cluster %s (head %s)\n", len(chain), last.Cluster, last.Digest[:12])
		return 0
	}

	if *compliance != "" {
		var pack *guard.CompliancePack
		if *compliance == "baseline" {
			pack = guard.BaselineCompliancePack()
		} else {
			pb, err := os.ReadFile(*compliance)
			if err != nil {
				return fail(err)
			}
			if pack, err = guard.ParseCompliancePack(pb); err != nil {
				return fail(err)
			}
		}
		var posture *guard.EffectivePosture
		if *postureFile != "" {
			jb, err := os.ReadFile(*postureFile)
			if err != nil {
				return fail(err)
			}
			posture = &guard.EffectivePosture{}
			if err := json.Unmarshal(jb, posture); err != nil {
				return fail(err)
			}
		}
		report, err := guard.EvaluateCompliancePack(pack, posture)
		if err != nil {
			return fail(err)
		}
		if *asJSON {
			if code := writeJSON(report); code != 0 {
				return code
			}
		} else {
			fmt.Print(report.Text())
		}
		if report.Counts[guard.CompliancePartial] > 0 || report.Counts[guard.ComplianceNotEvaluated] > 0 {
			return 1
		}
		return 0
	}

	if *keygenDir != "" {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return fail(err)
		}
		if err := os.MkdirAll(*keygenDir, 0o700); err != nil {
			return fail(err)
		}
		root, err := os.OpenRoot(*keygenDir)
		if err != nil {
			return fail(err)
		}
		defer root.Close()
		writeKey := func(name string, raw []byte, mode os.FileMode) error {
			f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				return err
			}
			_, wErr := f.Write([]byte(base64.StdEncoding.EncodeToString(raw) + "\n"))
			cErr := f.Close()
			if err := errors.Join(wErr, cErr); err != nil {
				_ = root.Remove(name)
				return err
			}
			return nil
		}
		if err := writeKey("approval.key", priv, 0o600); err != nil {
			return fail(err)
		}
		if err := writeKey("approval.pub", pub, 0o644); err != nil {
			return fail(err)
		}
		if *asJSON {
			return writeJSON(map[string]string{
				"privateKey": filepath.Join(*keygenDir, "approval.key"),
				"publicKey":  filepath.Join(*keygenDir, "approval.pub"),
			})
		}
		fmt.Printf("Wrote %s (0600) and %s (0644).\n", filepath.Join(*keygenDir, "approval.key"), filepath.Join(*keygenDir, "approval.pub"))
		return 0
	}

	if *createApproval != "" {
		if *clusterID == "" || *approver == "" || *outPath == "" {
			return fail(errors.New("-create-approval requires -cluster, -approver and -out"))
		}
		pb, err := os.ReadFile(*createApproval)
		if err != nil {
			return fail(err)
		}
		plan, err := guard.ParseRemediationPlan(pb)
		if err != nil {
			return fail(err)
		}
		var ns []string
		if strings.TrimSpace(*namespaces) != "" {
			for _, s := range strings.Split(*namespaces, ",") {
				ns = append(ns, strings.TrimSpace(s))
			}
		}
		appr, err := guard.NewPlanApproval(plan, *clusterID, *approver, ns, *elevated, *ttl, *reason, time.Now().UTC())
		if err != nil {
			return fail(err)
		}
		if *signKey != "" {
			priv, err := loadPrivateKey(*signKey)
			if err != nil {
				return fail(err)
			}
			if err := appr.Sign(priv); err != nil {
				return fail(err)
			}
		}
		if err := guard.SavePlanApproval(*outPath, appr); err != nil {
			return fail(err)
		}
		if *asJSON {
			return writeJSON(appr)
		}
		fmt.Printf("Saved approval %s to %s (signed=%v)\n", appr.Digest[:12], *outPath, appr.Signature != "")
		return 0
	}

	if *anchorEvidence != "" {
		if *signKey == "" || *outPath == "" {
			return fail(errors.New("-anchor-evidence requires -sign-key and -out"))
		}
		priv, err := loadPrivateKey(*signKey)
		if err != nil {
			return fail(err)
		}
		chain, err := guard.LoadEvidenceChain(*anchorEvidence)
		if err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
			return 1
		}
		a, err := guard.AnchorEvidenceChain(chain, priv, time.Now().UTC())
		if err != nil {
			return fail(err)
		}
		if err := guard.SaveEvidenceAnchor(*outPath, a); err != nil {
			return fail(err)
		}
		if *asJSON {
			return writeJSON(a)
		}
		fmt.Printf("Anchored %d evidence bundle(s) to %s (head %s)\n", a.Count, *outPath, a.HeadDigest[:12])
		return 0
	}

	if *verifyApproval != "" {
		appr, err := guard.LoadPlanApproval(*verifyApproval)
		if err != nil {
			fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
			return 1
		}
		var keys []ed25519.PublicKey
		if *trustedKey != "" {
			for _, p := range strings.Split(*trustedKey, ",") {
				k, err := loadTrustedKey(strings.TrimSpace(p))
				if err != nil {
					return fail(err)
				}
				keys = append(keys, k...)
			}
		}
		if *quorum > 0 || *extraApprovals != "" || *planFile != "" {
			if *planFile == "" || *clusterID == "" {
				return fail(errors.New("quorum verification requires -plan and -cluster"))
			}
			pb, err := os.ReadFile(*planFile)
			if err != nil {
				return fail(err)
			}
			remPlan, err := guard.ParseRemediationPlan(pb)
			if err != nil {
				return fail(err)
			}
			all := []*guard.PlanApproval{appr}
			if *extraApprovals != "" {
				for _, p := range strings.Split(*extraApprovals, ",") {
					ex, err := guard.LoadPlanApproval(strings.TrimSpace(p))
					if err != nil {
						fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
						return 1
					}
					all = append(all, ex)
				}
			}
			pol := guard.AuthorizationPolicy{
				MinApprovers:     max(1, *quorum),
				RequireSignature: len(keys) > 0,
				TrustedApprovers: keys,
			}
			auth, err := guard.AuthorizeRemediationWithQuorum(remPlan, *clusterID, all, time.Now(), pol)
			if err != nil {
				return fail(err)
			}
			if *asJSON {
				if code := writeJSON(auth); code != 0 {
					return code
				}
			} else {
				fmt.Printf("Quorum allowed=%v decision=%s approvers=%v reason=%s\n",
					auth.Allowed, auth.Decision, auth.Approvers, auth.Reason)
			}
			if !auth.Allowed {
				return 1
			}
			return 0
		}
		if len(keys) > 0 {
			if err := appr.VerifySignature(keys); err != nil {
				fmt.Fprintln(os.Stderr, "diamondkube govern:", err)
				return 1
			}
		}
		if *asJSON {
			return writeJSON(appr)
		}
		fmt.Printf("Valid approval %s for plan %s on %s by %s (expires %s)\n",
			appr.Digest[:12], appr.PlanDigest[:12], appr.Cluster, appr.Approver, appr.ExpiresAt.Format(time.RFC3339))
		return 0
	}

	b, err := os.ReadFile(*proposal)
	if err != nil {
		return fail(err)
	}
	prop, err := guard.ParseAIProposal(b)
	if err != nil {
		return fail(err)
	}
	var base *guard.SecurityIntent
	if *baseline != "" {
		bb, err := os.ReadFile(*baseline)
		if err != nil {
			return fail(err)
		}
		if base, err = guard.ParseSecurityIntent(bb); err != nil {
			return fail(err)
		}
	}
	ev, err := guard.EvaluateAIProposal(prop, base, guard.IntentCapabilities{Network: "kubernetes"}, nil)
	if err != nil {
		return fail(err)
	}
	if *asJSON {
		if code := writeJSON(ev); code != 0 {
			return code
		}
	} else if ev.Accepted {
		fmt.Printf("Accepted proposal (digest %s, requiresApproval=%v)\n", ev.IntentDigest[:12], ev.RequiresApproval)
	} else {
		fmt.Printf("Rejected proposal: %s\n", ev.RejectionReason)
	}
	if !ev.Accepted {
		return 1
	}
	return 0
}

// clusters exits with 0, or with 1 if one is below the level you asked for, and 2 if one couldn't be read.
func clusters(args []string) int {
	var o options
	f := flag.NewFlagSet("diamondkube clusters", flag.ExitOnError)
	f.StringVar(&o.kubeconfig, "kubeconfig", "", "kubeconfig file (default: the usual kubectl rules)")
	f.StringVar(&o.file, "file", "diamondkube.yaml", "the file with your saved setup")
	least := f.String("least", "", "fail if a cluster is below this level: baseline, intermediary or zero-trust")
	showPosture := f.Bool("posture", false, "collect read-only fleet reconciliation posture and optional cross-cluster compliance evidence")
	intentPath := f.String("intent", "", "optional SecurityIntent YAML/JSON file for -posture")
	complianceFlag := f.String("compliance", "", "optional CompliancePack YAML/JSON file (or 'baseline') for -posture")
	asJSON := f.Bool("json", false, "write JSON")
	f.Usage = func() {
		fmt.Fprint(f.Output(), "Usage:\n  diamondkube clusters [options] [CONTEXT...]\n\nWithout names, it reads every cluster in your kubeconfig.\n\nOptions:\n")
		f.PrintDefaults()
	}
	_ = f.Parse(args)
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "diamondkube clusters:", err)
		return 2
	}
	if (*intentPath != "" || *complianceFlag != "") && !*showPosture {
		return fail(errors.New("-intent and -compliance require -posture"))
	}
	level, ok := guard.LevelOf(*least)
	if *least != "" && !ok {
		return fail(fmt.Errorf("%q isn't a level. Use baseline, intermediary or zero-trust", *least))
	}
	known, err := guard.Contexts(o.kubeconfig)
	if err != nil {
		return fail(err)
	}
	names := f.Args()
	if len(names) == 0 {
		names = known
	}
	for _, n := range names {
		if !slices.Contains(known, n) {
			return fail(fmt.Errorf("%q isn't in your kubeconfig", n))
		}
	}
	setup, err := guard.LoadRecord(o.file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *showPosture {
		var intent *guard.SecurityIntent
		if *intentPath != "" {
			b, err := os.ReadFile(*intentPath)
			if err != nil {
				return fail(err)
			}
			if intent, err = guard.ParseSecurityIntent(b); err != nil {
				return fail(err)
			}
		}
		var pack *guard.CompliancePack
		if *complianceFlag == "baseline" {
			pack = guard.BaselineCompliancePack()
		} else if *complianceFlag != "" {
			pb, err := os.ReadFile(*complianceFlag)
			if err != nil {
				return fail(err)
			}
			if pack, err = guard.ParseCompliancePack(pb); err != nil {
				return fail(err)
			}
		}
		rep, err := guard.CollectFleetPosture(ctx, o.kubeconfig, names, intent, setup, pack, time.Now())
		if err != nil {
			return fail(err)
		}
		if *asJSON {
			e := json.NewEncoder(os.Stdout)
			e.SetIndent("", "  ")
			if err := e.Encode(rep); err != nil {
				return fail(err)
			}
		} else {
			fmt.Print(rep.Text())
		}
		if rep.Unreachable > 0 {
			return 2
		}
		if rep.Drifted > 0 || rep.Converged < rep.Reachable {
			return 1
		}
		return 0
	}
	l := guard.Fleet(ctx, o.kubeconfig, names, setup)
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(l); err != nil {
			return fail(err)
		}
	} else {
		fmt.Print(guard.FleetText(l))
	}
	code := 0
	for _, s := range l {
		if s.Problem != "" {
			return 2
		}
		if s.Level < level {
			code = 1
		}
	}
	return code
}

// report writes what an auditor needs. It changes nothing in the cluster.
func report(args []string) error {
	var o options
	f := flag.NewFlagSet("diamondkube report", flag.ExitOnError)
	o.flags(f)
	name := f.String("out", "diamondkube-report", "write to this file, with .html and .json behind it")
	_ = f.Parse(args)
	if f.NArg() > 0 {
		return fmt.Errorf("unexpected %q", f.Arg(0))
	}
	c, err := guard.Connect(o.kubeconfig, o.context)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	saved := false
	if r, err := guard.LoadRecord(o.file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err // a file that exists but won't parse isn't the same as no file
	} else if err == nil {
		var err error
		saved, err = c.Is(ctx, r)
		if err != nil {
			return err
		}
	}
	r, err := c.Report(ctx, saved)
	if err != nil {
		return err
	}
	c.Recall(ctx, r, guard.HistoryNextTo(o.file))
	page, err := r.Page()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	for ext, b := range map[string][]byte{".html": page, ".json": append(data, '\n')} {
		// It says where a cluster is weak, so only you may read it.
		if err := os.WriteFile(*name+ext, b, 0o600); err != nil {
			return err
		}
	}
	for _, s := range r.Standards {
		fmt.Printf("%s\n  %s\n", s.Name, s.Counts())
	}
	fmt.Printf("\nWritten to %s.html, to read and print, and %s.json. It says where your cluster is weak, so take care who gets it.\n", *name, *name)
	return nil
}

// check exits with 0 if you're protected, 1 if you aren't, and 2 if it couldn't find out.
func check(args []string) int {
	var o options
	f := flag.NewFlagSet("diamondkube check", flag.ExitOnError)
	o.flags(f)
	prove := f.Bool("prove", false, "also run the test attacks. This starts small temporary pods and runs harmless commands in your apps")
	restore := f.Bool("restore", false, "put back the saved policies that are missing or changed, then check again")
	_ = f.Parse(args)
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "diamondkube check:", err)
		return 2
	}
	if f.NArg() > 0 {
		return fail(fmt.Errorf("unexpected %q", f.Arg(0)))
	}
	r, err := guard.LoadRecord(o.file)
	if errors.Is(err, os.ErrNotExist) {
		return fail(fmt.Errorf("there is no %s here. Run the wizard and save your setup in the last step, or name the file with -file", o.file))
	}
	if err != nil {
		return fail(err)
	}
	c, err := guard.Connect(o.kubeconfig, o.context)
	if err != nil {
		return fail(err)
	}
	// Stopping early must still clean up what the tests made.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	v, err := c.Review(ctx, r)
	if err != nil {
		return fail(err)
	}
	say := func(s string) { fmt.Println(s) }
	if *restore && v.Restorable() > 0 {
		if err := c.PutBack(ctx, v, say); err != nil {
			return fail(err)
		}
		fmt.Println()
		if v, err = c.Review(ctx, r); err != nil {
			return fail(err)
		}
	}
	if *prove {
		stopped, tested, err := c.ReviewProofs(ctx, v, say)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("%d of %d test attacks were stopped.\n\n", stopped, tested)
	}
	fmt.Print(v.Text(c.Context))
	switch {
	case v.Count(guard.Broken) > 0:
		return 1
	case v.Count(guard.Unsure) > 0:
		return 2
	}
	return 0
}

// loadMutationArchive reads a bounded local archive file. Its digest and exact live
// identities are verified by PruneMutationJournal before any deletion.
func loadMutationArchive(path string) (*guard.MutationJournalArchive, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const maxArchive = 4 * 1024 * 1024
	b, err := io.ReadAll(io.LimitReader(f, maxArchive+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxArchive {
		return nil, errors.New("mutation journal archive exceeds size limit")
	}
	var a guard.MutationJournalArchive
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// mutationJournal lists or archives read-only evidence. Pruning is a separate explicit
// single-operation action with a saved archive, retention window and confirmation.
func mutationJournal(args []string) error {
	f := flag.NewFlagSet("diamondkube mutation-journal", flag.ContinueOnError)
	kubeconfig := f.String("kubeconfig", "", "kubeconfig file (default: the usual kubectl rules)")
	clusterContext := f.String("context", "", "explicit cluster context")
	archive := f.Bool("archive", false, "export a selected operation's validated journal to stdout")
	prune := f.Bool("prune", false, "prune a selected old terminal operation")
	holder := f.String("holder", "", "exact operation holder")
	uid := f.String("uid", "", "exact operation Lease UID")
	days := f.Int("retain-days", 30, "minimum retention in days (1–3650)")
	archiveFile := f.String("archive-file", "", "saved archive file (required for pruning)")
	confirmed := f.Bool("confirm-archived", false, "archive was safely saved and cleanup is intended")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 || *clusterContext == "" || *days < 1 || *days > 3650 {
		return errors.New("mutation-journal requires -context and retention of 1–3650 days")
	}
	if *archive && *prune {
		return errors.New("-archive and -prune are mutually exclusive")
	}
	if (*archive || *prune) && (*holder == "" || *uid == "") {
		return errors.New("-archive and -prune require -holder and -uid")
	}
	if !*archive && !*prune && (*holder != "" || *uid != "") {
		return errors.New("operation identity requires -archive or -prune")
	}
	if *prune && (*archiveFile == "" || !*confirmed) {
		return errors.New("-prune requires -archive-file and -confirm-archived")
	}
	if !*prune && (*archiveFile != "" || *confirmed) {
		return errors.New("-archive-file and -confirm-archived require -prune")
	}
	var saved *guard.MutationJournalArchive
	if *prune {
		var err error
		saved, err = loadMutationArchive(*archiveFile)
		if err != nil {
			return fmt.Errorf("read saved archive: %w", err)
		}
	}
	c, err := guard.Connect(*kubeconfig, *clusterContext)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *prune {
		if err := c.PruneMutationJournal(ctx, *holder, *uid, *days, saved, *confirmed); err != nil {
			return err
		}
		fmt.Println("Archived mutation journal removed. No Lease or policy was changed.")
		return nil
	}
	if *archive {
		a, err := c.ArchiveMutationJournal(ctx, *holder, *uid)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(a)
	}
	r, err := c.ListMutationJournal(ctx, *days)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}

// mutationLock inspects the reservation without needing a saved setup. Recovery requires
// a separate deliberate invocation with the exact observed identity and explicit context.
func mutationLock(args []string) error {
	f := flag.NewFlagSet("diamondkube mutation-lock", flag.ContinueOnError)
	kubeconfig := f.String("kubeconfig", "", "kubeconfig file (default: the usual kubectl rules)")
	clusterContext := f.String("context", "", "cluster context (required for reconciliation and recovery)")
	recoverLock := f.Bool("recover", false, "request deletion of an inspected orphaned lock")
	reconcile := f.Bool("reconcile", false, "compare a recorded mutation checkpoint with live state (read-only)")
	resolve := f.Bool("resolve", false, "record explicit resolution and request deletion of the exact Lease")
	evidence := f.String("evidence", "", "reviewed reconciliation evidenceSHA256 (required for resolution)")
	holder := f.String("holder", "", "exact inspected holder")
	uid := f.String("uid", "", "exact inspected UID")
	version := f.String("resource-version", "", "exact inspected resource version")
	confirmed := f.Bool("confirm-stopped", false, "writer and in-flight requests are stopped, live state reconciled, other writers excluded")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected mutation-lock argument")
	}
	if (*recoverLock && *reconcile) || (*resolve && (*recoverLock || *reconcile)) {
		return errors.New("-reconcile, -resolve and -recover are mutually exclusive")
	}
	if *evidence != "" && !*resolve {
		return errors.New("-evidence requires -resolve")
	}
	if *resolve {
		if *clusterContext == "" || *holder == "" || *uid == "" || *version == "" || *evidence == "" || !*confirmed {
			return errors.New("-resolve requires -context, -holder, -uid, -resource-version, -evidence and -confirm-stopped")
		}
	} else if *reconcile {
		if *clusterContext == "" || *holder == "" || *uid == "" || *version != "" || *confirmed {
			return errors.New("-reconcile requires -context, -holder and -uid, without recovery confirmation or resource version")
		}
	} else if *recoverLock {
		if *clusterContext == "" || *holder == "" || *uid == "" || *version == "" || !*confirmed {
			return errors.New("recovery requires -context, -holder, -uid, -resource-version and -confirm-stopped")
		}
	} else if *holder != "" || *uid != "" || *version != "" || *confirmed {
		return errors.New("recovery options require -recover, -reconcile or -resolve")
	}
	c, err := guard.Connect(*kubeconfig, *clusterContext)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *resolve {
		if err := c.ResolveMutation(ctx, *holder, *uid, *version, *evidence, *confirmed); err != nil {
			return err
		}
		fmt.Println("Resolution recorded; deletion requested for the inspected lock. Inspect again before resuming; no policies were restored.")
		return nil
	}
	if *reconcile {
		report, err := c.ReconcileMutation(ctx, *holder, *uid)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(report)
	}
	if *recoverLock {
		if err := c.RecoverMutationLease(ctx, *holder, *uid, *version, *confirmed); err != nil {
			return err
		}
		fmt.Println("Deletion requested for the inspected lock. Inspect again before resuming; no policies were restored.")
		return nil
	}
	info, err := c.InspectMutationLease(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(info)
}

// watch checks again and again, and tells people what it finds.
func watch(args []string) error {
	var o options
	f := flag.NewFlagSet("diamondkube watch", flag.ExitOnError)
	o.flags(f)
	inside := f.Bool("in-cluster", false, "keep the setup and the notes in the cluster. The watcher that the wizard installs uses this")
	settings := f.String("settings", "", "folder with one file per setting: slack-webhook, or resend-key, email-from and email-to\n(default: DIAMONDKUBE_SLACK_WEBHOOK and so on, from the environment)")
	notes := f.String("notes", "diamondkube-watch.json", "file that remembers what you were told")
	title := f.String("name", "", "what to call the cluster in messages (default: its context)")
	daily := f.String("daily", "08:00", "when to send the daily summary")
	listen := f.String("listen", "", "address for Prometheus, such as :9464 (default: none)")
	try := f.Bool("test", false, "send one test message and stop")
	f.Usage = func() {
		fmt.Fprint(f.Output(), "Usage:\n  diamondkube watch [options]\n\nOptions:\n")
		f.PrintDefaults()
	}
	_ = f.Parse(args)
	if f.NArg() > 0 {
		return fmt.Errorf("unexpected %q", f.Arg(0))
	}
	at, err := guard.Clock(*daily)
	if err != nil {
		return err
	}
	tell, err := alert.Senders(alert.Settings(*settings))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *try {
		if len(tell) == 0 {
			return errors.New("there's nobody to tell. Set DIAMONDKUBE_SLACK_WEBHOOK, or DIAMONDKUBE_RESEND_KEY, DIAMONDKUBE_EMAIL_FROM and DIAMONDKUBE_EMAIL_TO")
		}
		for _, s := range tell {
			if err := s.Send(ctx, alert.Test(time.Now())); err != nil {
				return fmt.Errorf("%s: %w", s.Name(), err)
			}
			fmt.Println("Sent through " + s.Name() + ".")
		}
		return nil
	}
	if len(tell) == 0 && *listen == "" {
		return errors.New("nobody would hear from it. Set DIAMONDKUBE_SLACK_WEBHOOK, or DIAMONDKUBE_RESEND_KEY, DIAMONDKUBE_EMAIL_FROM and DIAMONDKUBE_EMAIL_TO, or let Prometheus read it with -listen")
	}
	c, err := guard.Connect(o.kubeconfig, o.context)
	if err != nil {
		return err
	}
	w := &guard.Watcher{Cluster: c, Name: *title, Tell: tell, Daily: at, Tested: c.Tested, Hear: c.HearOutside,
		Log:  func(s string) { fmt.Println(time.Now().Format(time.RFC3339), s) },
		Load: func(context.Context) (*guard.Record, error) { return guard.LoadRecord(o.file) }, Keep: guard.NotesFile(*notes)}
	if w.Name == "" {
		w.Name = c.Context
	}
	if *inside {
		w.Load, w.Keep, w.Refresh, w.Hear = c.Setup, c.NotesInCluster(), true, guard.HearInside
	} else if _, err := guard.LoadRecord(o.file); err != nil {
		return err
	}
	if *listen != "" {
		if host, _, err := net.SplitHostPort(*listen); err != nil || !loopbackHost(host) {
			w.Log(fmt.Sprintf("Warning: -listen %q serves /metrics and /healthz without authentication. Anyone who can reach it learns your app names, attack types and exploited CVE ids. Bind it on your own network, such as 127.0.0.1:9464", *listen))
		}
		l, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: w, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
		go func() {
			<-ctx.Done()
			shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdown)
		}()
		go func() {
			if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				w.Log("Metrics listener failed: " + err.Error())
			}
		}()
	}
	w.Log("Watching " + w.Name)
	return w.Run(ctx)
}

// loopbackHost reports whether a -listen host stays on this computer: an
// empty host (":9464") binds every interface, so it does not count.
func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// learn listens to the cluster's network, and notes who connects to whom.
func learn(args []string) error {
	var o options
	f := flag.NewFlagSet("diamondkube learn", flag.ExitOnError)
	f.StringVar(&o.kubeconfig, "kubeconfig", "", "kubeconfig file (default: the usual kubectl rules)")
	f.StringVar(&o.context, "context", "", "cluster context (default: the current one)")
	notes := f.String("notes", web.TrafficFile, "file with what it learned. If it exists, learning goes on from there")
	limit := f.Duration("for", 0, "how long to listen, such as 30m or 24h (default: until you press Ctrl+C)")
	inside := f.Bool("in-cluster", false, "keep the notes in the cluster. The learner that the wizard installs uses this")
	_ = f.Parse(args)
	if f.NArg() > 0 {
		return fmt.Errorf("unexpected %q", f.Arg(0))
	}
	c, err := guard.Connect(o.kubeconfig, o.context)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *limit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *limit)
		defer cancel()
	}
	l := &traffic.Learner{Every: time.Minute, Retry: 15 * time.Second, Log: func(s string) { fmt.Println(time.Now().Format(time.RFC3339), s) }}
	if *inside {
		l.Source, l.Keep = traffic.Hubble{Address: os.Getenv(guard.RelayVariable)}, c.TrafficInCluster()
	} else {
		file, err := c.TrafficIn(ctx, *notes)
		if err != nil {
			return err
		}
		if l.Source, err = c.Listen(ctx); err != nil {
			return err
		}
		l.Keep = file
	}
	l.Log("Listening to " + l.Source.Name())
	return l.Run(ctx)
}
