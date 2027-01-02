package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cyberpunk042/diamondkube/internal/alert"
	"github.com/cyberpunk042/diamondkube/internal/assist"
	"github.com/cyberpunk042/diamondkube/internal/guard"
)

// FixesFolder is where fixes are saved, next to the saved setup.
const FixesFolder = "diamondkube-fixes"

// ExportFolder is where the browser exports to, next to the saved setup.
const ExportFolder = "diamondkube-infra"

//go:embed static
var static embed.FS

// Server connects the browser to one cluster.
type Server struct {
	cluster *guard.Cluster
	token   string
	host    string
	// kubeconfig is the file that names all your clusters, or empty for the usual one.
	kubeconfig string
	file       string // where the setup is saved

	mu     sync.Mutex // one change at a time
	before guard.Snapshot
	undo   bool                         // before holds a snapshot that can be restored
	took   time.Duration                // how long the last change took, so that undoing it gets a fair chance
	record *guard.Record                // what is on now, if this program turned it on
	runs   guard.Runs                   // what we saw inside jobs
	fixes  []guard.Fix                  // the last ones written, not saved yet
	moving atomic.Pointer[guard.Record] // a setup from another cluster that someone opened
	setup  []byte                       // what the watcher used before the last change

	looks sync.Mutex // one look at the diamond at a time, for its history
	seen  guard.History

	talk assist.Session // the assistant with a language model, if someone set one up
}

// New returns the HTTP handler. Every API call needs the token, and the exact host.
func New(c *guard.Cluster, kubeconfig, token, host, file string) http.Handler {
	s := &Server{cluster: c, kubeconfig: kubeconfig, token: token, host: host, file: file}
	return s.routes()
}

// routes registers every route, then guards it. It takes only the server, so
// tests can build the same handler without a cluster.
func (s *Server) routes() http.Handler {
	files, err := fs.Sub(static, "static")
	if err != nil {
		panic(err) // the files are built in, so this can't happen
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(files))
	mux.HandleFunc("GET /api/diamond", s.api(s.diamond))
	mux.HandleFunc("GET /api/contexts", s.api(s.contexts))
	mux.HandleFunc("POST /api/fleet", s.within(10*time.Minute, s.fleet))
	mux.HandleFunc("GET /api/report", s.within(5*time.Minute, s.report))
	mux.HandleFunc("GET /api/vulnerabilities", s.api(func(r *http.Request) (any, error) { return s.cluster.Vulnerabilities(r.Context()) }))
	mux.HandleFunc("GET /api/refused", s.api(func(r *http.Request) (any, error) { return s.cluster.Refusals(r.Context()) }))
	mux.HandleFunc("POST /api/why", s.api(s.why))
	mux.HandleFunc("GET /api/reach", s.api(func(r *http.Request) (any, error) { return s.cluster.Reaches(r.Context()) }))
	mux.HandleFunc("GET /api/reach-of", s.api(func(r *http.Request) (any, error) { return s.cluster.ReachOf(r.Context(), r.URL.Query().Get("app")) }))
	mux.HandleFunc("GET /api/paths", s.api(func(r *http.Request) (any, error) { return s.cluster.Paths(r.Context(), r.URL.Query().Get("from")) }))
	mux.HandleFunc("GET /api/ai", s.api(func(r *http.Request) (any, error) { return s.cluster.AIApps(r.Context()) }))
	mux.HandleFunc("GET /api/rights", s.api(func(r *http.Request) (any, error) { return s.cluster.Rights(r.Context()) }))
	mux.HandleFunc("POST /api/rights-audit", s.within(10*time.Minute, func(r *http.Request) (any, error) {
		v, err := s.cluster.CompareAudit(r.Context(), cappedBody(r, auditLimit))
		var tooBig *http.MaxBytesError
		if errors.Is(err, guard.ErrNoLog) || errors.As(err, &tooBig) {
			err = badInput{err}
		}
		return v, err
	}))
	mux.HandleFunc("GET /api/cloud", s.api(func(r *http.Request) (any, error) { return s.cluster.Cloud(r.Context(), nil) }))
	mux.HandleFunc("POST /api/cloud-export", s.within(5*time.Minute, func(r *http.Request) (any, error) {
		v, err := s.cluster.Cloud(r.Context(), cappedBody(r, auditLimit))
		var tooBig *http.MaxBytesError
		if errors.Is(err, guard.ErrNoCloud) || errors.As(err, &tooBig) {
			err = badInput{err}
		}
		return v, err
	}))
	mux.HandleFunc("POST /api/live", s.within(3*time.Minute, func(r *http.Request) (any, error) { return s.cluster.LiveConnections(r.Context()) }))
	mux.HandleFunc("GET /api/learned", s.api(s.learned))
	mux.HandleFunc("POST /api/learn", s.slow(func(r *http.Request) (any, error) {
		if err := s.cluster.StartLearning(r.Context()); err != nil {
			return nil, err
		}
		return s.learned(r)
	}))
	mux.HandleFunc("POST /api/learn-stop", s.slow(s.stopLearning))
	mux.HandleFunc("GET /api/assistant", s.api(func(*http.Request) (any, error) { return s.talk.Settings(), nil }))
	mux.HandleFunc("POST /api/assistant", s.api(s.assistant))
	mux.HandleFunc("POST /api/assistant-models", s.api(s.assistantModels))
	mux.HandleFunc("POST /api/assistant-facts", s.api(s.assistantFacts))
	mux.HandleFunc("POST /api/assistant-forget", s.api(func(*http.Request) (any, error) { s.talk.Forget(); return map[string]bool{"ok": true}, nil }))
	mux.HandleFunc("POST /api/ask", s.ask)
	mux.HandleFunc("GET /api/overview", s.api(func(r *http.Request) (any, error) { return s.cluster.Scan(r.Context()) }))
	mux.HandleFunc("GET /api/mutation-lock", s.api(func(r *http.Request) (any, error) { return s.cluster.InspectMutationLease(r.Context()) }))
	mux.HandleFunc("GET /api/mutation-journal", s.api(s.mutationJournal))
	mux.HandleFunc("GET /api/revisions", s.api(s.revisions))
	mux.HandleFunc("GET /api/intent-revisions", s.api(s.intentRevisions))
	mux.HandleFunc("GET /api/evidence", s.api(s.evidence))
	mux.HandleFunc("GET /api/audit-report", s.api(s.auditReport))
	mux.HandleFunc("GET /api/reconcile", s.api(s.reconcileStatus))
	mux.HandleFunc("GET /api/providers", s.api(s.providers))
	mux.HandleFunc("GET /api/compliance", s.api(s.compliance))
	mux.HandleFunc("GET /api/graph", s.api(s.securityGraph))
	mux.HandleFunc("GET /api/check", s.api(func(r *http.Request) (any, error) { return s.cluster.Check(r.Context()) }))
	mux.HandleFunc("GET /api/saved", s.api(s.saved))
	mux.HandleFunc("POST /api/save", s.api(s.save))
	mux.HandleFunc("POST /api/open", s.api(s.open))
	mux.HandleFunc("POST /api/move", s.api(s.move))
	mux.HandleFunc("GET /api/retired", s.api(func(r *http.Request) (any, error) { return s.cluster.Retired(r.Context()) }))
	mux.HandleFunc("POST /api/retired", s.slow(s.retired))
	mux.HandleFunc("POST /api/export", s.slow(s.export))
	mux.HandleFunc("POST /api/export-zip", s.slow(s.exportZip))
	mux.HandleFunc("POST /api/propose", s.slow(s.propose))
	mux.HandleFunc("POST /api/fixes-zip", s.slow(func(*http.Request) (any, error) { return zipped(guard.ZipFixes(FixesFolder, s.fixes)) }))
	mux.HandleFunc("POST /api/plan", s.api(s.plan))
	mux.HandleFunc("POST /api/fixes", s.slow(s.writeFixes))
	mux.HandleFunc("GET /api/runs", s.api(func(*http.Request) (any, error) { return s.waiting(), nil }))
	mux.HandleFunc("POST /api/runs", s.api(s.waitForRuns))
	mux.HandleFunc("POST /api/runs-stop", s.api(func(*http.Request) (any, error) { s.runs.Stop(); return s.waiting(), nil }))
	mux.HandleFunc("POST /api/save-fixes", s.api(s.saveFixes))
	mux.HandleFunc("GET /api/watcher", s.api(func(r *http.Request) (any, error) { return s.cluster.WatcherState(r.Context()) }))
	mux.HandleFunc("POST /api/watcher", s.slow(s.watcher))
	mux.HandleFunc("POST /api/watcher-test", s.api(s.watcherTest))
	mux.HandleFunc("POST /api/watcher-remove", s.slow(func(r *http.Request) (any, error) {
		if err := s.cluster.RemoveWatcher(r.Context()); err != nil {
			return nil, err
		}
		return s.cluster.WatcherState(r.Context())
	}))
	mux.HandleFunc("POST /api/apply", s.apply)
	mux.HandleFunc("POST /api/undo", s.api(s.undoLast))
	mux.HandleFunc("POST /api/remove", s.api(s.remove))
	mux.HandleFunc("POST /api/prove", s.api(func(r *http.Request) (any, error) { return s.cluster.Prove(r.Context()) }))
	mux.HandleFunc("POST /api/prove-runtime", s.slow(func(r *http.Request) (any, error) { return s.cluster.ProveRuntime(r.Context()) }))
	mux.HandleFunc("POST /api/prove-network", s.slow(func(r *http.Request) (any, error) { return s.cluster.ProveConnections(r.Context()) }))
	return s.guard(mux)
}

// mutationJournal returns the read-only mutation journal inventory. It exposes no archive,
// prune, resolution or recovery actions over HTTP.
func (s *Server) mutationJournal(r *http.Request) (any, error) {
	days := 30
	if raw := r.URL.Query().Get("retainDays"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 3650 {
			return nil, badInput{errors.New("retainDays must be an integer between 1 and 3650")}
		}
		days = n
	}
	return s.cluster.ListMutationJournal(r.Context(), days)
}

// revisions returns read-only saved-setup revision summaries, one revision (?seq=N),
// or a diff between two revisions (?from=A&to=B). It exposes no restore endpoint over HTTP.
func (s *Server) revisions(r *http.Request) (any, error) {
	store := guard.RevisionsNextTo(s.file)
	q := r.URL.Query()
	if q.Get("seq") != "" && (q.Get("from") != "" || q.Get("to") != "") {
		return nil, badInput{errors.New("seq cannot be combined with from or to")}
	}
	if raw := q.Get("seq"); raw != "" {
		seq, err := strconv.Atoi(raw)
		if err != nil || seq < 1 {
			return nil, badInput{errors.New("seq must be a positive integer")}
		}
		return guard.LoadRevision(store, seq)
	}
	if q.Get("from") != "" || q.Get("to") != "" {
		fromSeq, err1 := strconv.Atoi(q.Get("from"))
		toSeq, err2 := strconv.Atoi(q.Get("to"))
		if err1 != nil || err2 != nil || fromSeq < 1 || toSeq < 1 {
			return nil, badInput{errors.New("from and to must be positive integers")}
		}
		a, err := guard.LoadRevision(store, fromSeq)
		if err != nil {
			return nil, err
		}
		b, err := guard.LoadRevision(store, toSeq)
		if err != nil {
			return nil, err
		}
		return guard.DiffRevisions(a, b)
	}
	list, err := guard.ListRevisions(store)
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []guard.RevisionSummary{}
	}
	return list, nil
}

// evidence verifies and returns the read-only local evidence chain next to the saved setup.
// Integrity errors are returned with valid=false so dashboards can surface tampering explicitly.
func (s *Server) evidence(*http.Request) (any, error) {
	dir := guard.EvidenceNextTo(s.file)
	chain, err := guard.LoadEvidenceChain(dir)
	if err != nil {
		return map[string]any{"valid": false, "error": err.Error(), "count": 0, "bundles": []*guard.EvidenceBundle{}}, nil
	}
	if chain == nil {
		chain = []*guard.EvidenceBundle{}
	}
	head := ""
	if len(chain) > 0 {
		head = chain[len(chain)-1].Digest
	}
	return map[string]any{"valid": true, "count": len(chain), "head": head, "bundles": chain}, nil
}

// intentRevisions validates and returns the read-only unified ControlRevision chain next to
// the saved setup file, or diffs two revisions when ?from=A&to=B are supplied.
func (s *Server) intentRevisions(r *http.Request) (any, error) {
	dir := guard.IntentRevisionsNextTo(s.file)
	chain, err := guard.LoadControlRevisionChain(dir)
	if err != nil {
		return map[string]any{"valid": false, "error": err.Error(), "count": 0, "revisions": []*guard.ControlRevision{}}, nil
	}
	q := r.URL.Query()
	if q.Get("from") != "" || q.Get("to") != "" {
		fromSeq, err1 := strconv.Atoi(q.Get("from"))
		toSeq, err2 := strconv.Atoi(q.Get("to"))
		if err1 != nil || err2 != nil || fromSeq < 1 || toSeq < 1 || fromSeq > len(chain) || toSeq > len(chain) {
			return nil, badInput{errors.New("from and to must be valid revision sequence numbers")}
		}
		return guard.DiffControlRevisions(chain[fromSeq-1], chain[toSeq-1])
	}
	if chain == nil {
		chain = []*guard.ControlRevision{}
	}
	return map[string]any{"valid": true, "count": len(chain), "revisions": chain}, nil
}

// auditReport assembles a chronological read-only AuditReport from local stores next to s.file.
func (s *Server) auditReport(*http.Request) (any, error) {
	ai := guard.AuditReportInput{}
	if revs, err := guard.ListRevisions(guard.RevisionsNextTo(s.file)); err == nil {
		ai.Revisions = revs
	}
	if ev, err := guard.LoadEvidenceChain(guard.EvidenceNextTo(s.file)); err != nil {
		ai.EvidenceErr = err.Error()
	} else {
		ai.Evidence = ev
	}
	if prov, err := guard.LoadProvenanceChain(guard.ProvenanceNextTo(s.file)); err != nil {
		ai.ProvenanceErr = err.Error()
	} else {
		ai.Provenance = prov
	}
	return guard.BuildAuditReport(ai)
}

// reconcileStatus runs read-only reconciliation, observe-mode remediation planning,
// and effective assurance evaluation against the saved setup file. It never mutates the cluster.
func (s *Server) reconcileStatus(r *http.Request) (any, error) {
	saved, err := guard.LoadRecord(s.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, badInput{errors.New("no saved setup found")}
	}
	if err != nil {
		return nil, err
	}
	report, err := s.cluster.ReconcileRecord(r.Context(), saved)
	if err != nil {
		return nil, err
	}
	plan, err := guard.BuildRemediationPlan(report, guard.IntentRemediationObserve)
	if err != nil {
		return nil, err
	}
	posture := guard.EvaluateEffectiveSecurity(guard.CollectControlEvidence(guard.EvidenceSnapshot{Report: report}), report.At)
	impact := guard.AnalyzePlanImpact(plan, nil)
	conflicts := guard.DetectPolicyConflicts(report)
	var simulation *guard.PlanSimulation
	if paths, pErr := s.cluster.Paths(r.Context(), ""); pErr == nil {
		graph := guard.BuildSecurityGraph(guard.GraphInput{Paths: paths, Report: report, Posture: posture})
		simulation = guard.SimulatePlanImpact(plan, graph)
		impact = guard.AnalyzePlanImpact(plan, paths)
	} else {
		simulation = guard.SimulatePlanImpact(plan, nil)
	}
	return map[string]any{"report": report, "plan": plan, "posture": posture, "impact": impact, "simulation": simulation, "conflicts": conflicts}, nil
}

// providers returns read-only standardized discovery and assurance status across supported providers.
func (s *Server) providers(r *http.Request) (any, error) {
	ws, err := s.cluster.Workloads(r.Context())
	if err != nil {
		return nil, err
	}
	var (
		base   guard.Choices
		report *guard.ThreeWayReport
	)
	if saved, err := guard.LoadRecord(s.file); err == nil {
		base = saved.Answers
		if rep, rErr := s.cluster.ReconcileRecord(r.Context(), saved); rErr == nil {
			report = rep
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	facts, err := s.cluster.Facts(r.Context(), ws, base)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if report != nil {
		now = report.At
	}
	return guard.EvaluateProviders(s.cluster.Capabilities(facts), report, nil, nil, nil, now), nil
}

// compliance evaluates the built-in baseline CompliancePack against the saved setup's reconciled posture.
func (s *Server) compliance(r *http.Request) (any, error) {
	saved, err := guard.LoadRecord(s.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, badInput{errors.New("no saved setup found")}
	}
	if err != nil {
		return nil, err
	}
	report, err := s.cluster.ReconcileRecord(r.Context(), saved)
	if err != nil {
		return nil, err
	}
	posture := guard.EvaluateEffectiveSecurity(guard.CollectControlEvidence(guard.EvidenceSnapshot{Report: report}), report.At)
	return guard.EvaluateCompliancePack(guard.BaselineCompliancePack(), posture)
}

// securityGraph returns the unified read-only security graph combining attack paths,
// RBAC rights, cloud IAM identities, exploited vulnerabilities, AI risk, saved-setup
// policy reconciliation (if present), and effective assurance tiers. Optional domain
// reads degrade cleanly so partial cluster permissions never break the endpoint.
func (s *Server) securityGraph(r *http.Request) (any, error) {
	ctx := r.Context()
	paths, err := s.cluster.Paths(ctx, "")
	if err != nil {
		return nil, err
	}
	in := guard.GraphInput{Paths: paths}
	if saved, err := guard.LoadRecord(s.file); err == nil {
		if rep, rErr := s.cluster.ReconcileRecord(ctx, saved); rErr == nil {
			in.Report = rep
			in.Posture = guard.EvaluateEffectiveSecurity(guard.CollectControlEvidence(guard.EvidenceSnapshot{Report: rep}), rep.At)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if rights, err := s.cluster.Rights(ctx); err == nil {
		in.Rights = rights
	}
	if cloud, err := s.cluster.Cloud(ctx, nil); err == nil {
		in.Cloud = cloud
	}
	if vulns, err := s.cluster.Vulnerabilities(ctx); err == nil {
		in.Vulns = vulns
	}
	if ai, err := s.cluster.AIApps(ctx); err == nil {
		in.AI = ai
	}
	return guard.BuildSecurityGraph(in), nil
}

// TrafficFile is where "diamondkube learn" keeps its notes, next to the saved setup.
const TrafficFile = "diamondkube-traffic.json"

// learned compares what the network reported with what the settings say.
func (s *Server) learned(r *http.Request) (any, error) {
	return s.cluster.Learned(r.Context(), filepath.Join(filepath.Dir(s.file), TrafficFile))
}

// stopLearning removes the learner from the cluster. Its notes stay, unless you want them gone too.
func (s *Server) stopLearning(r *http.Request) (any, error) {
	var in struct {
		Forget bool `json:"forget"`
	}
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	if err := s.cluster.StopLearning(r.Context(), in.Forget); err != nil {
		return nil, err
	}
	return s.learned(r)
}

// auditLimit bounds one audit log. A day of one can be tens of megabytes; the cap
// only stops a runaway upload, and CompareAudit reads the log line by line.
const auditLimit = 256 << 20

// cappedBody bounds a request body so a runaway upload can't be read without end.
// As with decode, a nil ResponseWriter means the read errors at the cap without
// closing the connection early: this server only listens on this computer.
func cappedBody(r *http.Request, limit int64) io.ReadCloser {
	return http.MaxBytesReader(nil, r.Body, limit)
}

// guard stops other websites from using this server through the person's browser.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if r.Host != s.host {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// allowed tells whether a request has the secret of the link. It takes the same time for every wrong one, so
// nobody can guess it piece by piece.
func (s *Server) allowed(w http.ResponseWriter, r *http.Request) bool {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-DiamondKube-Token")), []byte(s.token)) == 1 {
		return true
	}
	fail(w, http.StatusUnauthorized, errors.New("open the full link shown in the terminal"))
	return false
}

// fail writes an error for the page to show.
func fail(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

// api is for what takes less than a minute.
func (s *Server) api(f func(*http.Request) (any, error)) http.HandlerFunc {
	return s.within(time.Minute, f)
}

// slow is for tests inside the cluster. Nothing may change while one runs.
func (s *Server) slow(f func(*http.Request) (any, error)) http.HandlerFunc {
	return s.within(4*time.Minute, func(r *http.Request) (any, error) {
		if !s.mu.TryLock() {
			return nil, errors.New("another change or test is still running")
		}
		defer s.mu.Unlock()
		return f(r)
	})
}

// within makes a handler: it asks for the secret, limits the time, and writes the result or the error as JSON.
func (s *Server) within(limit time.Duration, f func(*http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.allowed(w, r) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), limit)
		defer cancel()
		v, err := f(r.WithContext(ctx))
		if err != nil {
			status := http.StatusBadGateway // the cluster didn't do it
			if errors.Is(err, errInput) {
				status = http.StatusBadRequest
			}
			fail(w, status, err)
			return
		}
		if b, ok := v.(download); ok {
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(b)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
}

// download is a .zip for the page to save, instead of an answer in JSON.
type download []byte

// zipped makes a download of a .zip.
func zipped(b []byte, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	return download(b), nil
}

// decode reads a request. It refuses fields that don't exist: a typo must not silently mean "off".
func decode(r *http.Request, v any) error {
	d := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

var errInput = errors.New("bad input")

// badInput marks an answer that can't be used, and keeps its own words.
type badInput struct{ error }

// Is lets errors.Is recognise it as a mistake in the request.
func (badInput) Is(target error) bool { return target == errInput }

// plan computes the preview. It changes nothing.
func (s *Server) plan(r *http.Request) (any, error) {
	var c guard.Choices
	if err := decode(r, &c); err != nil {
		return nil, badInput{err}
	}
	if err := c.Validate(); err != nil {
		return nil, badInput{err}
	}
	ws, err := s.cluster.Workloads(r.Context())
	if err != nil {
		return nil, err
	}
	facts, err := s.cluster.Facts(r.Context(), ws, c)
	if err != nil {
		return nil, err
	}
	return guard.BuildPlan(ws, c, facts)
}

// diamond judges every side of the cluster's protection.
func (s *Server) diamond(r *http.Request) (any, error) {
	saved, err := s.hasSaved(r.Context())
	if err != nil {
		return nil, err
	}
	d, err := s.cluster.Diamond(r.Context(), saved)
	if err != nil {
		return nil, err
	}
	s.looks.Lock()
	defer s.looks.Unlock()
	s.cluster.Remember(r.Context(), d, guard.HistoryNextTo(s.file), saved, &s.seen)
	return d, nil
}

// report is for an auditor: the facts, and the same as a page of its own.
func (s *Server) report(r *http.Request) (any, error) {
	saved, err := s.hasSaved(r.Context())
	if err != nil {
		return nil, err
	}
	x, err := s.cluster.Report(r.Context(), saved)
	if err != nil {
		return nil, err
	}
	s.cluster.Recall(r.Context(), x, guard.HistoryNextTo(s.file))
	page, err := x.Page()
	if err != nil {
		return nil, err
	}
	counts := []map[string]string{}
	for _, y := range x.Standards {
		counts = append(counts, map[string]string{"name": y.Name, "counts": y.Counts()})
	}
	return map[string]any{"report": x, "page": string(page), "counts": counts}, nil
}

// contexts names the clusters in your kubeconfig. It asks none of them.
func (s *Server) contexts(*http.Request) (any, error) {
	l, err := guard.Contexts(s.kubeconfig)
	if err != nil {
		return nil, err
	}
	return map[string]any{"names": l, "here": s.cluster.Context}, nil
}

// fleet signs in to the clusters that you saw in that list, and reads them.
func (s *Server) fleet(r *http.Request) (any, error) {
	var in struct {
		Contexts []string `json:"contexts"`
	}
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	known, err := guard.Contexts(s.kubeconfig)
	if err != nil {
		return nil, err
	}
	for _, n := range in.Contexts {
		if !slices.Contains(known, n) {
			return nil, badInput{fmt.Errorf("%q isn't in your kubeconfig", n)}
		}
	}
	setup, err := guard.LoadRecord(s.file) // without one, no cluster counts as saved
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err // a file that exists but won't parse isn't the same as no file
	}
	return guard.Fleet(r.Context(), s.kubeconfig, in.Contexts, setup), nil
}

// hasSaved tells whether the saved setup belongs to this cluster.
func (s *Server) hasSaved(ctx context.Context) (bool, error) {
	old, err := guard.LoadRecord(s.file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err // a file that exists but won't parse isn't the same as no file
	}
	return s.cluster.Is(ctx, old)
}

// why explains the message of a refusal that someone pasted. It needs no cluster and no model.
func (s *Server) why(r *http.Request) (any, error) {
	var in struct {
		Said string `json:"said"`
	}
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	by, reasons := guard.WhyRefused(in.Said)
	if reasons == nil {
		reasons = []guard.Reason{}
	}
	return map[string]any{"by": by, "reasons": reasons}, nil
}

// assistant sets who answers. It sends nothing.
func (s *Server) assistant(r *http.Request) (any, error) {
	var in assist.Settings
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	if err := s.talk.Set(in); err != nil {
		return nil, badInput{err}
	}
	return s.talk.Settings(), nil
}

// assistantModels lists the models that a service offers for your key.
func (s *Server) assistantModels(r *http.Request) (any, error) {
	var in assist.Settings
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	l, err := assist.Models(r.Context(), in)
	if err != nil {
		return nil, badInput{err}
	}
	return map[string]any{"models": append([]string{}, l...)}, nil
}

// assistantFacts reads the cluster, and returns exactly what a question would send.
func (s *Server) assistantFacts(r *http.Request) (any, error) {
	saved, err := s.hasSaved(r.Context())
	if err != nil {
		return nil, err
	}
	b, err := s.cluster.Brief(r.Context(), saved)
	if err != nil {
		return nil, err
	}
	p, err := s.talk.Brief(b.Text, b.Names)
	if err != nil {
		return nil, badInput{err}
	}
	return p, nil
}

// ask streams the cleaned answer, one JSON object per line. If the browser goes away, so does the question.
func (s *Server) ask(w http.ResponseWriter, r *http.Request) {
	if !s.allowed(w, r) {
		return
	}
	var in struct {
		Question string `json:"question"`
		Digest   string `json:"digest"` // of the facts that the person has seen
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute) // a model on your own computer can be slow
	defer cancel()
	w.Header().Set("Content-Type", "application/x-ndjson")
	out, flush := json.NewEncoder(w), http.NewResponseController(w)
	a, err := s.talk.Ask(ctx, in.Question, in.Digest, func(t string) {
		_ = out.Encode(map[string]string{"text": t})
		_ = flush.Flush()
	})
	if err != nil {
		_ = out.Encode(map[string]any{"done": true, "error": err.Error(), "unseen": errors.Is(err, assist.ErrNotSeen)})
		return
	}
	_ = out.Encode(map[string]any{"done": true, "see": a.See, "cut": a.Cut})
}

// writeFixes writes a patch for each weak app. Only this program's own patches can be saved.
func (s *Server) writeFixes(r *http.Request) (any, error) {
	var c guard.Choices
	if err := decode(r, &c); err != nil {
		return nil, badInput{err}
	}
	fixes, err := s.cluster.Fixes(r.Context(), c, &s.runs)
	if err != nil {
		return nil, err
	}
	s.fixes = fixes
	return fixes, nil
}

// waitForRuns looks inside jobs the next time they run, for better fixes. It goes on in the background.
func (s *Server) waitForRuns(r *http.Request) (any, error) {
	var in struct {
		Apps []string `json:"apps"`
	}
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	if err := s.cluster.WaitForRuns(r.Context(), &s.runs, in.Apps); err != nil {
		return nil, err
	}
	return s.waiting(), nil
}

// waiting says how far we are with each job.
func (s *Server) waiting() any {
	l, until := s.runs.States()
	return map[string]any{"jobs": l, "until": until}
}

// saveFixes writes the patches for weak apps next to the saved setup. Nothing is applied.
func (s *Server) saveFixes(*http.Request) (any, error) {
	if !s.mu.TryLock() {
		return nil, errors.New("another change or test is still running")
	}
	defer s.mu.Unlock()
	dir := filepath.Join(filepath.Dir(s.file), FixesFolder)
	files, err := guard.SaveFixes(dir, s.fixes)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("there are no fixes to save")
	}
	return map[string]any{"path": dir, "files": files}, nil
}

// saved returns the answers from an earlier save for this cluster, to start from.
func (s *Server) saved(r *http.Request) (any, error) {
	out := map[string]any{"path": s.file, "answers": nil}
	old, err := guard.LoadRecord(s.file)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err == nil {
		var same bool
		if same, err = s.cluster.Is(r.Context(), old); err != nil {
			return nil, err
		}
		if same {
			out["answers"] = old.Answers
			return out, nil
		}
		if out["moved"], err = s.cluster.Move(r.Context(), old, nil, nil); err == nil {
			s.moving.Store(old)
			return out, nil
		}
		delete(out, "moved")
	}
	out["problem"] = err.Error()
	return out, nil
}

// open reads a saved setup that someone picked in the browser. For this cluster, it returns the answers to start
// from. From another cluster, it says which of them fit here.
func (s *Server) open(r *http.Request) (any, error) {
	b, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 32<<20))
	if err != nil {
		return nil, badInput{err}
	}
	record, err := guard.ParseRecord(b)
	if err != nil {
		return nil, badInput{fmt.Errorf("that isn't a saved setup: %w", err)}
	}
	if same, err := s.cluster.Is(r.Context(), record); err != nil {
		return nil, err
	} else if !same {
		moved, err := s.cluster.Move(r.Context(), record, nil, nil)
		if err != nil {
			return nil, err
		}
		s.moving.Store(record)
		return map[string]any{"moved": moved}, nil
	}
	return map[string]any{"answers": record.Answers}, nil
}

// retired replaces old policies of Kyverno with new ones, or takes the new ones out again.
func (s *Server) retired(r *http.Request) (any, error) {
	var in struct {
		IDs    []string `json:"ids"`
		Report bool     `json:"report"`
		Undo   bool     `json:"undo"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.Undo {
		return s.cluster.Unreplace(r.Context(), in.IDs)
	}
	return s.cluster.Replace(r.Context(), in.IDs, in.Report)
}

// move looks at the opened setup again, after someone said what a namespace is called here, or what to leave out.
func (s *Server) move(r *http.Request) (any, error) {
	var in struct {
		Names  map[string]string `json:"names"`
		Picked map[string]bool   `json:"picked"`
	}
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	record := s.moving.Load()
	if record == nil {
		return nil, badInput{errors.New("open a setup from another cluster first")}
	}
	return s.cluster.Move(r.Context(), record, in.Names, in.Picked)
}

// current is the setup that this program turned on, or else the one that was saved.
func (s *Server) current() (*guard.Record, error) {
	if s.record != nil {
		return s.record, nil
	}
	return guard.LoadRecord(s.file)
}

// exportZip gives the whole setup as a download. Nothing is saved on this computer.
func (s *Server) exportZip(r *http.Request) (any, error) {
	record, err := s.current()
	if err != nil {
		return nil, err
	}
	return zipped(s.cluster.ExportZip(r.Context(), record, ExportFolder, filepath.Join(filepath.Dir(s.file), FixesFolder), s.fixes))
}

// propose shows what a pull request would change, or pushes exactly what the person has seen.
func (s *Server) propose(r *http.Request) (any, error) {
	var in struct {
		What       string `json:"what"` // fixes or setup
		Repository string `json:"repository"`
		Folder     string `json:"folder"`
		Digest     string `json:"digest"`
	}
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	if in.What == "fixes" {
		return s.cluster.ProposeFixes(r.Context(), in.Repository, s.fixes, in.Digest)
	}
	record, err := s.current()
	if err != nil {
		return nil, err
	}
	return s.cluster.ProposeSetup(r.Context(), record, in.Repository, in.Folder, filepath.Join(filepath.Dir(s.file), FixesFolder), s.fixes, in.Digest)
}

// save writes what was applied to the file and appends an immutable revision alongside it.
func (s *Server) save(*http.Request) (any, error) {
	if !s.mu.TryLock() {
		return nil, errors.New("another change is still running")
	}
	defer s.mu.Unlock()
	if s.record == nil {
		return nil, errors.New("turn your rules on in step 5 first")
	}
	if err := s.record.Save(s.file); err != nil {
		return nil, err
	}
	rev, err := guard.SaveRevision(guard.RevisionsNextTo(s.file), s.record, "saved from wizard")
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": s.file, "revision": rev.Seq, "digest": rev.Digest}, nil
}

// export writes the saved setup as files, or only says what it would write.
func (s *Server) export(r *http.Request) (any, error) {
	var in struct {
		Write bool `json:"write"`
	}
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	saved, err := guard.LoadRecord(s.file)
	if err != nil {
		return nil, err
	}
	at := filepath.Dir(s.file)
	dir := filepath.Join(at, ExportFolder)
	files, err := s.cluster.Export(r.Context(), saved, dir, filepath.Join(at, FixesFolder), in.Write)
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": dir, "files": files, "written": in.Write}, nil
}

// apply streams one JSON object per line. It carries on if the browser goes away,
// so a closed tab can't leave the cluster half changed.
func (s *Server) apply(w http.ResponseWriter, r *http.Request) {
	if !s.allowed(w, r) {
		return
	}
	var in struct {
		Choices guard.Choices `json:"choices"`
		Digest  string        `json:"digest"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if !s.mu.TryLock() {
		fail(w, http.StatusConflict, errors.New("another change is still running"))
		return
	}
	defer s.mu.Unlock()
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Minute) // a large cluster gets thousands of rules
	defer cancel()

	w.Header().Set("Content-Type", "application/x-ndjson")
	out, flush := json.NewEncoder(w), http.NewResponseController(w)
	emit := func(e guard.Event) { _ = out.Encode(e); _ = flush.Flush() }
	applied := false
	err := s.cluster.WithMutationOperation(ctx, "apply", func(m *guard.Mutation) error {
		// Otherwise the watcher would raise the alarm about the wizard's own changes.
		setup, end, err := s.cluster.PauseWatcher(ctx)
		if err != nil {
			return err
		}
		before, record, err := m.Apply(ctx, in.Choices, in.Digest, emit)
		if err != nil {
			return errors.Join(err, end(nil))
		}
		applied = true
		s.before, s.undo, s.record, s.setup = before, true, record, setup
		s.took = time.Since(started)
		now, err := record.Bytes()
		if err == nil {
			err = end(now)
		} else {
			err = errors.Join(err, end(nil))
		}
		if err != nil {
			return fmt.Errorf("Your rules are on, but the watcher still has the earlier ones: %w", err)
		} else if setup != nil {
			emit(guard.Event{Level: "ok", Message: "The watcher now compares your cluster with these rules.", Percent: 100})
		}
		return nil
	})
	if err != nil {
		if !applied {
			_ = out.Encode(map[string]any{"done": true, "error": err.Error(), "changed": errors.Is(err, guard.ErrChanged)})
			return
		}
		emit(guard.Event{Level: "error", Message: err.Error(), Percent: 100})
	}
	_ = out.Encode(map[string]any{"done": true})
}

// watcher installs the watcher, or changes it. It gets the setup that is on.
func (s *Server) watcher(r *http.Request) (any, error) {
	var in guard.WatcherWish
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	if err := in.Validate(); err != nil {
		return nil, badInput{err}
	}
	to, err := alert.Senders(in.Settings)
	if err != nil {
		return nil, badInput{err}
	}
	var names []string
	for _, x := range to {
		names = append(names, x.Name())
	}
	setup, err := s.current()
	if err != nil {
		return nil, err
	}
	if err := s.cluster.InstallWatcher(r.Context(), setup, in, names); err != nil {
		return nil, err
	}
	return s.cluster.WatcherState(r.Context())
}

// watcherTest sends one message from this computer, so a wrong address shows up before anything
// is installed.
func (s *Server) watcherTest(r *http.Request) (any, error) {
	var in guard.WatcherWish
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	if err := in.Validate(); err != nil { // the same check as installing: a bad daily time must fail here, not later
		return nil, badInput{err}
	}
	to, err := alert.Senders(in.Settings)
	if err != nil {
		return nil, badInput{err}
	}
	if len(to) == 0 {
		return nil, badInput{errors.New("fill in Slack or email first")}
	}
	names := []string{}
	for _, x := range to {
		if err := x.Send(r.Context(), alert.Test(time.Now())); err != nil {
			return nil, badInput{fmt.Errorf("%s: %w", x.Name(), err)}
		}
		names = append(names, x.Name())
	}
	return map[string]any{"sent": names}, nil
}

// undoLast goes back to the rules that were there before the last change, if this program made one. The
// watcher pauses meanwhile, so that it doesn't report the old rules as missing protection.
func (s *Server) undoLast(r *http.Request) (any, error) {
	return s.restore(r, true, func(ctx context.Context, m *guard.Mutation) error {
		if err := s.cluster.CanRestore(ctx, s.before); err != nil {
			return err
		}
		_, end, err := s.cluster.PauseWatcher(ctx)
		if err != nil {
			return err
		}
		if err := m.Restore(ctx, s.before); err != nil {
			return errors.Join(err, end(nil))
		}
		return end(s.setup)
	})
}

// remove takes out every policy, and our programs with them. What was learned stays, as that took days.
func (s *Server) remove(r *http.Request) (any, error) {
	return s.restore(r, false, func(ctx context.Context, m *guard.Mutation) error {
		if err := s.cluster.CanRestore(ctx, nil); err != nil {
			return err
		}
		if err := s.cluster.RemoveWatcher(ctx); err != nil {
			return err
		}
		if err := s.cluster.StopLearning(ctx, false); err != nil {
			return err
		}
		return m.RemoveAll(ctx)
	})
}

// restore does one step backwards, one at a time. It finishes even if you close the page halfway.
func (s *Server) restore(r *http.Request, requireUndo bool, do func(context.Context, *guard.Mutation) error) (any, error) {
	if !s.mu.TryLock() {
		return nil, errors.New("another change is still running")
	}
	defer s.mu.Unlock()
	if requireUndo && !s.undo {
		return nil, errors.New("there is nothing to undo since the wizard started")
	}
	// Undoing a change takes about as long as making it, so give it at least double that, up to apply's own ceiling.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), s.undoLimit())
	defer cancel()
	operation := "remove"
	if requireUndo {
		operation = "restore"
	}
	err := s.cluster.WithMutationOperation(ctx, operation, func(m *guard.Mutation) error { return do(ctx, m) })
	if err != nil {
		var release *guard.MutationReleaseError
		var journal *guard.MutationJournalError
		if !(errors.As(err, &release) && release.Completed) && !(errors.As(err, &journal) && journal.Completed) {
			return nil, err
		}
	}
	s.before, s.undo, s.record, s.setup = nil, false, nil, nil
	if err != nil {
		return map[string]any{"ok": true, "warning": err.Error()}, nil
	}
	return map[string]bool{"ok": true}, nil
}

// undoLimit gives undoing a change at least double the time making it took, never less than a minute,
// and never more than apply's own ceiling.
func (s *Server) undoLimit() time.Duration {
	return max(min(2*s.took, 20*time.Minute), time.Minute)
}
