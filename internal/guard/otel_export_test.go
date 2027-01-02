package guard

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOTLPMetricsFormatAndExport(t *testing.T) {
	t.Parallel()
	if _, err := NewOTLPExporter("http://otel.example.com/v1/metrics", 0); err == nil {
		t.Fatal("expected non-loopback http rejection")
	}
	if _, err := NewOTLPExporter("https://user:pass@otel.example.com/v1/metrics", 0); err == nil {
		t.Fatal("expected credential rejection")
	}

	var (
		gotCT   string
		gotBody []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exp, err := NewOTLPExporter(srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	g := BuildSecurityGraph(GraphInput{Paths: &Paths{Outside: []string{"shop/Deployment/web"}}})
	in := OTLPInput{
		Cluster:   "prod-1",
		Status:    CycleStatus{Cycle: 4, Mode: IntentRemediationObserve, Reconciliation: ThreeWayConverged, Converged: true},
		Healthy:   true,
		Conflicts: &ConflictReport{High: 1, Medium: 2},
		Graph:     g,
		At:        time.Date(2027, 1, 2, 18, 0, 0, 0, time.UTC),
	}
	if err := exp.ExportMetrics(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	if gotCT != "application/json" {
		t.Fatalf("unexpected content-type: %q", gotCT)
	}
	var decoded map[string]any
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatalf("invalid OTLP JSON: %v", err)
	}
	s := string(gotBody)
	for _, want := range []string{
		"resourceMetrics",
		"diamondkube.reconcile.cycle",
		"diamondkube.conflicts.high",
		"diamondkube.graph.critical_workloads",
		"prod-1",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("OTLP payload missing %q:\n%s", want, s)
		}
	}
}
