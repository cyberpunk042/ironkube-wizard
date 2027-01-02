package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// OTLPInput supplies optional read-only control-plane snapshots for OTLP/JSON metric export.
type OTLPInput struct {
	Cluster   string
	Status    CycleStatus
	Healthy   bool
	Conflicts *ConflictReport
	Graph     *SecurityGraph
	At        time.Time
}

// otlpAttr builds an OTLP/JSON string key/value attribute.
func otlpAttr(k, v string) map[string]any {
	return map[string]any{
		"key":   k,
		"value": map[string]any{"stringValue": v},
	}
}

// otlpGauge builds one OTLP/JSON integer gauge metric entry.
func otlpGauge(name, unit string, val int64, timeNano string, attrs ...map[string]any) map[string]any {
	dp := map[string]any{
		"timeUnixNano": timeNano,
		"asInt":        strconv.FormatInt(val, 10),
	}
	if len(attrs) > 0 {
		dp["attributes"] = attrs
	}
	return map[string]any{
		"name":  name,
		"unit":  unit,
		"gauge": map[string]any{"dataPoints": []any{dp}},
	}
}

// FormatOTLPMetrics renders an OpenTelemetry OTLP/JSON ExportMetricsServiceRequest payload
// with zero external dependencies, ready for any OTLP HTTP /v1/metrics collector.
func FormatOTLPMetrics(in OTLPInput) ([]byte, error) {
	at := in.At.UTC()
	if at.IsZero() {
		at = in.Status.At.UTC()
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	nanos := strconv.FormatInt(at.UnixNano(), 10)
	boolInt := func(v bool) int64 {
		if v {
			return 1
		}
		return 0
	}
	metrics := []any{
		otlpGauge("diamondkube.reconcile.cycle", "1", int64(in.Status.Cycle), nanos),
		otlpGauge("diamondkube.reconcile.healthy", "1", boolInt(in.Healthy), nanos),
		otlpGauge("diamondkube.reconcile.converged", "1", boolInt(in.Status.Converged), nanos,
			otlpAttr("mode", in.Status.Mode),
			otlpAttr("reconciliation", in.Status.Reconciliation),
		),
	}
	if in.Conflicts != nil {
		metrics = append(metrics,
			otlpGauge("diamondkube.conflicts.high", "1", int64(in.Conflicts.High), nanos),
			otlpGauge("diamondkube.conflicts.medium", "1", int64(in.Conflicts.Medium), nanos),
		)
	}
	if in.Graph != nil {
		metrics = append(metrics,
			otlpGauge("diamondkube.graph.workloads", "1", int64(in.Graph.Summary.Workloads), nanos),
			otlpGauge("diamondkube.graph.critical_workloads", "1", int64(len(in.Graph.CriticalWorkloads())), nanos),
			otlpGauge("diamondkube.graph.attack_paths", "1", int64(in.Graph.Summary.AttackPaths), nanos),
		)
	}
	payload := map[string]any{
		"resourceMetrics": []any{
			map[string]any{
				"resource": map[string]any{
					"attributes": []any{
						otlpAttr("service.name", "diamondkube"),
						otlpAttr("service.version", Version()),
						otlpAttr("k8s.cluster.name", in.Cluster),
					},
				},
				"scopeMetrics": []any{
					map[string]any{
						"scope":   map[string]any{"name": "diamondkube/control-plane"},
						"metrics": metrics,
					},
				},
			},
		},
	}
	return json.Marshal(payload)
}

// OTLPExporter posts OTLP/JSON metrics payloads over HTTPS (or loopback HTTP for tests).
type OTLPExporter struct {
	Endpoint string
	Client   *http.Client
}

// NewOTLPExporter validates that endpoint uses HTTPS (loopback HTTP allowed for tests)
// without embedded credentials and returns a bounded-timeout exporter.
func NewOTLPExporter(endpoint string, timeout time.Duration) (*OTLPExporter, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Host == "" {
		return nil, errors.New("OTLP exporter requires a valid URL")
	}
	if u.User != nil {
		return nil, errors.New("OTLP exporter URL must not contain credentials")
	}
	if u.Scheme != "https" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if u.Scheme != "http" || (host != "localhost" && (ip == nil || !ip.IsLoopback())) {
			return nil, errors.New("OTLP exporter must use https:// (plaintext http:// is allowed only on loopback)")
		}
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &OTLPExporter{
		Endpoint: u.String(),
		Client:   &http.Client{Timeout: timeout},
	}, nil
}

// ExportMetrics formats in as OTLP/JSON and POSTs it to Endpoint.
func (e *OTLPExporter) ExportMetrics(ctx context.Context, in OTLPInput) error {
	body, err := FormatOTLPMetrics(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.Client.Do(req)
	if err != nil {
		return fmt.Errorf("send OTLP metrics: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("OTLP collector returned HTTP %d", resp.StatusCode)
	}
	return nil
}
