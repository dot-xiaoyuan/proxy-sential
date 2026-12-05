package evidence

import (
	"strings"
	"testing"
	"time"
)

// TestEvidenceExplainabilityGuardrails enforces that every emitted Evidence
// carries non-empty identity, window, severity, confidence, timestamp, and
// human-readable explanation, and that passive discovery events never emit
// proxy/sharing evidence directly.
func TestEvidenceExplainabilityGuardrails(t *testing.T) {
	t.Parallel()

	sample := strings.Join([]string{
		normalizedLine("ua-1", "http", map[string]any{"user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "host": "a.example.test"}, map[string]any{"dst_port": 80}),
		normalizedLine("ua-2", "http", map[string]any{"user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)", "host": "b.example.test"}, map[string]any{"dst_port": 443}),
		normalizedLine("ua-3", "http", map[string]any{"user_agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8)", "host": "c.example.test"}, map[string]any{"dst_port": 8080}),
		normalizedLine("disc-1", "discovery", map[string]any{"service": "mdns"}, map[string]any{"src_ip": "10.9.9.9", "dst_port": 5353}),
	}, "\n")

	res, err := Analyze(strings.NewReader(sample), Options{Window: 10 * time.Minute})
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	if len(res.Evidence) == 0 {
		t.Fatalf("expected at least one evidence item from multi-UA sample")
	}

	for _, ev := range res.Evidence {
		if ev.IP == "10.9.9.9" {
			t.Errorf("discovery event leaked into evidence: %+v", ev)
		}
		if strings.TrimSpace(ev.EvidenceID) == "" ||
			strings.TrimSpace(ev.Type) == "" ||
			strings.TrimSpace(ev.Window) == "" ||
			strings.TrimSpace(ev.Severity) == "" ||
			strings.TrimSpace(ev.Reason) == "" ||
			strings.TrimSpace(ev.CreatedAt) == "" {
			t.Errorf("evidence missing required explainability fields: %+v", ev)
		}
		if ev.Confidence <= 0 || ev.Confidence > 1 {
			t.Errorf("evidence confidence out of (0,1]: %v (%+v)", ev.Confidence, ev)
		}
	}
}
