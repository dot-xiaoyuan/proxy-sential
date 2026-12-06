package risk

import (
	"testing"

	"proxy-sentinel/internal/evidence"
)

// TestBehavioralEvidenceCannotConfirmAlone converts a recurring ablation failure
// mode (forgetting weak-evidence / behavioral-only caps when adding a new
// behavioral evidence type) into a permanent guardrail test.
func TestBehavioralEvidenceCannotConfirmAlone(t *testing.T) {
	t.Parallel()

	behavioralTypes := []string{
		"multi_ua",
		"multi_ja3_ja4",
		"domain_diversity",
		"port_distribution",
		"ttl_clusters",
		"multi_tcp_stack",
		"multi_os_tls_synergy",
	}
	for _, evType := range behavioralTypes {
		evType := evType
		t.Run(evType, func(t *testing.T) {
			res := ScoreEvidence([]evidence.Evidence{{
				EvidenceID: "ev-guard-" + evType,
				IP:         "10.77.0.10",
				Type:       evType,
				Window:     "10m",
				Score:      35,
				Confidence: 0.75,
				Severity:   "medium",
				Reason:     "single behavioral signal guardrail check",
				Samples:    []string{"s-1"},
				CreatedAt:  "2026-10-20T10:00:00Z",
			}})
			if len(res.Snapshots) != 1 {
				t.Fatalf("expected 1 snapshot, got %d", len(res.Snapshots))
			}
			snap := res.Snapshots[0]
			if snap.Level == "confirmed" {
				t.Errorf("single behavioral evidence %q must never trigger confirmed (got %+v)", evType, snap)
			}
			if snap.AutomationEligible {
				t.Errorf("single behavioral evidence %q must never be automation-eligible (got %+v)", evType, snap)
			}
		})
	}
}
