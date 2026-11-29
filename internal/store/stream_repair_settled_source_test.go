package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/streamlog"
)

// A source-backed Zeek segment re-resolved from its rotated archive may use the
// same settled feature repair, but only with an exact raw interval/hash proof.
func TestSettledSourceBackedRiskRepairRequiresRawProof(t *testing.T) {
	segment, prepared, features := settledPacketRiskFixture(t)
	segment.Source = "zeek-dhcp-binding"
	segment.SourcePath = "/zeek/logs/current/device_dhcp_message.log"
	segment.FileID = segment.SourcePath + ":1:2"
	segment.PreviousFileID = segment.FileID
	segment.RawIsStandardEvents = false
	segment.SourceBackedRaw = true
	id := streamlog.SourceSegmentID(segment)
	month, _ := strconv.Atoi(segment.ArchiveMonth)
	inserts := 0
	written := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		switch q := string(query); {
		case strings.Contains(q, "FROM system.asynchronous_inserts"), strings.Contains(q, "FROM system.processes"):
			_, _ = io.WriteString(w, "0\n")
		case strings.Contains(q, "FROM stream_event_body_"):
			for _, item := range prepared {
				_ = json.NewEncoder(w).Encode(map[string]any{"scope_id": item.scope, "event_key": item.key, "content_sha256": item.hash})
			}
		case strings.Contains(q, "FROM stream_event_search"):
			for _, item := range prepared {
				_ = json.NewEncoder(w).Encode(map[string]any{"scope_id": item.scope, "protocol": "ttl", "observed_at": item.observed.Format("2006-01-02T15:04:05.000000Z07:00"),
					"event_key": item.key, "content_sha256": item.hash, "archive_month": month, "retention_class": item.retention})
			}
		case strings.Contains(q, "FROM stream_risk_features_v1"):
			if written {
				for _, feature := range features {
					_ = json.NewEncoder(w).Encode(map[string]any{"scope_id": feature.item.scope, "event_key": feature.item.key,
						"content_sha256": feature.item.hash, "feature_sha256": feature.featureHash,
						"feature_version": evidence.FeatureEventVersion, "archive_month": month})
				}
			}
		case strings.HasPrefix(q, "INSERT INTO stream_risk_features_v1"):
			inserts++
			written = true
		default:
			t.Errorf("unexpected query: %.80s", q)
		}
	}))
	defer server.Close()
	ch, err := NewClickHouseStore(ClickHouseOptions{DSN: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	tampered := segment
	tampered.RawSHA256 = hex.EncodeToString(make([]byte, sha256.Size))
	if err := ch.ReconcileSettledStreamRiskFeatures(context.Background(), id, tampered); !errors.Is(err, streamlog.ErrUnconfirmed) || inserts != 0 {
		t.Fatalf("raw hash mismatch allowed repair: writes=%d err=%v", inserts, err)
	}
	if err := ch.ReconcileSettledStreamRiskFeatures(context.Background(), id, segment); err != nil || inserts != 1 {
		t.Fatalf("proven source-backed features not repaired once: writes=%d err=%v", inserts, err)
	}
	if err := ch.ReconcileSettledStreamRiskFeatures(context.Background(), id, segment); err != nil || inserts != 1 {
		t.Fatalf("confirmed features duplicated: writes=%d err=%v", inserts, err)
	}
}
