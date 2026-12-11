package controlplane

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"proxy-sentinel/internal/store"
)

type stubAuditSeekReader struct {
	page store.AuditSeekPage
}

func (r stubAuditSeekReader) ListAuditLogsSeek(_ context.Context, _ int, _, _ string) (store.AuditSeekPage, error) {
	return r.page, nil
}

func TestHandleAuditLogsSeekSerializesSnakeCaseFields(t *testing.T) {
	srv := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs?seek=1&limit=20", nil)
	rec := httptest.NewRecorder()
	snap := time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC)

	srv.handleAuditLogsSeek(rec, req, stubAuditSeekReader{
		page: store.AuditSeekPage{
			Logs: []store.AuditLog{
				{
					AuditID:   "audit-1",
					Actor:     "admin",
					Action:    "security.login",
					Target:    "admin",
					Outcome:   "succeeded",
					CreatedAt: "2026-12-11T02:00:00Z",
				},
			},
			NextCursor: "cursor-next",
			HasMore:    true,
			Snapshot:   snap,
		},
	})

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var payload struct {
		Logs       []map[string]any `json:"logs"`
		NextCursor string           `json:"next_cursor"`
		HasMore    bool             `json:"has_more"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if len(payload.Logs) != 1 || !payload.HasMore || payload.NextCursor != "cursor-next" {
		t.Fatalf("unexpected payload envelope: %+v", payload)
	}
	row := payload.Logs[0]
	for key, want := range map[string]string{
		"audit_id":   "audit-1",
		"actor":      "admin",
		"action":     "security.login",
		"target":     "admin",
		"outcome":    "succeeded",
		"created_at": "2026-12-11T02:00:00Z",
	} {
		if got, _ := row[key].(string); got != want {
			t.Fatalf("expected %s=%q, got %#v (raw=%s)", key, want, row[key], rec.Body.String())
		}
	}
	if _, leaked := row["AuditID"]; leaked {
		t.Fatalf("PascalCase field AuditID leaked in JSON: %s", rec.Body.String())
	}
}
