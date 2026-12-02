package store

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestSharedBehaviorReportUsesCurrentTrafficAndVerifiedEvidence(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	from := now.Add(-time.Hour)
	mock.ExpectQuery("FROM findings f LEFT JOIN risk_cases").WithArgs(from, now).
		WillReturnRows(sqlmock.NewRows(strings.Fields("outlets accounts unattributed pending exempt confirmed routers multiple cases actions reviews coverage missing mismatch")).AddRow(8, 6, 2, 1, 1, 2, 2, 0, 1, 1, 5, 1, 1, 0))
	report, err := (&PostgresStore{db: db}).sharedFindingReport(context.Background(), from, now)
	if err != nil || report.AsOf != now || report.Confirmed != 2 || report.Exempt != 1 || report.Actions != 1 || report.PendingReview != 5 || report.CoverageGapOutlets != 1 || report.MissingBindingOutlets != 1 || report.MirrorMismatchOutlets != 0 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListSharedBehaviorReturnsLatestGatewayProfile(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := &PostgresStore{db: db}
	observed := time.Date(2026, 9, 28, 11, 0, 0, 0, time.UTC)
	raw := `{"observation_id":"shared-behavior-latest","sensor_id":"sensor-a","ip":"192.0.2.1","status":"confirmed","confidence":95,"signal_groups":["tcp_stack","ttl_path","ua_os"],"reasons":[],"conflicts":[],"coverage_state":"verified","rule_version":"shared-behavior/v3","first_seen":"2026-09-28T10:50:00Z","last_seen":"2026-09-28T11:00:00Z","window_start":"2026-09-28T10:50:00Z","window_end":"2026-09-28T11:00:00Z","expires_at":"2026-10-28T11:00:00Z","router":{},"score_components":[],"feature_samples":{},"event_ids":[]}`
	mock.ExpectQuery(regexp.QuoteMeta("ORDER BY last_seen DESC,observation_id DESC LIMIT $1")).
		WithArgs(21).
		WillReturnRows(sqlmock.NewRows([]string{"observation", "last_seen", "observation_id"}).AddRow([]byte(raw), observed, "shared-behavior-latest"))
	page, err := store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Page.HasMore || page.Page.NextCursor != nil || page.Items[0].LastSeen != observed {
		t.Fatalf("unexpected latest gateway page: %+v", page)
	}
	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListSharedBehaviorUsesBoundedScopedCursor(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := &PostgresStore{db: db}
	at := time.Date(2026, 11, 12, 4, 0, 0, 0, time.UTC)
	raw := []byte(`{"observation_id":"item","sensor_id":"sensor-a","ip":"192.0.2.1","status":"candidate","confidence":70,"signal_groups":[],"reasons":[],"conflicts":[],"coverage_state":"verified","rule_version":"shared-behavior/v14","first_seen":"2026-11-12T03:50:00Z","last_seen":"2026-11-12T04:00:00Z","window_start":"2026-11-12T03:50:00Z","window_end":"2026-11-12T04:00:00Z","expires_at":"2026-12-12T04:00:00Z","router":{},"score_components":[],"feature_samples":{},"event_ids":[]}`)
	mock.ExpectQuery("SELECT observation,last_seen,observation_id FROM shared_behavior_observations").
		WithArgs(3).
		WillReturnRows(sqlmock.NewRows([]string{"observation", "last_seen", "observation_id"}).
			AddRow(raw, at, "item-3").AddRow(raw, at.Add(-time.Minute), "item-2").AddRow(raw, at.Add(-2*time.Minute), "item-1"))
	page, err := store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{Limit: 2})
	if err != nil || len(page.Items) != 2 || !page.Page.HasMore || page.Page.NextCursor == nil {
		t.Fatalf("unbounded page or missing cursor: %+v %v", page, err)
	}
	mock.ExpectQuery(regexp.QuoteMeta("(last_seen,observation_id)<($1,$2)")).
		WithArgs(at.Add(-time.Minute), "item-2", 3).
		WillReturnRows(sqlmock.NewRows([]string{"observation", "last_seen", "observation_id"}).AddRow(raw, at.Add(-2*time.Minute), "item-1"))
	second, err := store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{Limit: 2, Cursor: *page.Page.NextCursor})
	if err != nil || len(second.Items) != 1 || second.Page.HasMore {
		t.Fatalf("invalid second page: %+v %v", second, err)
	}
	if _, err = store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{Limit: 2, Status: "confirmed", Cursor: *page.Page.NextCursor}); err == nil {
		t.Fatal("cursor from another filter was accepted")
	}
	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSharedBehaviorSupportsConfidenceRangeAndSort(t *testing.T) {
	minVal, maxVal := 60, 79
	where, args, err := sharedBehaviorWhere(SharedBehaviorQuery{ConfidenceMin: &minVal, ConfidenceMax: &maxVal, Sort: "confidence"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(where, "confidence>=") || !strings.Contains(where, "confidence<=") || len(args) != 2 {
		t.Fatalf("unexpected confidence range where: %s args=%v", where, args)
	}
	badSort := "invalid_col"
	if _, _, sortErr := sharedBehaviorWhere(SharedBehaviorQuery{Sort: badSort}); sortErr == nil {
		t.Fatal("expected error for invalid sort")
	}
}

func TestGetSharedBehaviorCombinesWindowHistoryByGateway(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := &PostgresStore{db: db}
	raw := `{"observation_id":"shared-behavior-current","sensor_id":"sensor-a","campus_id":"ncu","access_domain":"mirror","ip":"192.0.2.1","status":"confirmed","confidence":95,"signal_groups":["tcp_stack","ttl_path","ua_os"],"reasons":[],"conflicts":[],"coverage_state":"verified","rule_version":"shared-behavior/v3","first_seen":"2026-09-28T10:50:00Z","last_seen":"2026-09-28T11:00:00Z","window_start":"2026-09-28T10:50:00Z","window_end":"2026-09-28T11:00:00Z","expires_at":"2026-10-28T11:00:00Z","router":{},"score_components":[],"feature_samples":{},"event_ids":[]}`
	mock.ExpectQuery("sensor_id,campus_id,access_domain,host\\(ip\\)").
		WithArgs("shared-behavior-current").
		WillReturnRows(sqlmock.NewRows([]string{"observation", "sensor_id", "campus_id", "access_domain", "ip", "current", "window_start", "window_end", "expires_at"}).AddRow([]byte(raw), "sensor-a", "ncu", "mirror", "192.0.2.1", false, time.Date(2026, 9, 28, 10, 50, 0, 0, time.UTC), time.Date(2026, 9, 28, 11, 0, 0, 0, time.UTC), time.Date(2026, 10, 28, 11, 0, 0, 0, time.UTC)))
	mock.ExpectQuery("FROM shared_behavior_observation_history h").
		WithArgs("sensor-a", "ncu", "mirror", "192.0.2.1").
		WillReturnRows(sqlmock.NewRows([]string{"status", "confidence", "signal_groups", "coverage_state", "rule_version", "observed_at", "created_at"}).
			AddRow("confirmed", 95, []byte(`["tcp_stack","ttl_path","ua_os"]`), "verified", "shared-behavior/v3", time.Date(2026, 9, 28, 11, 0, 0, 0, time.UTC), time.Date(2026, 9, 28, 11, 0, 1, 0, time.UTC)).
			AddRow("likely", 65, []byte(`["tcp_stack","ttl_path"]`), "verified", "shared-behavior/v3", time.Date(2026, 9, 28, 10, 55, 0, 0, time.UTC), time.Date(2026, 9, 28, 10, 55, 1, 0, time.UTC)))
	detail, found, err := store.GetSharedBehavior(context.Background(), "shared-behavior-current")
	if err != nil || !found {
		t.Fatalf("detail found=%t err=%v", found, err)
	}
	if len(detail.History) != 2 || detail.History[0].Status != "confirmed" || detail.History[1].Status != "likely" {
		t.Fatalf("unexpected gateway history: %+v", detail.History)
	}
	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSharedBehaviorDefaultIncludesCurrentCandidatesForOperations(t *testing.T) {
	where, _, err := sharedBehaviorWhere(SharedBehaviorQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"current=true", "window_end>now()-interval '20 minutes'", "signal_groups @> ARRAY['ieee1905_association']::text[]", "confirmation_basis='authenticated_router'"} {
		if !strings.Contains(where, part) {
			t.Fatalf("missing discovery gate %q in %s", part, where)
		}
	}
	if strings.Contains(where, "status='confirmed'") || strings.Contains(where, "strong_anchor") {
		t.Fatalf("default current view hid operational candidates: %s", where)
	}
	where, _, err = sharedBehaviorWhere(SharedBehaviorQuery{Status: "candidate"})
	if err != nil || strings.Contains(where, "status='confirmed'") {
		t.Fatalf("explicit candidate review unavailable: %s %v", where, err)
	}
}

func TestProtocolOnlyCurrentWindowsRemainInHistoricalClues(t *testing.T) {
	where, _, err := sharedBehaviorWhere(SharedBehaviorQuery{View: "history", HistoryBasis: "clues"})
	if err != nil || !strings.Contains(where, "window_end<=now() AND (signal_groups @> ARRAY['ieee1905_association']::text[] OR confirmation_basis='authenticated_router'))") || strings.Contains(where, "coexisting_device_models") {
		t.Fatalf("weak current evidence hidden or UA models counted as strong: %s %v", where, err)
	}
	t.Setenv("PROXY_SENTINEL_SHARED_BEHAVIOR_STRUCTURED_FILTER", "false")
	fallbackWhere, _, err := sharedBehaviorWhere(SharedBehaviorQuery{View: "history", HistoryBasis: "clues"})
	if err != nil || !strings.Contains(fallbackWhere, "COALESCE(observation->>'confirmation_basis','')='authenticated_router'") {
		t.Fatalf("explicit structured-filter disable fallback broken: %s %v", fallbackWhere, err)
	}
}

func TestSharedBehaviorWhereIncludesLastSeenForCurrentAndTrafficViews(t *testing.T) {
	for _, view := range []string{"", "current", "traffic"} {
		where, _, err := sharedBehaviorWhere(SharedBehaviorQuery{View: view})
		if err != nil {
			t.Fatalf("view=%q err=%v", view, err)
		}
		if !strings.Contains(where, "last_seen>now()-interval '25 minutes'") {
			t.Fatalf("view=%q missing last_seen index filter: %s", view, where)
		}
	}
	historyWhere, _, err := sharedBehaviorWhere(SharedBehaviorQuery{View: "history"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(historyWhere, "last_seen>now()-interval '25 minutes'") {
		t.Fatalf("history view unexpectedly included current last_seen filter: %s", historyWhere)
	}
	now := time.Now().UTC()
	periodWhere, _, err := sharedBehaviorWhere(SharedBehaviorQuery{View: "period", From: now.Add(-time.Hour), To: now})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(periodWhere, "last_seen>now()-interval '25 minutes'") {
		t.Fatalf("period view unexpectedly included current last_seen filter: %s", periodWhere)
	}
}

func TestSharedBehaviorWhereSupportsRouterOnlyAndCursorScope(t *testing.T) {
	where, _, err := sharedBehaviorWhere(SharedBehaviorQuery{View: "traffic", RouterOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(where, "confirmation_basis='authenticated_router'") || !strings.Contains(where, "router_assessment_id") {
		t.Fatalf("router_only SQL clause missing: %s", where)
	}
	scopeAll := sharedBehaviorCursorScope(SharedBehaviorQuery{View: "traffic", RouterOnly: false})
	scopeRouter := sharedBehaviorCursorScope(SharedBehaviorQuery{View: "traffic", RouterOnly: true})
	if scopeAll == scopeRouter {
		t.Fatal("router_only must alter cursor scope to avoid cross-filter pagination")
	}
}
