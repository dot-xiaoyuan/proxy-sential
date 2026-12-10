package store

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"proxy-sentinel/internal/sharedaccess"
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
	mock.ExpectQuery(regexp.QuoteMeta("count(DISTINCT (f.sensor_id,f.campus_id,f.access_domain,f.ip)) FILTER(WHERE NOT f.has_confirmed AND NOT f.has_exempt AND f.outcome IN ('candidate','unattributed','router_pending'))")).
		WithArgs(from, now).
		WillReturnRows(sqlmock.NewRows(strings.Fields("outlets accounts unattributed pending exempt confirmed routers multiple cases actions reviews coverage missing mismatch")).AddRow(10, 8, 2, 1, 1, 2, 2, 0, 1, 1, 6, 1, 1, 0))
	report, err = (&PostgresStore{db: db}).sharedFindingReport(context.Background(), from, now)
	if err != nil || report.PendingReview != 6 {
		t.Fatalf("deduplicated pending_review query check failed: report=%+v err=%v", report, err)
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
	mock.ExpectQuery("SELECT observation_id FROM shared_behavior_observations WHERE").
		WithArgs("sensor-a", "ncu", "mirror", "192.0.2.1").
		WillReturnRows(sqlmock.NewRows([]string{"observation_id"}))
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

func TestSharedBehaviorTrafficViewAllowsTwoOrMoreSignalGroups(t *testing.T) {
	where, _, err := sharedBehaviorWhere(SharedBehaviorQuery{View: "traffic"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"signal_groups @> ARRAY['ieee1905_association']::text[]",
		"signal_groups @> ARRAY['ttl_path','tls_stack']::text[]",
		"cardinality(signal_groups)>=2",
		"last_seen>now()-interval '25 minutes'",
	} {
		if !strings.Contains(where, want) {
			t.Fatalf("traffic view missing %q in %s", want, where)
		}
	}
}

func TestSharedBehaviorSupportsConfidenceAscAndDescSort(t *testing.T) {
	for _, tc := range []struct {
		sort string
		want string
	}{
		{sort: "", want: "ORDER BY last_seen DESC,observation_id DESC"},
		{sort: "last_seen", want: "ORDER BY last_seen DESC,observation_id DESC"},
		{sort: "confidence", want: "ORDER BY confidence DESC,last_seen DESC,observation_id DESC"},
		{sort: "confidence_desc", want: "ORDER BY confidence DESC,last_seen DESC,observation_id DESC"},
		{sort: "confidence_asc", want: "ORDER BY confidence ASC,last_seen DESC,observation_id DESC"},
	} {
		if _, _, err := sharedBehaviorWhere(SharedBehaviorQuery{Sort: tc.sort}); err != nil {
			t.Fatalf("sort=%q unexpected where err=%v", tc.sort, err)
		}
		got, _, err := sharedBehaviorOrderExpr(tc.sort)
		if err != nil || got != tc.want {
			t.Fatalf("sort=%q got=%q err=%v want=%q", tc.sort, got, err, tc.want)
		}
	}
}

func TestListSharedBehaviorPagePaginationAndCappedTotal(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := &PostgresStore{db: db}
	at := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	raw := []byte(`{"observation_id":"item","sensor_id":"sensor-a","ip":"192.0.2.1","status":"candidate","confidence":72,"signal_groups":["tcp_stack","ua_os"],"reasons":[],"conflicts":[],"coverage_state":"verified","rule_version":"shared-behavior/v14","first_seen":"2026-12-10T03:50:00Z","last_seen":"2026-12-10T04:00:00Z","window_start":"2026-12-10T03:50:00Z","window_end":"2026-12-10T04:00:00Z","expires_at":"2026-12-20T04:00:00Z","router":{},"score_components":[],"feature_samples":{},"event_ids":[]}`)

	// 未封顶场景：单次 WITH matched AS (...) 查询同时返回本页数据与总数 5，第 1 页返回 2 条且 has_more=true
	mock.ExpectQuery(regexp.QuoteMeta("WITH matched AS (SELECT observation_id,observation,confidence,last_seen,current FROM shared_behavior_observations WHERE") + ".*" + regexp.QuoteMeta("ORDER BY last_seen DESC,observation_id DESC LIMIT 10001),paged AS (SELECT observation_id,observation,confidence,last_seen,current FROM matched ORDER BY last_seen DESC,observation_id DESC LIMIT $1 OFFSET $2) SELECT paged.observation,paged.last_seen,paged.observation_id,(SELECT count(*) FROM matched) FROM paged ORDER BY last_seen DESC,observation_id DESC")).
		WithArgs(3, 0).
		WillReturnRows(sqlmock.NewRows([]string{"observation", "last_seen", "observation_id", "total_count"}).
			AddRow(raw, at, "item-3", 5).AddRow(raw, at.Add(-time.Minute), "item-2", 5).AddRow(raw, at.Add(-2*time.Minute), "item-1", 5))

	page1, err := store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{Limit: 2, Page: 1})
	if err != nil {
		t.Fatal(err)
	}
	if page1.Page.Page != 1 || page1.Page.Total == nil || *page1.Page.Total != 5 || page1.Page.TotalCapped == nil || *page1.Page.TotalCapped || !page1.Page.HasMore || page1.Page.NextCursor != nil || len(page1.Items) != 2 {
		t.Fatalf("unexpected page1 metadata: %+v", page1.Page)
	}

	// 封顶场景：单次 CTE 返回 total_count=10001 时截断为 total=10000, total_capped=true
	mock.ExpectQuery(regexp.QuoteMeta("WITH matched AS (SELECT observation_id,observation,confidence,last_seen,current FROM shared_behavior_observations WHERE") + ".*" + regexp.QuoteMeta("(SELECT count(*) FROM matched) FROM paged ORDER BY last_seen DESC,observation_id DESC")).
		WithArgs(3, 2).
		WillReturnRows(sqlmock.NewRows([]string{"observation", "last_seen", "observation_id", "total_count"}).
			AddRow(raw, at.Add(-3*time.Minute), "item-0", 10001))

	page2, err := store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{Limit: 2, Page: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page2.Page.Page != 2 || page2.Page.Total == nil || *page2.Page.Total != 10000 || page2.Page.TotalCapped == nil || !*page2.Page.TotalCapped || page2.Page.HasMore || page2.Page.NextCursor != nil || len(page2.Items) != 1 {
		t.Fatalf("unexpected capped page2 metadata: %+v", page2.Page)
	}

	// 超出末页空结果回退：当 page > 1 且主查询返回 0 行时，按时间索引上限回填真实总数
	mock.ExpectQuery(regexp.QuoteMeta("WITH matched AS (SELECT observation_id,observation,confidence,last_seen,current FROM shared_behavior_observations WHERE")).
		WithArgs(3, 4).
		WillReturnRows(sqlmock.NewRows([]string{"observation", "last_seen", "observation_id", "total_count"}))
	mock.ExpectQuery(regexp.QuoteMeta("ORDER BY last_seen DESC,observation_id DESC LIMIT 10001) t")).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(3))

	emptyPage3, err := store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{Limit: 2, Page: 3})
	if err != nil {
		t.Fatal(err)
	}
	if emptyPage3.Page.Page != 3 || emptyPage3.Page.Total == nil || *emptyPage3.Page.Total != 3 || len(emptyPage3.Items) != 0 {
		t.Fatalf("unexpected overflow page metadata: %+v", emptyPage3.Page)
	}

	// 越界页码 offset > 10000 及同时传 page+cursor 返回校验错误
	if _, err = store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{Limit: 20, Page: 502}); err == nil {
		t.Fatal("expected error when offset exceeds 10000")
	}
	if _, err = store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{Limit: 20, Page: 1, Cursor: "abc"}); err == nil {
		t.Fatal("expected error when both page and cursor are provided")
	}
	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListSharedBehaviorConfidenceAscCursorPagination(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := &PostgresStore{db: db}
	at := time.Date(2026, 12, 10, 5, 0, 0, 0, time.UTC)
	rawLow := []byte(`{"observation_id":"low","sensor_id":"sensor-a","ip":"192.0.2.1","status":"candidate","confidence":45,"signal_groups":["tcp_stack","ua_os"],"reasons":[],"conflicts":[],"coverage_state":"verified","rule_version":"shared-behavior/v14","first_seen":"2026-12-10T04:50:00Z","last_seen":"2026-12-10T05:00:00Z","window_start":"2026-12-10T04:50:00Z","window_end":"2026-12-10T05:00:00Z","expires_at":"2026-12-20T05:00:00Z","router":{},"score_components":[],"feature_samples":{},"event_ids":[]}`)
	rawMid := []byte(`{"observation_id":"mid","sensor_id":"sensor-a","ip":"192.0.2.2","status":"candidate","confidence":55,"signal_groups":["tcp_stack","ua_os"],"reasons":[],"conflicts":[],"coverage_state":"verified","rule_version":"shared-behavior/v14","first_seen":"2026-12-10T04:50:00Z","last_seen":"2026-12-10T04:59:00Z","window_start":"2026-12-10T04:50:00Z","window_end":"2026-12-10T05:00:00Z","expires_at":"2026-12-20T05:00:00Z","router":{},"score_components":[],"feature_samples":{},"event_ids":[]}`)
	rawHigh := []byte(`{"observation_id":"high","sensor_id":"sensor-a","ip":"192.0.2.3","status":"confirmed","confidence":90,"signal_groups":["ieee1905_association"],"reasons":[],"conflicts":[],"coverage_state":"verified","rule_version":"shared-behavior/v14","first_seen":"2026-12-10T04:50:00Z","last_seen":"2026-12-10T04:58:00Z","window_start":"2026-12-10T04:50:00Z","window_end":"2026-12-10T05:00:00Z","expires_at":"2026-12-20T05:00:00Z","router":{},"score_components":[],"feature_samples":{},"event_ids":[]}`)

	mock.ExpectQuery(regexp.QuoteMeta("ORDER BY confidence ASC,last_seen DESC,observation_id DESC LIMIT $1")).
		WithArgs(3).
		WillReturnRows(sqlmock.NewRows([]string{"observation", "last_seen", "observation_id"}).
			AddRow(rawLow, at, "low").AddRow(rawMid, at.Add(-time.Minute), "mid").AddRow(rawHigh, at.Add(-2*time.Minute), "high"))

	first, err := store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{View: "traffic", Limit: 2, Sort: "confidence_asc"})
	if err != nil || len(first.Items) != 2 || !first.Page.HasMore || first.Page.NextCursor == nil {
		t.Fatalf("unexpected confidence_asc first page: %+v %v", first, err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("(confidence>$1 OR (confidence=$1 AND (last_seen,observation_id)<($2,$3)))")).
		WithArgs(55, at.Add(-time.Minute), "mid", 3).
		WillReturnRows(sqlmock.NewRows([]string{"observation", "last_seen", "observation_id"}).
			AddRow(rawHigh, at.Add(-2*time.Minute), "high"))

	second, err := store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{View: "traffic", Limit: 2, Sort: "confidence_asc", Cursor: *first.Page.NextCursor})
	if err != nil || len(second.Items) != 1 || second.Page.HasMore {
		t.Fatalf("unexpected confidence_asc second page: %+v %v", second, err)
	}
	if _, err = store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{View: "traffic", Limit: 2, Sort: "confidence_desc", Cursor: *first.Page.NextCursor}); err == nil {
		t.Fatal("confidence_asc cursor was accepted by confidence_desc")
	}
	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListSharedBehaviorHistoryConfidenceSliceSortAndPagination(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := &PostgresStore{db: db}
	at := time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	raw := []byte(`{"observation_id":"hist-1","sensor_id":"sensor-a","ip":"192.0.2.9","status":"confirmed","confidence":88,"signal_groups":["ieee1905_association"],"reasons":[],"conflicts":[],"coverage_state":"verified","rule_version":"shared-behavior/v14","first_seen":"2026-12-10T05:50:00Z","last_seen":"2026-12-10T06:00:00Z","window_start":"2026-12-10T05:50:00Z","window_end":"2026-12-10T06:00:00Z","expires_at":"2026-12-20T06:00:00Z","router":{},"score_components":[],"feature_samples":{},"event_ids":[]}`)

	// 历史视图评分排序 + 页码分页：单次 WITH matched LIMIT 10000 切片排序并同步返回总数
	mock.ExpectQuery(regexp.QuoteMeta("WITH matched AS (SELECT observation_id,observation,confidence,last_seen,current FROM shared_behavior_observations WHERE") + ".*" + regexp.QuoteMeta("ORDER BY last_seen DESC,observation_id DESC LIMIT 10000),paged AS (SELECT observation_id,observation,confidence,last_seen,current FROM matched ORDER BY confidence ASC,last_seen DESC,observation_id DESC LIMIT $1 OFFSET $2) SELECT paged.observation,paged.last_seen,paged.observation_id,(SELECT count(*) FROM matched) FROM paged ORDER BY confidence ASC,last_seen DESC,observation_id DESC")).
		WithArgs(3, 2).
		WillReturnRows(sqlmock.NewRows([]string{"observation", "last_seen", "observation_id", "total_count"}).
			AddRow(raw, at, "hist-1", 42))

	page, err := store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{View: "history", Sort: "confidence_asc", Page: 2, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Page.Page != 2 || page.Page.Total == nil || *page.Page.Total != 42 || page.Page.TotalCapped == nil || *page.Page.TotalCapped || len(page.Items) != 1 || page.Items[0].Current {
		t.Fatalf("unexpected history page result: %+v", page)
	}

	// 历史视图评分降序 + 游标分页：cursor 过滤作用于 recent 切片之上
	mock.ExpectQuery(regexp.QuoteMeta("ORDER BY last_seen DESC,observation_id DESC LIMIT 10000) SELECT observation,last_seen,observation_id FROM recent ORDER BY confidence DESC,last_seen DESC,observation_id DESC LIMIT $1")).
		WithArgs(2).
		WillReturnRows(sqlmock.NewRows([]string{"observation", "last_seen", "observation_id"}).
			AddRow(raw, at, "hist-1").AddRow(raw, at.Add(-time.Minute), "hist-0"))

	firstCur, err := store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{View: "history", Sort: "confidence_desc", Limit: 1})
	if err != nil || !firstCur.Page.HasMore || firstCur.Page.NextCursor == nil {
		t.Fatalf("unexpected history cursor first page: %+v %v", firstCur, err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("FROM recent WHERE (confidence,last_seen,observation_id)<($1,$2,$3) ORDER BY confidence DESC,last_seen DESC,observation_id DESC LIMIT $4")).
		WithArgs(88, at, "hist-1", 2).
		WillReturnRows(sqlmock.NewRows([]string{"observation", "last_seen", "observation_id"}).
			AddRow(raw, at.Add(-time.Minute), "hist-0"))

	secondCur, err := store.ListSharedBehavior(context.Background(), SharedBehaviorQuery{View: "history", Sort: "confidence_desc", Limit: 1, Cursor: *firstCur.Page.NextCursor})
	if err != nil || len(secondCur.Items) != 1 || secondCur.Page.HasMore {
		t.Fatalf("unexpected history cursor second page: %+v %v", secondCur, err)
	}
	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestGetSharedBehaviorFindsLatestActiveObservationAndMatchesTrafficGate(t *testing.T) {
	t.Run("old snapshot resolves latest active observation id for same ip", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		store := &PostgresStore{db: db}
		now := time.Now().UTC()
		raw := `{"observation_id":"obs-old","sensor_id":"sensor-a","campus_id":"ncu","access_domain":"mirror","ip":"210.35.150.93","status":"confirmed","confidence":95,"signal_groups":["router_identity"],"confirmation_basis":"authenticated_router","reasons":[],"conflicts":[],"coverage_state":"verified","rule_version":"` + sharedaccess.BehaviorRuleVersion + `","first_seen":"` + now.Add(-5*time.Minute).Format(time.RFC3339) + `","last_seen":"` + now.Add(-2*time.Minute).Format(time.RFC3339) + `","window_start":"` + now.Add(-5*time.Minute).Format(time.RFC3339) + `","window_end":"` + now.Add(-2*time.Minute).Format(time.RFC3339) + `","expires_at":"` + now.Add(time.Hour).Format(time.RFC3339) + `","router":{},"score_components":[],"feature_samples":{},"event_ids":[]}`
		mock.ExpectQuery("sensor_id,campus_id,access_domain,host\\(ip\\)").
			WithArgs("obs-old").
			WillReturnRows(sqlmock.NewRows([]string{"observation", "sensor_id", "campus_id", "access_domain", "ip", "current", "window_start", "window_end", "expires_at"}).
				AddRow([]byte(raw), "sensor-a", "ncu", "mirror", "210.35.150.93", false, now.Add(-5*time.Minute), now.Add(-2*time.Minute), now.Add(time.Hour)))
		mock.ExpectQuery("FROM shared_behavior_observation_history h").
			WithArgs("sensor-a", "ncu", "mirror", "210.35.150.93").
			WillReturnRows(sqlmock.NewRows([]string{"status", "confidence", "signal_groups", "coverage_state", "rule_version", "observed_at", "created_at"}))
		mock.ExpectQuery("SELECT observation_id FROM shared_behavior_observations WHERE").
			WithArgs("sensor-a", "ncu", "mirror", "210.35.150.93").
			WillReturnRows(sqlmock.NewRows([]string{"observation_id"}).AddRow("obs-latest"))

		detail, found, err := store.GetSharedBehavior(context.Background(), "obs-old")
		if err != nil || !found {
			t.Fatalf("detail found=%t err=%v", found, err)
		}
		if detail.Current {
			t.Fatalf("expected rotated snapshot current=false")
		}
		if detail.LatestActiveObservationID != "obs-latest" {
			t.Fatalf("expected latest_active_observation_id=obs-latest, got %q", detail.LatestActiveObservationID)
		}
		if err = mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("authenticated_router without outlet_evidence json stays current", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		store := &PostgresStore{db: db}
		now := time.Now().UTC()
		raw := `{"observation_id":"obs-auth-router","sensor_id":"sensor-a","campus_id":"ncu","access_domain":"mirror","ip":"210.35.150.94","status":"confirmed","confidence":95,"signal_groups":["router_identity"],"confirmation_basis":"authenticated_router","reasons":[],"conflicts":[],"coverage_state":"verified","rule_version":"` + sharedaccess.BehaviorRuleVersion + `","first_seen":"` + now.Add(-4*time.Minute).Format(time.RFC3339) + `","last_seen":"` + now.Add(-time.Minute).Format(time.RFC3339) + `","window_start":"` + now.Add(-4*time.Minute).Format(time.RFC3339) + `","window_end":"` + now.Add(-time.Minute).Format(time.RFC3339) + `","expires_at":"` + now.Add(time.Hour).Format(time.RFC3339) + `","router":{},"score_components":[],"feature_samples":{},"event_ids":[]}`
		mock.ExpectQuery("sensor_id,campus_id,access_domain,host\\(ip\\)").
			WithArgs("obs-auth-router").
			WillReturnRows(sqlmock.NewRows([]string{"observation", "sensor_id", "campus_id", "access_domain", "ip", "current", "window_start", "window_end", "expires_at"}).
				AddRow([]byte(raw), "sensor-a", "ncu", "mirror", "210.35.150.94", true, now.Add(-4*time.Minute), now.Add(-time.Minute), now.Add(time.Hour)))
		mock.ExpectQuery("FROM shared_behavior_observation_history h").
			WithArgs("sensor-a", "ncu", "mirror", "210.35.150.94").
			WillReturnRows(sqlmock.NewRows([]string{"status", "confidence", "signal_groups", "coverage_state", "rule_version", "observed_at", "created_at"}))

		detail, found, err := store.GetSharedBehavior(context.Background(), "obs-auth-router")
		if err != nil || !found {
			t.Fatalf("detail found=%t err=%v", found, err)
		}
		if !detail.Current || detail.LatestActiveObservationID != "" {
			t.Fatalf("expected current=true with empty latest_active_observation_id, got current=%t latest=%q", detail.Current, detail.LatestActiveObservationID)
		}
		if err = mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}
