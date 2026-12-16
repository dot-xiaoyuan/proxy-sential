package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"proxy-sentinel/internal/evidence"
)

func TestRouterObservationPageAlwaysSerializesHasMore(t *testing.T) {
	raw, err := json.Marshal(RouterAssessmentPage{Items: []evidence.RouterAssessment{}, Page: RouterAssessmentPageInfo{Limit: 20}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"has_more":false`) {
		t.Fatalf("last page must explicitly report has_more=false: %s", raw)
	}
}

func TestRouterObservationReportCountsDeviceWinners(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	mock.ExpectQuery(`WITH current_routers AS MATERIALIZED.*DISTINCT ON \(device_key\).*expires_at>now\(\).*ip IS NOT NULL.*active_router_fact.*role=\$1.*ORDER BY device_key,status_rank DESC`).
		WithArgs("router").
		WillReturnRows(sqlmock.NewRows([]string{"now", "candidate", "likely", "confirmed", "top_brands"}).
			AddRow(now, 12, 3, 1, []byte(`[{"brand":"TP-Link","count":9},{"brand":"Xiaomi","count":4}]`)))
	report, err := (&PostgresStore{db: db}).GetRouterObservationReport(context.Background())
	if err != nil || report.AsOf != now || report.Candidate != 12 || report.Likely != 3 || report.Confirmed != 1 ||
		!reflect.DeepEqual(report.TopBrands, []RouterBrandCount{{Brand: "TP-Link", Count: 9}, {Brand: "Xiaomi", Count: 4}}) {
		t.Fatalf("unexpected report: %+v err=%v", report, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAttachRouterSharedSummaryPopulatesDeviceTypesAndAction(t *testing.T) {
	db, mock, err := sqlmock.New(
		sqlmock.ValueConverterOption(sharedIdentityTestConverter{}),
		sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(expected, actual string) error {
			if strings.Contains(actual, "ORDER BY current DESC") {
				return fmt.Errorf("attachRouterSharedSummary 不得使用触发全 IP 历史扫表的 ORDER BY current DESC: %s", actual)
			}
			return sqlmock.QueryMatcherRegexp.Match(expected, actual)
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	obsRaw := `{"observation_id":"obs-1","sensor_id":"s1","ip":"10.1.1.10","status":"confirmed","confidence":95,"confirmation_basis":"authenticated_router","device_lower_bound":2,"known_device_count":2,"known_devices":[{"identity_id":"d1","brand":"Apple","model":"iPhone 15","device_type":"phone","observations":3},{"identity_id":"d2","brand":"Lenovo","model":"ThinkPad","device_type":"laptop","observations":2}]}`
	mock.ExpectQuery(`(?s)WITH current_hit AS MATERIALIZED.*WHERE current AND ip = ANY\(\$1::inet\[\]\).*FROM unnest\(\$1::inet\[\]\) AS u\(ip\).*NOT EXISTS \(SELECT 1 FROM current_hit c WHERE c\.ip = u\.ip\).*ORDER BY o\.last_seen DESC, o\.observation_id DESC\s*LIMIT 1`).
		WillReturnRows(sqlmock.NewRows([]string{"ip", "observation", "current"}).AddRow("10.1.1.10", []byte(obsRaw), true))
	mock.ExpectQuery(`FROM policy_decision_records`).
		WillReturnRows(sqlmock.NewRows([]string{"observation_id", "result", "evaluated_at", "policy_id", "planned_action", "mode", "execution_id", "delivery_status"}).
			AddRow("obs-1", "matched", at, "pol-1", "disconnect", "record_only", "exec-1", "record_only"))
	mock.ExpectQuery(`FROM enforcement_actions`).
		WillReturnRows(sqlmock.NewRows([]string{"action_id", "execution_id", "action_type", "status", "mode", "created_at"}).
			AddRow("act-1", "exec-1", "disconnect", "recorded", "record_only", at))

	items := []evidence.RouterAssessment{{AssessmentID: "ra-1", IP: "10.1.1.10", Status: "confirmed", Confidence: 92}}
	(&PostgresStore{db: db}).attachRouterSharedSummary(context.Background(), items)
	s := items[0].SharedSummary
	if s == nil || s.ObservationID != "obs-1" || s.DeviceTypeCounts["phone"] != 1 || s.DeviceTypeCounts["laptop"] != 1 || s.LatestActionType != "disconnect" || s.LatestActionMode != "record_only" {
		t.Fatalf("unexpected shared summary: %+v", s)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRouterObservationListUsesSeekAndLookahead(t *testing.T) {
	db, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(_, actual string) error {
		if !strings.Contains(actual, "WITH filtered AS NOT MATERIALIZED") || !strings.Contains(actual, "LIMIT 1") || strings.Contains(actual, "OVER(") || strings.Contains(actual, "count(*)") || strings.Contains(actual, " OFFSET ") {
			return fmt.Errorf("router list is not a seek query: %s", actual)
		}
		return nil
	})))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 11, 16, 1, 2, 3, 0, time.UTC)
	columns := []string{"assessment", "confidence", "assessment_id", "first_seen", "last_seen", "expires_at"}
	mock.ExpectQuery("list").WithArgs(2).WillReturnRows(sqlmock.NewRows(columns).
		AddRow([]byte(`{"assessment_id":"a","confidence":90}`), 90, "a", now.Add(-time.Hour), now, now.Add(time.Hour)).
		AddRow([]byte(`{"assessment_id":"b","confidence":80}`), 80, "b", now.Add(-time.Hour), now.Add(-time.Minute), now.Add(time.Hour)))
	store := &PostgresStore{db: db}
	query := RouterQuery{Role: "network", IncludeCandidates: true, Limit: 1}
	first, err := store.ListRouterObservations(context.Background(), query)
	if err != nil || len(first.Items) != 1 || first.Items[0].AssessmentID != "a" || !first.Page.HasMore || first.Page.NextCursor == nil || first.Page.Total != 0 {
		t.Fatalf("first seek page: %+v err=%v", first, err)
	}
	query.SeekCursor = *first.Page.NextCursor
	mock.ExpectQuery("list").WithArgs(90, now, "a", 2).WillReturnRows(sqlmock.NewRows(columns).
		AddRow([]byte(`{"assessment_id":"b","confidence":80}`), 80, "b", now.Add(-time.Hour), now.Add(-time.Minute), now.Add(time.Hour)))
	second, err := store.ListRouterObservations(context.Background(), query)
	if err != nil || len(second.Items) != 1 || second.Items[0].AssessmentID != "b" || second.Page.HasMore || second.Page.NextCursor != nil {
		t.Fatalf("second seek page: %+v err=%v", second, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRouterObservationSeekCursorScopesFilters(t *testing.T) {
	base := RouterQuery{Role: "router", Limit: 20}
	cursor := routerObservationCursor{Confidence: 82, LastSeen: time.Date(2026, 11, 16, 1, 2, 3, 0, time.UTC), AssessmentID: "router-a", Scope: routerObservationCursorScope(base)}
	encoded := encodeRouterObservationCursor(cursor)
	decoded, err := decodeRouterObservationCursor(encoded, routerObservationCursorScope(RouterQuery{Role: "router", Limit: 50}))
	if err != nil || decoded != cursor {
		t.Fatalf("same filters should accept cursor: cursor=%+v err=%v", decoded, err)
	}
	if _, err := decodeRouterObservationCursor(encoded, routerObservationCursorScope(RouterQuery{Role: "ap", Limit: 20})); err == nil {
		t.Fatal("cursor must reject another filter scope")
	}
	if _, err := decodeRouterObservationCursor("bad-cursor", cursor.Scope); err == nil {
		t.Fatal("malformed cursor must be rejected")
	}
}

func TestRouterWhereIncludesServerFilters(t *testing.T) {
	minimum, maximum, infrastructure := 60, 80, true
	where, args, err := routerWhere(RouterQuery{Keyword: "MSR", IP: "192.0.2.10", MAC: "AA:BB:CC:DD:EE:FF", VLAN: "120", Brand: "H3C", Model: "MSR3600", Role: "router", Status: "likely", Source: "software", ConfidenceMin: &minimum, ConfidenceMax: &maximum, FirstSeenFrom: "2026-09-24T00:00:00Z", FirstSeenTo: "2026-09-24T12:00:00Z", LastSeenFrom: "2026-09-24T01:00:00Z", LastSeenTo: "2026-09-24T13:00:00Z", Infrastructure: &infrastructure})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{"expires_at>now()", "ip IS NOT NULL", "brand_reference_only=false", "assessment_id ILIKE", "ip=", "lower(mac)", "ANY(vlans)", "lower(brand)", "lower(model)", "role=", "status=", "ANY(sources)", effectiveRouterConfidenceSQL + " >=", effectiveRouterConfidenceSQL + " <=", "infrastructure=", "first_seen >=", "last_seen <="} {
		if !strings.Contains(where, fragment) {
			t.Fatalf("missing %q in %s", fragment, where)
		}
	}
	if len(args) != 16 {
		t.Fatalf("unexpected args: %#v", args)
	}
}

func TestRouterWhereDefaultsToAddressedRoutersOnly(t *testing.T) {
	where, args, err := routerWhere(RouterQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{"ip IS NOT NULL", "brand_reference_only=false", "role='router'", "status IN('likely','confirmed')", "active_router_fact.expires_at>now()", "COALESCE(active_router_fact.data->>'brand_reference_only','false')='false'", "active_router_fact.data->>'role'='router'"} {
		if !strings.Contains(where, fragment) {
			t.Fatalf("missing default precision filter %q in %s", fragment, where)
		}
	}
	if len(args) != 0 {
		t.Fatalf("unexpected default args: %#v", args)
	}
}

func TestRouterWhereAllowsExplicitAccessPointRole(t *testing.T) {
	where, args, err := routerWhere(RouterQuery{Role: "ap"})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{"role=", "active_router_fact.data->>'role'='ap'", "status IN('likely','confirmed')"} {
		if !strings.Contains(where, fragment) {
			t.Fatalf("missing explicit AP filter %q in %s", fragment, where)
		}
	}
	if len(args) != 1 || args[0] != "ap" {
		t.Fatalf("unexpected AP args: %#v", args)
	}
}

func TestRouterWhereCanIncludeCurrentCandidates(t *testing.T) {
	where, _, err := routerWhere(RouterQuery{Role: "router", IncludeCandidates: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(where, "status IN('likely','confirmed')") {
		t.Fatalf("candidate-inclusive query must not hide candidates: %s", where)
	}
}

func TestRouterWhereFiltersCurrentExactAuthenticationBindings(t *testing.T) {
	value := true
	where, args, err := routerWhere(RouterQuery{HasAuthBinding: &value})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{"account_identity_session_projection", "account_identity_projection_sources", "account_sessions", "router_assessments.endpoint_id IN", "regexp_replace(lower(router_assessments.mac)", "auth_session.ended_at IS NULL"} {
		if !strings.Contains(where, fragment) {
			t.Fatalf("missing exact authentication binding predicate %q in %s", fragment, where)
		}
	}
	if len(args) != 0 {
		t.Fatalf("authentication filter must not change positional arguments: %#v", args)
	}
}

func TestRouterWhereRejectsInvalidTime(t *testing.T) {
	if _, _, err := routerWhere(RouterQuery{FirstSeenFrom: "yesterday"}); err == nil {
		t.Fatal("expected invalid RFC3339 time to fail")
	}
}

func TestRouterObservationMigrationIsAdditiveAndIndexed(t *testing.T) {
	path := filepath.Join("..", "..", "migrations", "postgres", "059_router_observations.sql")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sql := string(body)
	for _, fragment := range []string{"CREATE TABLE IF NOT EXISTS router_rule_versions", "CREATE TABLE IF NOT EXISTS router_evidence_facts", "CREATE TABLE IF NOT EXISTS router_assessments", "CREATE TABLE IF NOT EXISTS router_assessment_history", "router_assessment_status_score", "router_assessment_sources", "router_assessment_vlans"} {
		if !strings.Contains(sql, fragment) {
			t.Fatalf("migration missing %q", fragment)
		}
	}
	for _, destructive := range []string{"DROP TABLE", "TRUNCATE", "DELETE FROM"} {
		if strings.Contains(strings.ToUpper(sql), destructive) {
			t.Fatalf("router observation migration must stay additive: found %s", destructive)
		}
	}
}

func TestRouterObservationSeekMigrationRejectsInvalidPrebuiltIndex(t *testing.T) {
	raw, err := os.ReadFile("../../migrations/postgres/252_router_assessment_list_seek.sql")
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, required := range []string{"router_assessment_list_seek", "IF EXISTS (SELECT 1 FROM public.router_assessments LIMIT 1)", "i.indisvalid", "i.indisready", "i.indislive", "i.indoption::text='3 3 0'", "i.indnkeyatts=3", "predicate IN", "RAISE EXCEPTION"} {
		if !strings.Contains(body, required) {
			t.Fatalf("seek migration does not validate %q", required)
		}
	}
}

func TestRouterSNMPSignalMigrationKeepsBoundedStreamAndBackfills(t *testing.T) {
	path := filepath.Join("..", "..", "migrations", "clickhouse", "033_router_snmp_signal.sql")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sql := string(body)
	for _, fragment := range []string{"router_signal_events_v1_mv", "source_event_type IN ('dhcp','software','lldp','cdp','ssdp','snmp')", "timestamp>=now()-INTERVAL 24 HOUR", "source_event_type='snmp'"} {
		if !strings.Contains(sql, fragment) {
			t.Fatalf("SNMP router stream migration missing %q", fragment)
		}
	}
	for _, destructive := range []string{"DROP TABLE", "TRUNCATE", "DELETE FROM"} {
		if strings.Contains(strings.ToUpper(sql), destructive) {
			t.Fatalf("SNMP router stream migration must not alter table data: found %s", destructive)
		}
	}
}

func TestRouterSNMPReplayMigrationOnlyRewindsRecognitionCursor(t *testing.T) {
	path := filepath.Join("..", "..", "migrations", "postgres", "085_router_snmp_replay.sql")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sql := strings.ToUpper(string(body))
	for _, fragment := range []string{"UPDATE ROUTER_RECOGNITION_STATE", "INTERVAL '24 HOURS'", "CURSOR_EVENT_ID=''", "LEASE_UNTIL='-INFINITY'", "NOT EXISTS", "SOURCE_FAMILY='SNMP_MANAGEMENT'"} {
		if !strings.Contains(sql, fragment) {
			t.Fatalf("SNMP replay migration missing %q", fragment)
		}
	}
	for _, destructive := range []string{"DELETE FROM", "DROP TABLE", "TRUNCATE"} {
		if strings.Contains(sql, destructive) {
			t.Fatalf("SNMP replay migration must preserve observations: found %s", destructive)
		}
	}
}

func TestEndpointRouterEvidenceMatchesByMACWhenAssessmentEndpointEmpty(t *testing.T) {
	db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(passthroughConverter{}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s := &PostgresStore{db: db}
	rows := sqlmock.NewRows([]string{
		"assessment_id", "endpoint_id", "mac", "role", "status", "confidence", "brand", "model", "sources",
	}).AddRow(
		"c4a7d374668bac72d36fb8c56255dd70", "", "f8:c9:03:8f:e5:ce",
		"router", "candidate", 35, "TP-Link", "TL-WDR5666", []byte(`["ssdp"]`),
	)
	mock.ExpectQuery(`(?s)FROM router_assessments r.*r\.endpoint_id = ANY\(\$1::text\[\]\).*regexp_replace\(lower\(r\.mac\), '\[\^0-9a-f\]', '', 'g'\) = ANY\(\$2::text\[\]\)`).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnRows(rows)

	matched, err := s.EndpointRouterEvidence(context.Background(), []RouterEndpointLookup{
		{EndpointID: "mac:f8:c9:03:8f:e5:ce", MAC: "f8:c9:03:8f:e5:ce"},
	})
	if err != nil {
		t.Fatalf("EndpointRouterEvidence err=%v", err)
	}
	ev, ok := matched["mac:f8:c9:03:8f:e5:ce"]
	if !ok {
		t.Fatalf("expected mac match when assessment endpoint_id is empty, got %+v", matched)
	}
	if ev.Brand != "TP-Link" || ev.Model != "TL-WDR5666" || ev.Role != "router" || !ev.ProtocolConfirmed || len(ev.Sources) != 1 || ev.Sources[0] != "ssdp" {
		t.Fatalf("unexpected router evidence: %+v", ev)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRouterWhereIncludeExpiredKeepsRoleEvidenceGuard(t *testing.T) {
	where, args, err := routerWhere(RouterQuery{IncludeExpired: true, IncludeCandidates: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(where, "expires_at>now()") {
		t.Fatalf("IncludeExpired=true 不应保留 expires_at>now() 过滤: %s", where)
	}
	for _, fragment := range []string{"ip IS NOT NULL", "brand_reference_only=false", "role='router'", "active_router_fact.conflict=false", "active_router_fact.exclusion=false", "active_router_fact.data->>'role'='router'"} {
		if !strings.Contains(where, fragment) {
			t.Fatalf("IncludeExpired=true 缺少角色证据保护条件 %q: %s", fragment, where)
		}
	}
	if len(args) != 0 {
		t.Fatalf("unexpected args: %#v", args)
	}
}

func TestListRouterObservationsByAccountUsesIndexedIdentityLookups(t *testing.T) {
	if strings.Contains(accountRouterIdentitiesSQL, "account_identity_session_projection") {
		t.Fatalf("accountRouterIdentitiesSQL 不得扫描无 account_id 索引的 account_identity_session_projection: %s", accountRouterIdentitiesSQL)
	}
	db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(passthroughConverter{}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	since := now.Add(-7 * 24 * time.Hour)
	infraFalse := false

	// 1. 按账号从三个已建索引来源收集终端标识与 MAC（并合并透传的 SeedEndpoints/SeedMACs）。
	mock.ExpectQuery(`(?s)FROM endpoint_inventory_accounts.*WHERE account_id=\$1.*FROM account_sessions.*WHERE account_id=\$1\s+AND started_at>=\$2.*FROM account_sessions.*WHERE account_id=\$1\s+AND ended_at IS NULL`).
		WithArgs("202600009999", since).
		WillReturnRows(sqlmock.NewRows([]string{"endpoint_id", "mac"}).
			AddRow("mac:9c:47:82:fa:15:fa", "").
			AddRow("", "AA-BB-CC-DD-EE-FF"))

	// 2. 走 router_assessment_identity 与 unnest+LATERAL(shared_device_profile_router_mac) 双索引查 router_assessments。
	assessmentCols := []string{"assessment", "confidence", "assessment_id", "first_seen", "last_seen", "expires_at"}
	mock.ExpectQuery(`(?s)WITH candidates AS \(.*endpoint_id=ANY\(\$1::text\[\]\).*FROM unnest\(\$2::text\[\]\) AS m\(mac_hex\)\s*JOIN LATERAL \(.*regexp_replace\(lower\(mac\),'\[\^0-9a-f\]','','g'\)=m\.mac_hex.*infrastructure=\$3.*last_seen >= \$4::timestamptz.*ORDER BY last_seen DESC\s*LIMIT 10.*\) r ON true.*DISTINCT ON \(device_key\).*LIMIT \$5`).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), false, since.Format(time.RFC3339), 31).
		WillReturnRows(sqlmock.NewRows(assessmentCols).
			AddRow([]byte(`{"assessment_id":"ra-hist-1","endpoint_id":"mac:9c:47:82:fa:15:fa","ip":"10.133.9.200","mac":"9c:47:82:fa:15:fa","brand":"TP-Link","model":"TL-XDR3010","status":"confirmed","confirmed_router":true,"confidence":92}`), 92, "ra-hist-1", now.Add(-48*time.Hour), now.Add(-36*time.Hour), now.Add(-12*time.Hour)))

	// 3. 依次附加在线认证会话（离线为空）、设备库标签、最新共享摘要。
	mock.ExpectQuery(`(?s)WITH projection AS`).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"document", "confirmed"}))
	mock.ExpectQuery(`(?s)FROM endpoint_recognition_summary`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"endpoint_id", "libs"}))
	mock.ExpectQuery(`(?s)FROM unnest\(\$1::inet\[\]\)`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"ip", "observation", "current"}))

	s := &PostgresStore{db: db}
	page, err := s.ListRouterObservations(context.Background(), RouterQuery{
		AccountID:         "202600009999",
		SeedEndpoints:     []string{"mac:11:22:33:44:55:66"},
		SeedMACs:          []string{"11:22:33:44:55:66"},
		LastSeenFrom:      since.Format(time.RFC3339),
		IncludeCandidates: true,
		IncludeExpired:    true,
		Infrastructure:    &infraFalse,
		Limit:             30,
	})
	if err != nil {
		t.Fatalf("ListRouterObservations by account err=%v", err)
	}
	if len(page.Items) != 1 || page.Items[0].AssessmentID != "ra-hist-1" || page.Items[0].Brand != "TP-Link" || len(page.Items[0].AuthBindings) != 0 {
		t.Fatalf("unexpected account router page: %+v", page)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListRouterObservationsByAccountEmptyIdentitiesSkipsAssessmentScan(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	since := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`(?s)FROM endpoint_inventory_accounts`).
		WithArgs("unknown-acct", since).
		WillReturnRows(sqlmock.NewRows([]string{"endpoint_id", "mac"}))

	page, err := (&PostgresStore{db: db}).ListRouterObservations(context.Background(), RouterQuery{
		AccountID:    "unknown-acct",
		LastSeenFrom: since.Format(time.RFC3339),
		Limit:        20,
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(page.Items) != 0 || page.Page.HasMore {
		t.Fatalf("expected empty page, got %+v", page)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListRouterObservationsByAccountUsesSeedMACWhenHistoryEmpty(t *testing.T) {
	db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(passthroughConverter{}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	since := now.Add(-7 * 24 * time.Hour)
	mock.ExpectQuery(`(?s)FROM endpoint_inventory_accounts`).
		WithArgs("fresh-online-acct", since).
		WillReturnRows(sqlmock.NewRows([]string{"endpoint_id", "mac"}))
	mock.ExpectQuery(`(?s)FROM unnest\(\$2::text\[\]\) AS m\(mac_hex\)\s*JOIN LATERAL`).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), since.Format(time.RFC3339), 21).
		WillReturnRows(sqlmock.NewRows([]string{"assessment", "confidence", "assessment_id", "first_seen", "last_seen", "expires_at"}).
			AddRow([]byte(`{"assessment_id":"ra-seed-1","ip":"10.133.9.201","mac":"68:db:54:2f:15:31","brand":"Phicomm","status":"likely","confidence":80}`), 80, "ra-seed-1", now.Add(-time.Hour), now, now.Add(23*time.Hour)))
	mock.ExpectQuery(`(?s)WITH projection AS`).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"document", "confirmed"}))
	mock.ExpectQuery(`(?s)FROM endpoint_recognition_summary`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"endpoint_id", "libs"}))
	mock.ExpectQuery(`(?s)FROM unnest\(\$1::inet\[\]\)`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"ip", "observation", "current"}))

	page, err := (&PostgresStore{db: db}).ListRouterObservations(context.Background(), RouterQuery{
		AccountID:      "fresh-online-acct",
		SeedMACs:       []string{"68:db:54:2f:15:31"},
		LastSeenFrom:   since.Format(time.RFC3339),
		IncludeExpired: true,
		Limit:          20,
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].AssessmentID != "ra-seed-1" {
		t.Fatalf("expected seed mac match, got %+v", page)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSharedFindingsAccountIndexMigrationIsAdditiveAndPartial(t *testing.T) {
	path := filepath.Join("..", "..", "migrations", "postgres", "275_shared_findings_account_index.sql")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sqlText := string(body)
	for _, fragment := range []string{
		"CREATE INDEX IF NOT EXISTS shared_findings_account_observed_idx",
		"ON shared_access_findings (account_id, observed_at DESC, observation_id DESC)",
		"WHERE account_id <> ''",
	} {
		if !strings.Contains(sqlText, fragment) {
			t.Fatalf("migration 275 missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"CONCURRENTLY", "DROP TABLE", "TRUNCATE", "DELETE FROM"} {
		// 仅检查非注释语句，避免注释提示误触发。
		for _, line := range strings.Split(sqlText, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "--") {
				continue
			}
			if strings.Contains(strings.ToUpper(trimmed), forbidden) {
				t.Fatalf("migration 275 statement must not contain %q: %s", forbidden, trimmed)
			}
		}
	}
}

func TestListRouterObservationsSkipEnrichmentFlags(t *testing.T) {
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	since := now.Add(-7 * 24 * time.Hour)
	assessmentCols := []string{"assessment", "confidence", "assessment_id", "first_seen", "last_seen", "expires_at"}

	t.Run("按账号查询开启全部 Skip 开关跳过所有附表查询", func(t *testing.T) {
		db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(passthroughConverter{}))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		mock.ExpectQuery(`(?s)FROM endpoint_inventory_accounts`).
			WithArgs("acct-fast", since).
			WillReturnRows(sqlmock.NewRows([]string{"endpoint_id", "mac"}).AddRow("mac:aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:01"))
		mock.ExpectQuery(`(?s)WITH candidates AS`).
			WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), since.Format(time.RFC3339), 21).
			WillReturnRows(sqlmock.NewRows(assessmentCols).
				AddRow([]byte(`{"assessment_id":"ra-skip-1","endpoint_id":"mac:aa:bb:cc:dd:ee:01","ip":"10.133.9.210","mac":"aa:bb:cc:dd:ee:01","brand":"TP-Link","status":"confirmed","confidence":92}`), 92, "ra-skip-1", now.Add(-2*time.Hour), now, now.Add(22*time.Hour)))

		// 不应再触发 auth bindings / endpoint_recognition_summary / shared_behavior_observations。
		page, err := (&PostgresStore{db: db}).ListRouterObservations(context.Background(), RouterQuery{
			AccountID:             "acct-fast",
			LastSeenFrom:          since.Format(time.RFC3339),
			IncludeExpired:        true,
			SkipAuthBindings:      true,
			SkipEndpointLibraries: true,
			SkipSharedSummary:     true,
			Limit:                 20,
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(page.Items) != 1 || page.Items[0].AssessmentID != "ra-skip-1" {
			t.Fatalf("unexpected page: %+v", page)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("按 IP 查询跳过 libraries 和 sharedSummary 仍保留 authBindings", func(t *testing.T) {
		db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(passthroughConverter{}))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		mock.ExpectQuery(`(?s)WITH filtered AS NOT MATERIALIZED`).
			WithArgs("10.133.9.211", since.Format(time.RFC3339), 21).
			WillReturnRows(sqlmock.NewRows(assessmentCols).
				AddRow([]byte(`{"assessment_id":"ra-skip-ip","endpoint_id":"mac:aa:bb:cc:dd:ee:02","ip":"10.133.9.211","mac":"aa:bb:cc:dd:ee:02","brand":"Xiaomi","status":"confirmed","confidence":90}`), 90, "ra-skip-ip", now.Add(-2*time.Hour), now, now.Add(22*time.Hour)))
		mock.ExpectQuery(`(?s)WITH projection AS`).
			WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg()).
			WillReturnRows(sqlmock.NewRows([]string{"document", "confirmed"}))

		page, err := (&PostgresStore{db: db}).ListRouterObservations(context.Background(), RouterQuery{
			IP:                    "10.133.9.211",
			LastSeenFrom:          since.Format(time.RFC3339),
			IncludeExpired:        true,
			SkipEndpointLibraries: true,
			SkipSharedSummary:     true,
			Limit:                 20,
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(page.Items) != 1 || page.Items[0].AssessmentID != "ra-skip-ip" {
			t.Fatalf("unexpected page: %+v", page)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSharedFindingsIPIndexMigrationIsAdditiveAndPartial(t *testing.T) {
	path := filepath.Join("..", "..", "migrations", "postgres", "276_shared_findings_ip_index.sql")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sqlText := string(body)
	for _, fragment := range []string{
		"CREATE INDEX IF NOT EXISTS shared_findings_ip_observed_idx",
		"ON shared_access_findings (ip, observed_at DESC, observation_id DESC)",
		"WHERE outcome IN ('confirmed', 'candidate', 'router_pending')",
	} {
		if !strings.Contains(sqlText, fragment) {
			t.Fatalf("migration 276 missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"CONCURRENTLY", "DROP TABLE", "TRUNCATE", "DELETE FROM"} {
		for _, line := range strings.Split(sqlText, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "--") {
				continue
			}
			if strings.Contains(strings.ToUpper(trimmed), forbidden) {
				t.Fatalf("migration 276 statement must not contain %q: %s", forbidden, trimmed)
			}
		}
	}
}
