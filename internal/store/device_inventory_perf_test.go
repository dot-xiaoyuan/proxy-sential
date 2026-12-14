package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"proxy-sentinel/internal/fingerprint"
)

func TestPostgresStoreBackgroundPoolIsolationAndRouting(t *testing.T) {
	interactiveDB, interactiveMock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer interactiveDB.Close()

	bgDB, bgMock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer bgDB.Close()

	pg := &PostgresStore{db: interactiveDB, bgDB: bgDB}
	if pg.DB() != interactiveDB {
		t.Fatal("DB() must return interactive pool")
	}
	if pg.BackgroundDB() != bgDB {
		t.Fatal("BackgroundDB() must return isolated background pool")
	}
	if pg.queryDB(context.Background()) != interactiveDB {
		t.Fatal("default context must route to interactive pool")
	}
	if pg.queryDB(WithBackgroundPool(context.Background())) != bgDB {
		t.Fatal("background context must route to isolated background pool")
	}

	// 验证 WarmEndpointRecognitionSummaryWindow 实际走后台池（bgMock），不占用交互池（interactiveMock）。
	interactiveMock.ExpectQuery(`SELECT active_version,enabled FROM domain_recognition_state WHERE singleton`).
		WillReturnRows(sqlmock.NewRows([]string{"active_version", "enabled"}).AddRow("v-iso", true))
	bgMock.ExpectQuery(`(?s)WITH base AS MATERIALIZED.*FROM endpoint_inventory_lookup i\s+WHERE i\.last_seen >= \$1.*counts AS.*FROM counts c`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"total", "brand_known", "inferred", "model", "type", "os", "eco", "type_brands", "brands", "os_list", "auth_online_endpoints", "auth_online_accounts"}).
			AddRow(12, 8, 2, 4, 10, 9, 1, []byte(`[]`), []byte(`[]`), []byte(`[]`), 7, 6))

	if err := pg.WarmEndpointRecognitionSummaryWindow(context.Background(), "24h"); err != nil {
		t.Fatalf("WarmEndpointRecognitionSummaryWindow err=%v", err)
	}
	if err := interactiveMock.ExpectationsWereMet(); err != nil {
		t.Fatalf("interactive pool expectations: %v", err)
	}
	if err := bgMock.ExpectationsWereMet(); err != nil {
		t.Fatalf("background pool expectations: %v", err)
	}

	// 单池模式回退验证：未配置 bgDB 时 BackgroundDB 与 WithBackgroundPool 均回退至主池。
	single := &PostgresStore{db: interactiveDB}
	if single.BackgroundDB() != interactiveDB || single.queryDB(WithBackgroundPool(context.Background())) != interactiveDB {
		t.Fatal("single-pool store must fall back to primary db")
	}
}

func TestNewPostgresStoreSplitsPoolsWhenBackgroundLimitConfigured(t *testing.T) {
	s, err := NewPostgresStore(PostgresOptions{
		DSN:                     "postgres://user:pass@127.0.0.1:5432/testdb?sslmode=disable",
		InteractiveMaxOpenConns: 14,
		BackgroundMaxOpenConns:  10,
	})
	if err != nil {
		t.Fatalf("NewPostgresStore err=%v", err)
	}
	defer s.Close()
	if s.DB() == nil || s.BackgroundDB() == nil {
		t.Fatal("expected both interactive and background pools")
	}
	if s.DB() == s.BackgroundDB() {
		t.Fatal("expected distinct *sql.DB pools when BackgroundMaxOpenConns > 0")
	}
	if got := s.DB().Stats().MaxOpenConnections; got != 14 {
		t.Fatalf("interactive max open=%d, want 14", got)
	}
	if got := s.BackgroundDB().Stats().MaxOpenConnections; got != 10 {
		t.Fatalf("background max open=%d, want 10", got)
	}
}

func TestDeviceInventoryUpdatingDegradesGracefullyOnProbeError(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	s := &PostgresStore{db: db}
	now := time.Now().UTC()

	// 第 1 次请求：主列表正常，但角标探针超时报错 -> 整页必须成功返回 200 且 ReadModelUpdating=false。
	mock.ExpectQuery(`SELECT bootstrap_complete,last_error,last_success_at,updated_at FROM endpoint_state_watermark`).
		WillReturnRows(sqlmock.NewRows([]string{"complete", "error", "success", "at"}).AddRow(true, "", now, now))
	raw, _ := json.Marshal(DeviceInventoryListItem{EndpointID: "mac:aa:bb:cc:dd:ee:01", CurrentIP: "10.0.0.1"})
	mock.ExpectQuery(`SELECT i\.list_item,i\.updated_at FROM endpoint_inventory_lookup i`).
		WithArgs(21, 0).
		WillReturnRows(sqlmock.NewRows([]string{"list_item", "updated_at"}).AddRow(raw, now)).
		RowsWillBeClosed()
	mock.ExpectQuery(`SELECT EXISTS\(SELECT 1 FROM endpoint_recognition_jobs WHERE processed_generation < dirty_generation LIMIT 1\)`).
		WillReturnError(context.DeadlineExceeded)

	page, err := s.ListDeviceInventory(context.Background(), Query{Limit: 20, InventorySkipMetadata: true})
	if err != nil {
		t.Fatalf("probe timeout must degrade gracefully instead of failing list: %v", err)
	}
	if len(page.Items) != 1 || page.ReadModelUpdating {
		t.Fatalf("unexpected degraded page: items=%d updating=%v", len(page.Items), page.ReadModelUpdating)
	}

	// 退避窗口内再次请求不再打库探针。
	mock.ExpectQuery(`SELECT bootstrap_complete,last_error,last_success_at,updated_at FROM endpoint_state_watermark`).
		WillReturnRows(sqlmock.NewRows([]string{"complete", "error", "success", "at"}).AddRow(true, "", now, now))
	mock.ExpectQuery(`SELECT i\.list_item,i\.updated_at FROM endpoint_inventory_lookup i`).
		WithArgs(21, 0).
		WillReturnRows(sqlmock.NewRows([]string{"list_item", "updated_at"}).AddRow(raw, now)).
		RowsWillBeClosed()

	page2, err := s.ListDeviceInventory(context.Background(), Query{Limit: 20, InventorySkipMetadata: true})
	if err != nil || page2.ReadModelUpdating {
		t.Fatalf("backoff cached request failed: page=%+v err=%v", page2, err)
	}

	// 验证一旦探测成功为 true，后续过期若再遇 DB 抖动则返回上次缓存值 true 而不抛错。
	s.inventoryStatus.expiresAt = time.Now().Add(-time.Second)
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	mock.ExpectQuery(`SELECT EXISTS\(SELECT 1 FROM endpoint_recognition_jobs WHERE processed_generation < dirty_generation LIMIT 1\)`).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
	if updating, err := s.deviceInventoryUpdating(context.Background(), conn); err != nil || !updating {
		t.Fatalf("expected updating=true, got updating=%v err=%v", updating, err)
	}
	s.inventoryStatus.expiresAt = time.Now().Add(-time.Second)
	mock.ExpectQuery(`SELECT EXISTS\(SELECT 1 FROM endpoint_recognition_jobs WHERE processed_generation < dirty_generation LIMIT 1\)`).
		WillReturnError(errors.New("transient io stall"))
	if updating, err := s.deviceInventoryUpdating(context.Background(), conn); err != nil || !updating {
		t.Fatalf("expected cached fallback updating=true on transient error, got updating=%v err=%v", updating, err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestBuildEndpointStateMaterializesFilterAndConfidenceColumns(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name           string
		item           EndpointDeviceInventory
		summaryBrand   string
		summaryOS      string
		summaryRole    string
		summaryEco     string
		wantBrand      string
		wantOS         string
		wantRole       string
		wantEco        string
		wantScore      float64
		wantTier       int16
	}{
		{
			name: "high_confidence_from_device_type",
			item: EndpointDeviceInventory{
				DeviceType: "Mobile", DeviceTypeConfidence: 0.92,
				Brand: "Apple", BrandConfidence: 0.80,
				OSFamily: "iOS", OSFamilyConfidence: 0.90,
			},
			summaryBrand: "Apple", summaryOS: "iOS", summaryRole: "mobile", summaryEco: "apple",
			wantBrand: "Apple", wantOS: "iOS", wantRole: "mobile", wantEco: "apple",
			wantScore: 0.92, wantTier: 3,
		},
		{
			name: "medium_confidence_from_brand_inference_with_conflict",
			item: EndpointDeviceInventory{
				Brand: "unknown", RecognitionConflict: true,
				BrandInference: &fingerprint.BrandInference{Status: "inferred", Brand: "Huawei", Confidence: 0.72},
				OSFamily:       "Android", OSFamilyConfidence: 0.50,
			},
			wantBrand: "Huawei", wantOS: "unknown", wantRole: "unknown", wantEco: "",
			wantScore: 0.72, wantTier: 2,
		},
		{
			name: "low_confidence_from_os_family_and_brand_reference",
			item: EndpointDeviceInventory{
				DeviceType: "unknown", Brand: "未知",
				BrandReference: &fingerprint.BrandReference{Brand: "Xiaomi"},
				OSFamily:       "Android", OSFamilyConfidence: 0.45,
			},
			wantBrand: "Xiaomi", wantOS: "Android", wantRole: "unknown", wantEco: "",
			wantScore: 0.45, wantTier: 1,
		},
		{
			name:      "unidentified_defaults_non_empty_unknown",
			item:      EndpointDeviceInventory{},
			wantBrand: "unknown", wantOS: "unknown", wantRole: "unknown", wantEco: "",
			wantScore: 0, wantTier: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.item)
			if err != nil {
				t.Fatal(err)
			}
			row, err := buildEndpointState(endpointStateInput{
				ID:             "mac:00:11:22:33:44:55",
				MAC:            "00:11:22:33:44:55",
				Item:           raw,
				FilterBrand:    tc.summaryBrand,
				FilterOSFamily: tc.summaryOS,
				DeviceRole:     tc.summaryRole,
				EcosystemHint:  tc.summaryEco,
			}, now)
			if err != nil {
				t.Fatal(err)
			}
			if row.FilterBrand != tc.wantBrand || row.FilterOSFamily != tc.wantOS || row.DeviceRole != tc.wantRole ||
				row.EcosystemHint != tc.wantEco || row.ConfidenceScore != tc.wantScore || row.ConfidenceTier != tc.wantTier {
				t.Fatalf("got=(brand=%q os=%q role=%q eco=%q score=%v tier=%d) want=(%q %q %q %q %v %d)",
					row.FilterBrand, row.FilterOSFamily, row.DeviceRole, row.EcosystemHint, row.ConfidenceScore, row.ConfidenceTier,
					tc.wantBrand, tc.wantOS, tc.wantRole, tc.wantEco, tc.wantScore, tc.wantTier)
			}
		})
	}
}

func TestDeviceInventorySingleTableSQLHasNoRedundantJoins(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := &PostgresStore{db: db}
	now := time.Now().UTC()

	mock.ExpectQuery(`SELECT bootstrap_complete,last_error,last_success_at,updated_at FROM endpoint_state_watermark`).
		WillReturnRows(sqlmock.NewRows([]string{"complete", "error", "success", "at"}).AddRow(true, "", now, now))
	mock.ExpectQuery(`SELECT DISTINCT coalesce\(nullif\(i\.filter_brand,''\),'unknown'\),coalesce\(nullif\(i\.filter_os_family,''\),'unknown'\),0::bigint FROM endpoint_inventory_lookup i WHERE i\.last_seen >= \$1 AND i\.last_seen <= \$2`).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"brand", "os", "count"}).AddRow("Apple", "iOS", 0)).
		RowsWillBeClosed()
	mock.ExpectQuery(`(?s)^WITH active_routers AS MATERIALIZED .*SELECT count\(\*\) FROM endpoint_inventory_lookup i WHERE i\.last_seen >= \$1 AND i\.last_seen <= \$2 AND lower\(i\.filter_brand\)=lower\(\$3\) AND lower\(i\.filter_os_family\)=lower\(\$4\) AND lower\(i\.ecosystem_hint\)=lower\(\$5\) AND coalesce\(nullif\(lower\(i\.device_role\),''\),'unknown'\) IN \(\$6,\$7\) AND \(i\.confidence_score >= 0\.85 OR`).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), "apple", "ios", "apple", "mobile", "unknown").
		WillReturnRows(sqlmock.NewRows([]string{"total"}).AddRow(3))

	page, err := s.ListDeviceInventory(context.Background(), Query{
		View:                  "recent",
		Window:                "24h",
		Brand:                 "apple",
		OSFamily:              "ios",
		Ecosystem:             "apple",
		DeviceType:            "mobile,unknown",
		ConfidenceLevel:       "high",
		InventoryMetadataOnly: true,
	})
	if err != nil || page.Page.Total != 3 {
		t.Fatalf("metadata with materialized filters failed: page=%+v err=%v", page, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestEndpointRouterEvidenceMatchesEndpointAndNormalizedMACVariants(t *testing.T) {
	db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(passthroughConverter{}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s := &PostgresStore{db: db}
	rows := sqlmock.NewRows([]string{
		"assessment_id", "endpoint_id", "mac", "role", "status", "confidence", "brand", "model", "sources",
	}).AddRow(
		"ra-1", "mac:11:22:33:44:55:66", "11:22:33:44:55:66",
		"router", "confirmed", 96, "ASUS", "RT-AX86U", []byte(`["ssdp","http"]`),
	).AddRow(
		"ra-2", "", "AA-BB-CC-DD-EE-FF",
		"access_point", "likely", 88, "TP-Link", "TL-XDR5480", []byte(`["mdns"]`),
	)
	mock.ExpectQuery(`(?s)FROM router_assessments r.*r\.endpoint_id = ANY\(\$1::text\[\]\).*regexp_replace\(lower\(r\.mac\), '\[\^0-9a-f\]', '', 'g'\) = ANY\(\$2::text\[\]\)`).
		WithArgs([]string{"mac:11:22:33:44:55:66", "mac:aa:bb:cc:dd:ee:ff"}, []string{"112233445566", "aabbccddeeff"}).
		WillReturnRows(rows)

	matched, err := s.EndpointRouterEvidence(context.Background(), []RouterEndpointLookup{
		{EndpointID: "mac:11:22:33:44:55:66", MAC: "11:22:33:44:55:66"},
		{EndpointID: "mac:aa:bb:cc:dd:ee:ff", MAC: "AA:BB:CC:DD:EE:FF"},
	})
	if err != nil {
		t.Fatalf("EndpointRouterEvidence err=%v", err)
	}
	if len(matched) != 2 {
		t.Fatalf("expected 2 matched endpoints, got %+v", matched)
	}
	if matched["mac:11:22:33:44:55:66"].Brand != "ASUS" || matched["mac:aa:bb:cc:dd:ee:ff"].Role != "access_point" {
		t.Fatalf("unexpected matched evidence: %+v", matched)
	}
	if strings.Contains(activeRoutersCTE(), "jsonb_array_elements_text") {
		t.Fatal("activeRoutersCTE must not use jsonb_array_elements_text")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
