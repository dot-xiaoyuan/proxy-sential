package store

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"proxy-sentinel/internal/fingerprint"
)

func TestRecognitionSummaryIsPreparedFromSameCatalogSemantics(t *testing.T) {
	items := []EndpointDeviceInventory{
		{EndpointID: "first", Vendor: "Dell", VendorConfidence: .9, Brand: "Dell", BrandConfidence: .9,
			Model: "OptiPlex", ModelConfidence: .9, DeviceType: "desktop", DeviceTypeConfidence: .9,
			OSFamily: "Windows", OSFamilyConfidence: .9},
		{EndpointID: "second", Vendor: "Dell", VendorConfidence: .9, Brand: "Dell", BrandConfidence: .9,
			Model: "OptiPlex", ModelConfidence: .9, DeviceType: "desktop", DeviceTypeConfidence: .9,
			ConflictDimensions: []string{"brand"}},
	}
	summary := summarizeRecognitionCatalog(items)
	if summary.TotalEndpoints != 2 || summary.Coverage["vendor"].Known != 2 || summary.Coverage["brand"].Known != 1 ||
		summary.Coverage["device_type"].Known != 2 || len(summary.TopModels) != 1 || summary.TopModels[0].Count != 2 ||
		len(summary.TopTypeBrands) != 1 || summary.TopTypeBrands[0].Count != 1 {
		t.Fatalf("prepared summary changed recognition rules: %+v", summary)
	}
}

func TestRecognitionSummarySnapshotRequiresFreshPrewarm(t *testing.T) {
	store := &PostgresStore{}
	ctx := context.WithValue(context.Background(), domainReadKey{}, domainReadSnapshot{version: "active", enabled: true})
	key := "active:true:" + fingerprint.Default().Version()
	store.recognitionCatalog.entries = map[string]*recognitionCatalogEntry{key: {loading: make(chan struct{})}}
	if _, _, err := store.endpointRecognitionSummarySnapshot(ctx); err == nil || !strings.Contains(err.Error(), "not prepared") {
		t.Fatalf("cold summary was not marked unprepared: %v", err)
	}
	store = &PostgresStore{}
	store.recognitionCatalog.entries = map[string]*recognitionCatalogEntry{
		key: {summary: DeviceRecognitionSummary{TotalEndpoints: 4}, summaryReady: true, asOf: time.Now().Add(-recognitionCatalogStaleLimit - time.Second), loading: make(chan struct{})},
	}
	if _, _, err := store.endpointRecognitionSummarySnapshot(ctx); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("stale summary was returned as current: %v", err)
	}
	store.recognitionCatalog.entries[key].asOf = time.Now()
	store.recognitionCatalog.entries[key].loading = nil
	summary, _, err := store.endpointRecognitionSummarySnapshot(ctx)
	if err != nil || summary.TotalEndpoints != 4 {
		t.Fatalf("prepared summary unavailable: %+v, err=%v", summary, err)
	}
}

func TestRecognitionSummaryDegradesWhenClickHouseFails(t *testing.T) {
	chServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "clickhouse timeout", http.StatusGatewayTimeout)
	}))
	defer chServer.Close()

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	chStore, err := NewClickHouseStore(ClickHouseOptions{DSN: chServer.URL, RequestTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}

	pg := &PostgresStore{db: db}
	key := "active:true:" + fingerprint.Default().Version()
	pg.recognitionCatalog.entries = map[string]*recognitionCatalogEntry{
		key: {
			summary: DeviceRecognitionSummary{
				TotalEndpoints: 120,
				Coverage:       map[string]RecognitionCoverage{"device_type": {Known: 100, Rate: 100.0 / 120.0}},
				TopTypeBrands:  []RecognitionTypeBrandCount{{DeviceType: "mobile", Brand: "Apple", Count: 60}},
			},
			summaryReady: true,
			asOf:         time.Now(),
		},
	}

	mock.ExpectQuery(`SELECT last_error FROM domain_recognition_state WHERE singleton`).
		WillReturnRows(sqlmock.NewRows([]string{"last_error"}))

	s := &DBStore{pg: pg, ch: chStore}
	ctx := context.WithValue(context.Background(), domainReadKey{}, domainReadSnapshot{version: "active", enabled: true})
	summary, err := s.GetDeviceRecognitionSummary(ctx, "active")
	if err != nil {
		t.Fatalf("expected ClickHouse error to degrade gracefully, got: %v", err)
	}
	if summary.TotalEndpoints != 120 || len(summary.TopTypeBrands) != 1 || summary.Coverage["device_type"].Known != 100 {
		t.Fatalf("unexpected degraded summary: %+v", summary)
	}
}

func TestLoadEndpointRecognitionSummarySQL(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	mock.ExpectQuery(`(?s)WITH base AS MATERIALIZED.*FROM endpoint_inventory_lookup i\s+WHERE i\.last_seen >= \$1.*counts AS.*FROM counts c`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"total", "brand_known", "inferred", "model", "type", "os", "eco", "type_brands", "brands", "os_list", "auth_online_endpoints", "auth_online_accounts"}).
			AddRow(
				20097, 6200, 1100, 1800, 4092, 5900, 3200,
				[]byte(`[{"device_type":"desktop","brand":"unknown","count":2736},{"device_type":"printer","brand":"HP","count":332},{"device_type":"router","brand":"TP-Link","count":457},{"device_type":"mobile","brand":"Apple","count":120}]`),
				[]byte(`[{"brand":"Apple","count":1200},{"brand":"HP","count":332}]`),
				[]byte(`[{"os":"Windows","count":4100},{"os":"iOS","count":464}]`),
				11200, 9500,
			))

	s := &PostgresStore{db: db}
	summary, err := s.loadEndpointRecognitionSummarySQL(context.Background(), "15m")
	if err != nil {
		t.Fatalf("loadEndpointRecognitionSummarySQL failed: %v", err)
	}
	if summary.TotalEndpoints != 20097 || summary.Coverage["device_type"].Known != 4092 ||
		summary.Coverage["os_family"].Known != 5900 || len(summary.TopTypeBrands) != 4 ||
		len(summary.TopBrands) != 2 || len(summary.TopOS) != 2 {
		t.Fatalf("unexpected sql summary: %+v", summary)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestWarmEndpointRecognitionCatalogUsesSQLWithoutV1Flag(t *testing.T) {
	t.Setenv("PROXY_SENTINEL_RECOGNITION_SUMMARY_V1", "")
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	mock.ExpectQuery(`SELECT active_version,enabled FROM domain_recognition_state WHERE singleton`).
		WillReturnRows(sqlmock.NewRows([]string{"active_version", "enabled"}).AddRow("v-live", true))
	mock.ExpectQuery(`(?s)WITH base AS MATERIALIZED.*FROM endpoint_inventory_lookup i\s+WHERE i\.last_seen >= \$1.*counts AS.*FROM counts c`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"total", "brand_known", "inferred", "model", "type", "os", "eco", "type_brands", "brands", "os_list", "auth_online_endpoints", "auth_online_accounts"}).
			AddRow(
				20034, 111, 3119, 103, 4084, 356, 0,
				[]byte(`[{"device_type":"desktop","brand":"unknown","count":2736},{"device_type":"printer","brand":"HP","count":332}]`),
				[]byte(`[{"brand":"HP","count":332}]`),
				[]byte(`[{"os":"Windows","count":300}]`),
				12345, 9876,
			))

	s := &PostgresStore{db: db}
	if err := s.WarmEndpointRecognitionCatalog(context.Background()); err != nil {
		t.Fatalf("WarmEndpointRecognitionCatalog failed: %v", err)
	}
	ctx := context.WithValue(context.Background(), domainReadKey{}, domainReadSnapshot{version: "v-live", enabled: true})
	summary, _, err := s.endpointRecognitionSummarySnapshot(ctx)
	if err != nil {
		t.Fatalf("endpointRecognitionSummarySnapshot failed after warm: %v", err)
	}
	if summary.TotalEndpoints != 20034 || summary.AuthOnlineEndpoints != 12345 || summary.AuthOnlineAccounts != 9876 || summary.Coverage["device_type"].Known != 4084 || len(summary.TopTypeBrands) != 2 {
		t.Fatalf("unexpected warmed summary: %+v", summary)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRecognitionSummaryColdWindowWaitsForSQLFill(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	mock.ExpectQuery(`(?s)WITH base AS MATERIALIZED.*FROM endpoint_inventory_lookup i\s+WHERE i\.last_seen >= \$1.*counts AS.*FROM counts c`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"total", "brand_known", "inferred", "model", "type", "os", "eco", "type_brands", "brands", "os_list", "auth_online_endpoints", "auth_online_accounts"}).
			AddRow(
				8120, 420, 1200, 310, 5600, 4900, 0,
				[]byte(`[{"device_type":"mobile","brand":"Apple","count":2100}]`),
				[]byte(`[{"brand":"Apple","count":2100}]`),
				[]byte(`[{"os":"iOS","count":2100}]`),
				6400, 5800,
			))

	s := &PostgresStore{db: db}
	ctx := context.WithValue(context.Background(), domainReadKey{}, domainReadSnapshot{version: "v-live", enabled: true})
	summary, _, err := s.endpointRecognitionSummarySnapshotForWindow(ctx, "1h")
	if err != nil {
		t.Fatalf("cold 1h window should wait briefly and succeed on first request, got err=%v", err)
	}
	if summary.TotalEndpoints != 8120 || summary.Coverage["device_type"].Known != 5600 {
		t.Fatalf("unexpected cold 1h summary: %+v", summary)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeAndLoadRecognitionSummaryAllWindow(t *testing.T) {
	for _, valid := range []string{"", "10m", "15m", "1h", "24h", "7d", "30d", "all"} {
		if _, _, err := NormalizeRecognitionSummaryWindow(valid); err != nil {
			t.Fatalf("expected valid window %q, got err=%v", valid, err)
		}
	}
	if _, _, err := NormalizeRecognitionSummaryWindow("99d"); err == nil {
		t.Fatal("expected error for invalid window")
	}

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// all 窗口不限制 i.last_seen，无时间绑定参数，直接单表扫描 endpoint_inventory_lookup
	mock.ExpectQuery(`(?s)WITH base AS MATERIALIZED.*FROM endpoint_inventory_lookup i\s+\),.*counts AS.*FROM counts c`).
		WillReturnRows(sqlmock.NewRows([]string{"total", "brand_known", "inferred", "model", "type", "os", "eco", "type_brands", "brands", "os_list", "auth_online_endpoints", "auth_online_accounts"}).
			AddRow(47425, 111, 3119, 103, 8696, 356, 0, []byte(`[]`), []byte(`[]`), []byte(`[]`), 15200, 14100))

	s := &PostgresStore{db: db}
	summary, err := s.loadEndpointRecognitionSummarySQL(context.Background(), "all")
	if err != nil {
		t.Fatalf("all window SQL summary failed: %v", err)
	}
	if summary.TotalEndpoints != 47425 || summary.Coverage["device_type"].Known != 8696 {
		t.Fatalf("unexpected all window summary: %+v", summary)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestGetDeviceRecognitionSummaryMergesConcurrentClickHouseQueries(t *testing.T) {
	chServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := string(body)
		switch {
		case strings.Contains(q, "FROM normalized_events"):
			_, _ = io.WriteString(w, `{"source_event_type":"dns","event_count":800,"attributed_event_count":600,"mac_attributed_count":400}`+"\n"+
				`{"source_event_type":"dhcp","event_count":200,"attributed_event_count":150,"mac_attributed_count":200}`+"\n")
		case strings.Contains(q, "FROM domain_ecosystem_observations"):
			_, _ = io.WriteString(w, `{"matched":50,"attributed":35}`+"\n")
		default:
			http.Error(w, "unexpected query", http.StatusBadRequest)
		}
	}))
	defer chServer.Close()

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	chStore, err := NewClickHouseStore(ClickHouseOptions{DSN: chServer.URL, RequestTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}

	pg := &PostgresStore{db: db}
	key := "active:true:" + fingerprint.Default().Version()
	pg.recognitionCatalog.entries = map[string]*recognitionCatalogEntry{
		key: {
			summary: DeviceRecognitionSummary{
				TotalEndpoints: 100,
				Coverage:       map[string]RecognitionCoverage{"device_type": {Known: 80, Rate: 0.8}},
			},
			summaryReady: true,
			asOf:         time.Now(),
		},
	}

	mock.ExpectQuery(`SELECT last_error FROM domain_recognition_state WHERE singleton`).
		WillReturnRows(sqlmock.NewRows([]string{"last_error"}))

	s := &DBStore{pg: pg, ch: chStore}
	ctx := context.WithValue(context.Background(), domainReadKey{}, domainReadSnapshot{version: "active", enabled: true})
	summary, err := s.GetDeviceRecognitionSummary(ctx, "active")
	if err != nil {
		t.Fatalf("GetDeviceRecognitionSummary failed: %v", err)
	}
	if summary.EventCount != 1000 || summary.AttributedEventCount != 750 || summary.MACAttributedEventCount != 600 ||
		len(summary.Observability) != 2 || summary.EcosystemMatched != 50 || summary.EcosystemAttributed != 35 || summary.EcosystemUnattributed != 15 {
		t.Fatalf("unexpected concurrent ClickHouse aggregation: %+v", summary)
	}
}

func TestWarmEndpointRecognitionShortWindowEmptySkipsFullCatalogFallback(t *testing.T) {
	t.Setenv("PROXY_SENTINEL_RECOGNITION_SUMMARY_V1", "")
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	mock.ExpectQuery(`SELECT active_version,enabled FROM domain_recognition_state WHERE singleton`).
		WillReturnRows(sqlmock.NewRows([]string{"active_version", "enabled"}).AddRow("v-live", true))
	mock.ExpectQuery(`(?s)WITH base AS MATERIALIZED.*FROM endpoint_inventory_lookup i\s+WHERE i\.last_seen >= \$1.*counts AS.*FROM counts c`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"total", "brand_known", "inferred", "model", "type", "os", "eco", "type_brands", "brands", "os_list", "auth_online_endpoints", "auth_online_accounts"}).
			AddRow(0, 0, 0, 0, 0, 0, 0, []byte(`[]`), []byte(`[]`), []byte(`[]`), 0, 0))

	s := &PostgresStore{db: db}
	if err := s.WarmEndpointRecognitionCatalog(context.Background()); err != nil {
		t.Fatalf("empty 15m window must not fall back to full catalog scan, got err=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
