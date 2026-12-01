package store

import (
	"context"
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

	mock.ExpectQuery(`SELECT\s+count\(\*\)`).
		WillReturnRows(sqlmock.NewRows([]string{"total", "brand_known", "inferred", "model", "type", "os", "eco"}).
			AddRow(43565, 6200, 1100, 1800, 8705, 5900, 3200))
	mock.ExpectQuery(`SELECT\s+coalesce\(nullif\(lower\(role\)`).
		WillReturnRows(sqlmock.NewRows([]string{"device_type", "brand", "cnt"}).
			AddRow("desktop", "unknown", 6500).
			AddRow("printer", "HP", 565).
			AddRow("router", "TP-Link", 513).
			AddRow("mobile", "Apple", 464))
	mock.ExpectQuery(`SELECT\s+coalesce\(nullif\(filter_brand`).
		WillReturnRows(sqlmock.NewRows([]string{"brand", "cnt"}).
			AddRow("Apple", 1200).
			AddRow("HP", 565))
	mock.ExpectQuery(`SELECT\s+os_family`).
		WillReturnRows(sqlmock.NewRows([]string{"os_family", "cnt"}).
			AddRow("Windows", 4100).
			AddRow("iOS", 464))

	s := &PostgresStore{db: db}
	summary, err := s.loadEndpointRecognitionSummarySQL(context.Background())
	if err != nil {
		t.Fatalf("loadEndpointRecognitionSummarySQL failed: %v", err)
	}
	if summary.TotalEndpoints != 43565 || summary.Coverage["device_type"].Known != 8705 ||
		summary.Coverage["os_family"].Known != 5900 || len(summary.TopTypeBrands) != 4 ||
		len(summary.TopBrands) != 2 || len(summary.TopOS) != 2 {
		t.Fatalf("unexpected sql summary: %+v", summary)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
