package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"github.com/DATA-DOG/go-sqlmock"
	"testing"
	"time"
)

func TestDeviceInventoryLightQueryOnlyReadsLimitPlusOneAndCachedStatus(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	s := &PostgresStore{db: db}
	now := time.Now().UTC()
	for request := 0; request < 2; request++ {
		mock.ExpectQuery(`SELECT bootstrap_complete,last_error,last_success_at,updated_at FROM endpoint_state_watermark`).WillReturnRows(sqlmock.NewRows([]string{"complete", "error", "success", "at"}).AddRow(true, "", now, now))
		rows := sqlmock.NewRows([]string{"list_item", "updated_at"})
		for i := 0; i < 21; i++ {
			raw, _ := json.Marshal(DeviceInventoryListItem{EndpointID: fmt.Sprintf("fixture-%d", i), CurrentIP: "192.0.2.1"})
			rows.AddRow(raw, now.Add(-time.Duration(i)*time.Second))
		}
		mock.ExpectQuery(`SELECT i.list_item,i.updated_at.*`).WithArgs(21, 0).WillReturnRows(rows).RowsWillBeClosed()
		if request == 0 {
			mock.ExpectQuery(`SELECT\s+EXISTS\(SELECT 1 FROM endpoint_recognition_jobs`).WillReturnRows(sqlmock.NewRows([]string{"updating"}).AddRow(true))
		}
		stages := map[string]bool{}
		page, err := s.ListDeviceInventory(WithDeviceInventoryTiming(context.Background(), func(stage string, _ time.Duration) { stages[stage] = true }), Query{Limit: 20, InventorySkipMetadata: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Items) != 20 || page.Page.Total != 0 || page.Page.NextCursor == nil || *page.Page.NextCursor == "20" {
			t.Fatalf("page: %+v", page)
		}
		if _, err := decodeInventoryCursor(Query{InventorySearchType: "all"}, *page.Page.NextCursor); err != nil {
			t.Fatalf("opaque cursor: %v", err)
		}
		if page.AsOf != now.Add(-19*time.Second).Format(time.RFC3339Nano) {
			t.Fatalf("sentinel changed freshness: %s", page.AsOf)
		}
		if stages["facets"] || stages["count"] || !stages["pool"] || !stages["page"] {
			t.Fatalf("stages: %+v", stages)
		}
	}
	// Any facet, count, per-terminal history or full catalog read would fail these strict expectations.
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceInventoryMetadataNeverReadsRowsOrHistories(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := &PostgresStore{db: db}
	mock.ExpectQuery(`SELECT bootstrap_complete,last_error,last_success_at,updated_at FROM endpoint_state_watermark`).WillReturnRows(sqlmock.NewRows([]string{"complete", "error", "success", "at"}).AddRow(true, "", time.Now(), time.Now()))
	mock.ExpectQuery(`SELECT coalesce\(nullif\(i\.filter_brand,''\),'unknown'\),coalesce\(nullif\(i\.filter_os_family,''\),'unknown'\),count\(\*\).*FROM endpoint_inventory_lookup i WHERE i\.last_seen >= \$1 AND i\.last_seen <= \$2 GROUP BY 1,2`).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"brand", "os", "count"}).AddRow("Dell", "Windows", 35000).AddRow("", "Windows", 1)).
		RowsWillBeClosed()
	page, err := s.ListDeviceInventory(context.Background(), Query{View: "recent", InventoryMetadataOnly: true})
	if err != nil || page.Page.Total != 35001 || len(page.Items) != 0 || page.AsOf == "" {
		t.Fatalf("metadata: %+v %v", page, err)
	}
	if len(page.Facets.Brands) != 2 || page.Facets.Brands[0] != "Dell" || page.Facets.Brands[1] != "unknown" ||
		len(page.Facets.OSFamilies) != 1 || page.Facets.OSFamilies[0] != "Windows" {
		t.Fatalf("facets: %+v", page.Facets)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceInventoryExactIPSearchIncludesCurrentSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query Query
	}{
		{"ipv4_recent", Query{Q: "10.157.2.191", InventorySearchType: "ip", View: "recent", Window: "24h", InventorySkipMetadata: true}},
		{"ipv6_history", Query{Q: "2001:db8::1", InventorySearchType: "ip", View: "history", InventorySkipMetadata: true}},
		{"all_search", Query{Q: "10.157.2.191", InventorySearchType: "all", InventorySkipMetadata: true}},
		{"source_filter", Query{SrcIP: "2001:db8::1", InventorySkipMetadata: true}},
		{"ipv4_metadata", Query{Q: "10.157.2.191", InventorySearchType: "ip", View: "recent", Window: "24h", InventoryMetadataOnly: true}},
		{"ipv6_metadata", Query{Q: "2001:db8::1", InventorySearchType: "all", View: "history", InventoryMetadataOnly: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			s := &PostgresStore{db: db}
			now := time.Now().UTC()
			mock.ExpectQuery(`SELECT bootstrap_complete,last_error,last_success_at,updated_at FROM endpoint_state_watermark`).WillReturnRows(sqlmock.NewRows([]string{"complete", "error", "success", "at"}).AddRow(true, "", now, now))
			// Exact IP lookups intentionally bypass the 15-minute recent time cutoff
			// so IP searches always bind $1 across both recent and history views.
			ipArg := `\$1`
			predicate := `.*h.ip=` + ipArg + `::inet.*s.ip=` + ipArg + `::inet.*candidate.current_ip=` + ipArg + `::inet.*JOIN LATERAL \(SELECT 1 FROM account_identity_session_projection p JOIN account_identity_projection_sources src.*p.ip=host\(` + ipArg + `::inet\).*src.observed_at>=now\(\).*LIMIT 1\) snapshot ON true WHERE candidate.current_ip=` + ipArg + `::inet`
			if tc.query.InventoryMetadataOnly {
				mock.ExpectQuery(`SELECT DISTINCT coalesce`).WillReturnRows(sqlmock.NewRows([]string{"brand", "os", "count"}).AddRow("Dell", "Windows", 0))
				mock.ExpectQuery(`(?s)SELECT count\(\*\)` + predicate).WillReturnRows(sqlmock.NewRows([]string{"total"}).AddRow(0))
			} else {
				mock.ExpectQuery(`(?s)SELECT i.list_item,i.updated_at` + predicate).WillReturnRows(sqlmock.NewRows([]string{"list_item", "updated_at"}))
				mock.ExpectQuery(`SELECT\s+EXISTS\(SELECT 1 FROM endpoint_recognition_jobs`).WillReturnRows(sqlmock.NewRows([]string{"updating"}).AddRow(false))
			}
			page, err := s.ListDeviceInventory(context.Background(), tc.query)
			if err != nil || len(page.Items) != 0 {
				t.Fatalf("snapshot IP search: %+v %v", page, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestInventoryCursorIsBoundToFilters(t *testing.T) {
	q := Query{Q: "printer", InventorySearchType: "name", View: "history", Window: "", Limit: 20}
	at := time.Date(2026, 10, 13, 1, 2, 3, 0, time.UTC)
	raw, err := encodeInventoryCursor(q, &at, "endpoint-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decodeInventoryCursor(q, raw); err != nil {
		t.Fatalf("cursor should decode: %v", err)
	}
	q.Q = "router"
	if _, err = decodeInventoryCursor(q, raw); err == nil {
		t.Fatal("cursor was accepted for a different filter")
	}
	typed := Query{View: "recent", Window: "24h", DeviceType: "mobile,tablet", ConfidenceLevel: "high", InventorySearchType: "all", Limit: 20}
	rawTyped, err := encodeInventoryCursor(typed, &at, "endpoint-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decodeInventoryCursor(typed, rawTyped); err != nil {
		t.Fatalf("typed cursor should decode: %v", err)
	}
	typed.ConfidenceLevel = "low"
	if _, err = decodeInventoryCursor(typed, rawTyped); err == nil {
		t.Fatal("cursor was accepted for a different confidence_level")
	}
}

func TestDeviceInventorySupportsDeviceTypeAndConfidenceLevelFilters(t *testing.T) {
	if sqlExpr := uncorrelatedRouterMatchSQL("high") + uncorrelatedRouterMatchSQL("any"); strings.Contains(sqlExpr, "i.endpoint_id =") || strings.Contains(sqlExpr, "= i.endpoint_id") || strings.Contains(sqlExpr, "= i.mac_key") {
		t.Fatalf("router confidence filter must remain uncorrelated: %s", sqlExpr)
	}
	for _, tc := range []struct {
		level     string
		wantRegex string
	}{
		{"high", `(?s)WITH active_routers AS MATERIALIZED .*SELECT i\.list_item,i\.updated_at FROM endpoint_inventory_lookup i WHERE .*lower\(i\.device_role\) IN \(\$3,\$4\).*i\.confidence_score >= 0\.85 OR \(i\.endpoint_id IN \(SELECT endpoint_id FROM active_routers WHERE is_high AND endpoint_id <> ''\).*i\.mac_key IN \(SELECT mac_key FROM active_routers WHERE is_high AND mac_key <> ''\)`},
		{"medium", `(?s)WITH active_routers AS MATERIALIZED .*SELECT i\.list_item,i\.updated_at FROM endpoint_inventory_lookup i WHERE .*lower\(i\.device_role\) IN \(\$3,\$4\).*NOT \(i\.endpoint_id IN \(SELECT endpoint_id FROM active_routers WHERE is_high.*i\.confidence_score < 0\.85 AND \(i\.confidence_score >= 0\.65 OR \(i\.endpoint_id IN \(SELECT endpoint_id FROM active_routers WHERE endpoint_id <> ''\)`},
		{"low", `(?s)WITH active_routers AS MATERIALIZED .*SELECT i\.list_item,i\.updated_at FROM endpoint_inventory_lookup i WHERE .*lower\(i\.device_role\) IN \(\$3,\$4\).*i\.confidence_score > 0 AND i\.confidence_score < 0\.65 AND NOT \(i\.endpoint_id IN \(SELECT endpoint_id FROM active_routers WHERE endpoint_id <> ''\)`},
		{"unidentified", `(?s)WITH active_routers AS MATERIALIZED .*SELECT i\.list_item,i\.updated_at FROM endpoint_inventory_lookup i WHERE .*lower\(i\.device_role\) IN \(\$3,\$4\).*i\.confidence_score <= 0 AND NOT \(i\.endpoint_id IN \(SELECT endpoint_id FROM active_routers WHERE endpoint_id <> ''\)`},
	} {
		t.Run(tc.level, func(t *testing.T) {
			db, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			s := &PostgresStore{db: db}
			now := time.Now().UTC()
			mock.ExpectQuery(`SELECT bootstrap_complete,last_error,last_success_at,updated_at FROM endpoint_state_watermark`).WillReturnRows(sqlmock.NewRows([]string{"complete", "error", "success", "at"}).AddRow(true, "", now, now))
			mock.ExpectQuery(tc.wantRegex).
				WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), "mobile", "tablet", 21, 0).
				WillReturnRows(sqlmock.NewRows([]string{"list_item", "updated_at"})).
				RowsWillBeClosed()
			mock.ExpectQuery(`SELECT\s+EXISTS\(SELECT 1 FROM endpoint_recognition_jobs`).WillReturnRows(sqlmock.NewRows([]string{"updating"}).AddRow(false))

			page, err := s.ListDeviceInventory(context.Background(), Query{
				View:                  "recent",
				Window:                "24h",
				DeviceType:            "mobile,tablet",
				ConfidenceLevel:       tc.level,
				InventorySkipMetadata: true,
				Limit:                 20,
			})
			if err != nil || len(page.Items) != 0 {
				t.Fatalf("device type + confidence filter failed: %+v %v", page, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDeviceInventoryMatchedIPEvidenceUsesTextProjectionIP(t *testing.T) {
	for _, ip := range []string{"10.157.2.191", "2001:db8::1"} {
		t.Run(ip, func(t *testing.T) {
			db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(passthroughConverter{}))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			now := time.Now().UTC()
			mock.ExpectQuery(`(?s)SELECT DISTINCT ON\(endpoint_id\).*ip=\$1::inet.*p.ip=host\(\$1::inet\).*ORDER BY endpoint_id,matched_at DESC,source`).WithArgs(ip, true, sqlmock.AnyArg(), now, sqlmock.AnyArg()).WillReturnRows(sqlmock.NewRows([]string{"endpoint_id", "ip", "source", "matched_at"}).AddRow("endpoint-a", ip, "account_snapshot", now))
			matches, err := inventoryIPMatches(context.Background(), db, []string{"endpoint-a"}, Query{Q: ip, InventorySearchType: "ip", View: "recent", Window: "24h"}, now)
			if err != nil {
				t.Fatal(err)
			}
			match := matches["endpoint-a"]
			if match == nil || match.IP != ip || match.Source != "account_snapshot" || match.MatchedAt != now.Format(time.RFC3339Nano) {
				t.Fatalf("incorrect IP match evidence: %+v", matches)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDeviceInventoryExactSearchBypassesRecent15mCutoff(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := &PostgresStore{db: db}
	now := time.Now().UTC()
	mock.ExpectQuery(`SELECT bootstrap_complete,last_error,last_success_at,updated_at FROM endpoint_state_watermark`).WillReturnRows(sqlmock.NewRows([]string{"complete", "error", "success", "at"}).AddRow(true, "", now, now))
	mock.ExpectQuery(`(?s)SELECT i\.list_item,i\.updated_at FROM endpoint_inventory_lookup i WHERE i\.endpoint_id IN\(`).
		WithArgs("10.202.2.170", 21, 0).
		WillReturnRows(sqlmock.NewRows([]string{"list_item", "updated_at"})).
		RowsWillBeClosed()
	mock.ExpectQuery(`SELECT\s+EXISTS\(SELECT 1 FROM endpoint_recognition_jobs`).WillReturnRows(sqlmock.NewRows([]string{"updating"}).AddRow(false))

	page, err := s.ListDeviceInventory(context.Background(), Query{
		Q:                     "10.202.2.170",
		InventorySearchType:   "all",
		View:                  "recent",
		Window:                "15m",
		InventorySkipMetadata: true,
		Limit:                 20,
	})
	if err != nil || len(page.Items) != 0 {
		t.Fatalf("exact IP search under 15m failed: %+v %v", page, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
