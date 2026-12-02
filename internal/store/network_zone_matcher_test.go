package store

import (
	"context"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestMatchNetworkZoneRulesPrecedenceAndNonOverwrite(t *testing.T) {
	rules := parseNetworkZoneRules([]struct {
		zoneID     string
		campusID   string
		buildingID string
		cidrsRaw   string
		ssidsRaw   string
		vlansRaw   string
	}{
		{
			zoneID:     "zone-campus-wide",
			campusID:   "ncu-qh",
			buildingID: "b-wide",
			cidrsRaw:   `["10.10.0.0/16"]`,
			ssidsRaw:   `["NCU-WLAN"]`,
			vlansRaw:   `["100"]`,
		},
		{
			zoneID:     "zone-dorm-3",
			campusID:   "ncu-qh",
			buildingID: "b-dorm-3",
			cidrsRaw:   `["10.10.30.0/24"]`,
			ssidsRaw:   `[]`,
			vlansRaw:   `["300"]`,
		},
	})

	// 最长前缀 /24 优先于 /16
	got, ok := matchNetworkZoneRules(rules, "10.10.30.88", "100", "NCU-WLAN")
	if !ok || got.NetworkZoneID != "zone-dorm-3" || got.BuildingID != "b-dorm-3" {
		t.Fatalf("expected longest CIDR match zone-dorm-3, got ok=%v rule=%+v", ok, got)
	}

	// 无 CIDR 命中时按 VLAN 匹配
	got, ok = matchNetworkZoneRules(rules, "172.16.1.5", "300", "")
	if !ok || got.NetworkZoneID != "zone-dorm-3" {
		t.Fatalf("expected VLAN match zone-dorm-3, got ok=%v rule=%+v", ok, got)
	}

	// 无 CIDR/VLAN 命中时按 SSID 忽略大小写匹配
	got, ok = matchNetworkZoneRules(rules, "172.16.1.5", "", "ncu-wlan")
	if !ok || got.NetworkZoneID != "zone-campus-wide" {
		t.Fatalf("expected SSID match zone-campus-wide, got ok=%v rule=%+v", ok, got)
	}

	// 已有上游校区不覆盖，只补齐缺失的楼宇与区域
	dims := map[string]string{"campus_id": "upstream-campus"}
	enrichDimensionsFromZones(rules, dims, "10.10.30.99")
	if dims["campus_id"] != "upstream-campus" || dims["building_id"] != "b-dorm-3" || dims["network_zone_id"] != "zone-dorm-3" {
		t.Fatalf("unexpected enriched dims: %+v", dims)
	}
}

func TestPostgresStoreEnrichIdentityAttributionFromZonesUsesCache(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ps := &PostgresStore{db: db}
	mock.ExpectQuery(`FROM network_zones WHERE enabled=true`).WillReturnRows(
		sqlmock.NewRows([]string{"network_zone_id", "campus_id", "building_id", "cidrs", "ssids", "vlans"}).
			AddRow("zone-1", "campus-1", "building-1", `["10.20.0.0/16"]`, `[]`, `[]`),
	)

	attr := IdentityAttribution{AccountID: "stu-1"}
	ps.enrichIdentityAttributionFromZones(context.Background(), &attr, "10.20.1.5")
	if attr.CampusID != "campus-1" || attr.BuildingID != "building-1" || attr.NetworkZoneID != "zone-1" {
		t.Fatalf("expected attribution enriched from network_zones, got %+v", attr)
	}

	// 第二次命中内存缓存，不再触发数据库查询
	attr2 := IdentityAttribution{AccountID: "stu-2", CampusID: "keep-campus"}
	ps.enrichIdentityAttributionFromZones(context.Background(), &attr2, "10.20.2.6")
	if attr2.CampusID != "keep-campus" || attr2.BuildingID != "building-1" || attr2.NetworkZoneID != "zone-1" {
		t.Fatalf("expected cached enrichment preserving existing campus, got %+v", attr2)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
