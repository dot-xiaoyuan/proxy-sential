package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"proxy-sentinel/internal/sharedaccess"
)

func TestSharedGatewayKeepsVerifiedEvidenceWhenHandshakeIsNewer(t *testing.T) {
	now := time.Date(2026, 11, 21, 1, 0, 0, 0, time.UTC)
	scope := SharedObservationScope{"mirror", "campus", "domain", "192.0.2.4"}
	gateway := "02:00:00:00:00:01"
	cfg := sharedaccess.Config{Version: "v1", FreshnessSeconds: 180, Sources: []sharedaccess.Source{{SensorID: scope.SensorID, CampusID: scope.CampusID, AccessDomain: scope.AccessDomain, Source: "packet-sidecar"}}}
	for _, leaseAvailable := range []bool{true, false} {
		name := "owned"
		if !leaseAvailable {
			name = "without_ownership"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("PROXY_SENTINEL_STREAM_SHARED_REQUIRED", "false")
			coverage := sharedaccess.CoverageV2{SchemaVersion: "capture-coverage/v2", From: now.Add(-30 * time.Second), To: now, KernelStatsKnown: true}
			raw, _ := json.Marshal(map[string]any{"capture_coverage": coverage, "bss_snapshots": []ieee1905AssociationSnapshot{{BSSID: "02:00:00:00:01:01", ClientMACs: []string{"02:00:00:00:00:02", "02:00:00:00:00:03"}}}})
			row := sharedAssociationEvent{sharedObservationEvent: sharedObservationEvent{Timestamp: now.Add(-10 * time.Second).Format(time.RFC3339Nano), EventID: "snapshot", Source: "packet-sidecar", Instance: "collector", Payload: string(raw)}, MAC: gateway, Kind: "ieee1905_client_snapshot"}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if err := json.NewEncoder(w).Encode(row); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			ch, err := NewClickHouseStore(ClickHouseOptions{DSN: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			db, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			mock.ExpectQuery("SELECT gateway_mac FROM shared_gateway_observation_jobs").WillReturnRows(sqlmock.NewRows([]string{"gateway_mac"}).AddRow(gateway))
			mock.ExpectQuery("SELECT epoch,source_cutoff_at").WithArgs(scope.SensorID, "packet-sidecar").WillReturnError(sql.ErrNoRows)
			lease := sqlmock.NewRows([]string{"id", "observed_at", "valid_until"})
			if leaseAvailable {
				lease.AddRow("lease", now.Add(-time.Hour), now.Add(time.Hour))
			}
			mock.ExpectQuery("SELECT l.event_id").WithArgs(scope.SensorID, scope.CampusID, "mac:"+gateway, scope.IP, coverage.From, now).
				WillReturnRows(lease)
			handshake := sharedaccess.Window{ID: "newer-handshake", LastObservedAt: now.Add(-time.Second)}
			item := sharedaccess.BehaviorAssessment{Current: true, Status: "candidate", LastSeen: handshake.LastObservedAt}
			got, assessment, err := (&DBStore{pg: &PostgresStore{db: db}, ch: ch}).includeSharedGateway(context.Background(), scope, cfg, handshake, item, now)
			if err != nil {
				t.Fatal(err)
			}
			if leaseAvailable && (got.StrongAnchor != "ieee1905_association" || !got.CoverageVerified || len(got.GatewayLease) == 0 || assessment.Status != "candidate") {
				t.Fatalf("verified association evidence was lost: proof=%+v assessment=%+v", got, assessment)
			}
			if !leaseAvailable && (got.ID != handshake.ID || got.StrongAnchor != "") {
				t.Fatalf("an unowned gateway displaced current evidence: %+v", got)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSharedGatewaySnapshotReplayAndNegatives(t *testing.T) {
	now := time.Date(2026, 10, 16, 1, 0, 0, 0, time.UTC)
	scope := SharedObservationScope{"mirror", "campus", "domain", "192.0.2.4"}
	mac := "02:00:00:00:00:01"
	bss := "02:00:00:00:01:01"
	cfg := sharedaccess.Config{Version: "v1", FreshnessSeconds: 180, Sources: []sharedaccess.Source{{SensorID: scope.SensorID, CampusID: scope.CampusID, AccessDomain: scope.AccessDomain, Source: "packet-sidecar"}}}
	coverage := sharedaccess.CoverageV2{SchemaVersion: "capture-coverage/v2", From: now.Add(-20 * time.Second), To: now, KernelStatsKnown: true}
	raw, _ := json.Marshal(map[string]any{"capture_coverage": coverage, "bss_snapshots": []ieee1905AssociationSnapshot{{BSSID: bss, ClientMACs: []string{"02:00:00:00:00:02", "02:00:00:00:00:03"}}}})
	base := sharedAssociationEvent{sharedObservationEvent: sharedObservationEvent{Timestamp: now.Add(-10 * time.Second).Format(time.RFC3339Nano), EventID: "snapshot", Source: "packet-sidecar", Instance: "one", Payload: string(raw)}, MAC: mac, Kind: "ieee1905_client_snapshot"}
	for _, mode := range []string{"confirmed", "duplicate", "left", "empty_snapshot", "wrong_bss_left", "legacy", "loss", "expired_members", "conflicting_snapshot"} {
		t.Run(mode, func(t *testing.T) {
			rows := []sharedAssociationEvent{base}
			expected := mode == "confirmed" || mode == "duplicate" || mode == "wrong_bss_left"
			switch mode {
			case "duplicate":
				rows = append(rows, base)
			case "left", "wrong_bss_left":
				value := bss
				if mode == "wrong_bss_left" {
					value = "02:00:00:00:01:02"
				}
				payload, _ := json.Marshal(map[string]any{"capture_coverage": coverage, "bssid": value, "client_mac": "02:00:00:00:00:03", "association_state": "left"})
				negative := base
				negative.EventID = "leave"
				negative.Kind = "ieee1905_client_association"
				negative.Payload = string(payload)
				// Leave wins even with identical source timestamps and earlier lexical ID.
				rows = append(rows, negative)
			case "empty_snapshot", "conflicting_snapshot":
				payload, _ := json.Marshal(map[string]any{"capture_coverage": coverage, "bss_snapshots": []ieee1905AssociationSnapshot{{BSSID: bss, ClientMACs: []string{}}}})
				negative := base
				negative.EventID = "empty"
				negative.Payload = string(payload)
				if mode == "empty_snapshot" {
					negative.Timestamp = now.Add(-time.Second).Format(time.RFC3339Nano)
				}
				rows = append(rows, negative)
			case "legacy", "loss":
				cov := coverage
				if mode == "legacy" {
					cov.SchemaVersion = ""
				} else {
					cov.Dropped = 1
				}
				var payload map[string]any
				_ = json.Unmarshal([]byte(base.Payload), &payload)
				payload["capture_coverage"] = cov
				encoded, _ := json.Marshal(payload)
				rows[0].Payload = string(encoded)
			case "expired_members":
				rows[0].Timestamp = now.Add(-4 * time.Minute).Format(time.RFC3339Nano)
			}
			w := buildAssociationWindow(scope, mac, rows, now, cfg.Freshness())
			w.Conflicts = append(w.Conflicts, sharedaccess.VerifyCoverage(w, cfg, w.CoverageFacts)...)
			w.Complete = len(w.Conflicts) == 0
			w.CoverageVerified = w.Complete
			_, item, err := finalizeSharedObservation(w, cfg, now)
			if err != nil || item.Status == "confirmed" || (item.StrongAnchor == "ieee1905_association") != expected {
				t.Fatalf("assessment=%+v err=%v", item, err)
			}
			if expected && item.DeviceLowerBound != 2 {
				t.Fatalf("physical lower bound: %d", item.DeviceLowerBound)
			}
		})
	}
}

func TestSharedGatewayResolutionRetriesWithoutLosingWork(t *testing.T) {
	for _, mode := range []string{"resolved", "missing", "changed", "database_failure"} {
		t.Run(mode, func(t *testing.T) {
			db, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			now := time.Now().UTC()
			at := now.Add(-time.Second)
			// 阶段 1：短事务认领任务并写入短期租约后立即提交释放行锁。
			mock.ExpectBegin()
			mock.ExpectQuery("SELECT job_id").WillReturnRows(sqlmock.NewRows([]string{"id", "sensor", "campus", "domain", "mac", "previous", "at", "received", "dirty_since", "revision", "generation", "source_epoch"}).AddRow("job", "sensor", "campus", "mirror", "02:00:00:00:00:01", "", at, at.Add(-time.Second), at, 1, "", ""))
			mock.ExpectExec("UPDATE shared_gateway_observation_jobs SET next_attempt_at").WillReturnResult(sqlmock.NewResult(0, 1))
			mock.ExpectCommit()

			// 阶段 2：在无事务锁状态下执行 DHCP 租约查询（包含 30 天时间下界）。
			query := mock.ExpectQuery("SELECT DISTINCT host\\(l\\.ip\\) FROM device_address_leases l")
			if mode == "database_failure" {
				query.WillReturnError(errors.New("storage unavailable"))
				mock.ExpectExec("UPDATE shared_gateway_observation_jobs SET last_error").WillReturnResult(sqlmock.NewResult(0, 1))
			} else {
				initial := sqlmock.NewRows([]string{"ip"})
				if mode != "missing" {
					initial.AddRow("192.0.2.4")
				}
				query.WillReturnRows(initial)
				current := sqlmock.NewRows([]string{"ip"})
				if mode == "resolved" {
					current.AddRow("192.0.2.4")
				}
				if mode == "changed" {
					current.AddRow("192.0.2.5")
				}
				mock.ExpectQuery("SELECT DISTINCT host\\(l\\.ip\\) FROM device_address_leases l").WillReturnRows(current)
				// 阶段 3：短事务落库结果。
				mock.ExpectBegin()
				if mode == "resolved" {
					mock.ExpectExec("INSERT INTO shared_observation_jobs").WillReturnResult(sqlmock.NewResult(0, 1))
				}
				mock.ExpectExec("UPDATE shared_gateway_observation_jobs SET completed_revision").WillReturnResult(sqlmock.NewResult(0, 1))
				mock.ExpectCommit()
			}
			did, err := (&DBStore{pg: &PostgresStore{db: db}}).ResolveSharedGateway(context.Background(), sharedaccess.Config{}, now)
			if !did || (err != nil) != (mode == "database_failure") {
				t.Fatalf("did=%v err=%v", did, err)
			}
			if err = mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSharedGatewayUnavailableBackoff(t *testing.T) {
	cases := []struct {
		elapsed time.Duration
		want    time.Duration
	}{
		{0, 5 * time.Second},
		{29 * time.Second, 5 * time.Second},
		{30 * time.Second, 10 * time.Second},
		{2 * time.Minute, 20 * time.Second},
		{4 * time.Minute, 40 * time.Second},
		{10 * time.Minute, 60 * time.Second},
	}
	for _, tc := range cases {
		if got := sharedGatewayUnavailableBackoff(tc.elapsed); got != tc.want {
			t.Fatalf("elapsed=%s backoff=%s want=%s", tc.elapsed, got, tc.want)
		}
	}
}
