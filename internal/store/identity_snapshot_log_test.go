package store

import (
	"context"
	"database/sql/driver"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/policy"
)

// Every committed snapshot leaves one small metadata row: the coverage intervals and the snapshot
// timeline come from this log, so full documents no longer have to be kept to answer them.
func TestSnapshotCommitRecordsMetadataLog(t *testing.T) {
	db, mock := newReconcileMock(t)
	snapshot := adapterSnapshot(t, "s1", "a1", "10.0.0.1")
	mock.ExpectBegin()
	mock.ExpectExec(`SELECT pg_advisory_xact_lock`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT content_sha256 FROM identity_snapshot_log WHERE`).WillReturnRows(sqlmock.NewRows([]string{"content_sha256"}))
	mock.ExpectExec(`INSERT INTO identity_full_snapshots`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta(snapshotLogInsertSQL)).
		WithArgs(reconcileScope.Source, reconcileScope.SensorID, reconcileScope.CampusID, reconcileScope.AccessDomain, "snapshot-replay", reconcileObserved, 1800, 1, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`DELETE FROM identity_full_snapshots WHERE ctid IN`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`DELETE FROM identity_snapshot_log WHERE ctid IN`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`INSERT INTO audit_logs`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`INSERT INTO identity_pipeline_scopes\(scope_key`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta(snapshotPublishSQL)).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	if _, err := (&PostgresStore{db: db}).CommitIdentitySnapshot(context.Background(), snapshot); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// Replay detection reads the log, which outlives the pruned documents: an old snapshot replayed
// after its document was pruned is still recognised and not stored again.
func TestSnapshotReplayIsDetectedFromLog(t *testing.T) {
	db, mock := newReconcileMock(t)
	snapshot := adapterSnapshot(t, "s1", "a1", "10.0.0.1")
	stored, err := (&PostgresStore{db: db}).snapshotDigest(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	mock.ExpectBegin()
	mock.ExpectExec(`SELECT pg_advisory_xact_lock`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT content_sha256 FROM identity_snapshot_log WHERE`).WillReturnRows(sqlmock.NewRows([]string{"content_sha256"}).AddRow(stored))
	mock.ExpectCommit()
	created, err := (&PostgresStore{db: db}).CommitIdentitySnapshot(context.Background(), snapshot)
	if err != nil || created {
		t.Fatalf("replay created=%t err=%v", created, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// Only snapshots whose membership reached the projection may count as coverage; the projection marks
// them, so a snapshot it skipped never claims confirmations it did not apply.
func TestProjectionMarksSnapshotProjected(t *testing.T) {
	db, mock := newReconcileMock(t)
	snapshot := IdentitySnapshot{IdentityScope: reconcileScope, SnapshotID: "snap-p", ObservedAt: reconcileObserved, IntervalSeconds: 1800}
	mock.ExpectBegin()
	mock.ExpectExec(`SELECT pg_advisory_xact_lock`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`SELECT set_config\('statement_timeout'`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(regexp.QuoteMeta(identityWriteLockSQL)).WillReturnRows(sqlmock.NewRows([]string{"locked"}).AddRow(true))
	mock.ExpectQuery(`INSERT INTO account_identity_projection_sources`).WillReturnRows(sqlmock.NewRows([]string{"latest"}).AddRow(true))
	mock.ExpectExec(regexp.QuoteMeta(snapshotLogProjectedSQL)).
		WithArgs(reconcileScope.Source, reconcileScope.SensorID, reconcileScope.CampusID, reconcileScope.AccessDomain, "snap-p").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`WITH to_close AS MATERIALIZED[\s\S]*NOT EXISTS[\s\S]*UPDATE account_identity_session_projection p[\s\S]*SET document=jsonb_set`).WillReturnRows(sqlmock.NewRows([]string{"ip", "endpoint_id", "mac"}))
	mock.ExpectExec(`UPDATE shared_observation_wakes SET received_at`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectCommit()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err = projectIdentitySnapshot(context.Background(), tx, snapshot); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestProjectionRecordsChangedAndEndedIPs(t *testing.T) {
	db, mock := newReconcileMock(t)
	snapshot := adapterSnapshot(t, "s1", "a1", "192.0.2.7")
	mock.ExpectBegin()
	mock.ExpectExec(`SELECT pg_advisory_xact_lock`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`SELECT set_config\('statement_timeout'`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(regexp.QuoteMeta(identityWriteLockSQL)).WillReturnRows(sqlmock.NewRows([]string{"locked"}).AddRow(true))
	mock.ExpectQuery(`INSERT INTO account_identity_projection_sources`).WillReturnRows(sqlmock.NewRows([]string{"latest"}).AddRow(true))
	mock.ExpectExec(regexp.QuoteMeta(snapshotLogProjectedSQL)).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`INSERT INTO account_identity_session_projection`).WillReturnRows(sqlmock.NewRows([]string{"ip", "endpoint_id", "mac"}).AddRow("192.0.2.7", "", ""))
	mock.ExpectQuery(`WITH to_close AS MATERIALIZED[\s\S]*NOT EXISTS[\s\S]*UPDATE account_identity_session_projection p[\s\S]*SET document=jsonb_set`).WillReturnRows(sqlmock.NewRows([]string{"ip", "endpoint_id", "mac"}).AddRow("192.0.2.8", "", ""))
	mock.ExpectExec(`INSERT INTO shared_observation_wakes`).WillReturnResult(sqlmock.NewResult(0, 2))
	mock.ExpectExec(`UPDATE shared_observation_wakes SET received_at`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err = projectIdentitySnapshot(context.Background(), tx, snapshot); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

type unorderedPGTextArrayMatcher struct {
	want []string
}

func (m unorderedPGTextArrayMatcher) Match(v driver.Value) bool {
	var got []string
	switch tv := v.(type) {
	case []string:
		got = append(got, tv...)
	case string:
		trimmed := strings.TrimPrefix(strings.TrimSuffix(tv, "}"), "{")
		if trimmed != "" {
			for _, part := range strings.Split(trimmed, ",") {
				got = append(got, strings.Trim(part, `"`))
			}
		}
	case []byte:
		trimmed := strings.TrimPrefix(strings.TrimSuffix(string(tv), "}"), "{")
		if trimmed != "" {
			for _, part := range strings.Split(trimmed, ",") {
				got = append(got, strings.Trim(part, `"`))
			}
		}
	default:
		return false
	}
	sort.Strings(got)
	expected := append([]string(nil), m.want...)
	sort.Strings(expected)
	if len(got) != len(expected) {
		return false
	}
	for i := range got {
		if got[i] != expected[i] {
			return false
		}
	}
	return true
}

// TestProjectionEnqueuesOnlyChangedAndEndedProfileJobs 验证全量快照投影仅将实际变更或下线的会话
// 入队到 shared_device_profile_jobs，不会把未变更的存量在线会话重复送入下游设备档案队列。
func TestProjectionEnqueuesOnlyChangedAndEndedProfileJobs(t *testing.T) {
	makeEvent := func(sessID, acct, ip, mac string) normalized.Event {
		return normalized.Event{
			EventID:   "evt-" + sessID,
			Type:      "identity",
			Timestamp: reconcileObserved.Format(time.RFC3339Nano),
			Source:    reconcileScope.Source,
			Observer:  map[string]any{"sensor_id": reconcileScope.SensorID},
			Subject: map[string]any{
				"account_id":  acct,
				"ip":          ip,
				"mac":         mac,
				"endpoint_id": "mac:" + mac,
				"entity_role": "endpoint",
			},
			Payload: map[string]any{
				"origin":                     reconcileScope.Source,
				"session_id":                 sessID,
				"session_status":             "reconcile",
				"heartbeat_interval_seconds": "1800",
			},
		}
	}

	t.Run("only changed and ended sessions are enqueued", func(t *testing.T) {
		db, mock := newReconcileMock(t)
		snapshot := IdentitySnapshot{
			IdentityScope:   reconcileScope,
			SnapshotID:      "snap-changed-only",
			ObservedAt:      reconcileObserved,
			IntervalSeconds: 1800,
			Events: []normalized.Event{
				makeEvent("sess-changed", "a1", "192.0.2.11", "aa:bb:cc:dd:ee:01"),
				makeEvent("sess-unchanged", "a2", "192.0.2.12", "aa:bb:cc:dd:ee:02"),
			},
		}
		mock.ExpectBegin()
		mock.ExpectExec(`SELECT pg_advisory_xact_lock`).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`SELECT set_config\('statement_timeout'`).WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(regexp.QuoteMeta(identityWriteLockSQL)).WillReturnRows(sqlmock.NewRows([]string{"locked"}).AddRow(true))
		mock.ExpectQuery(`INSERT INTO account_identity_projection_sources`).WillReturnRows(sqlmock.NewRows([]string{"latest"}).AddRow(true))
		mock.ExpectExec(regexp.QuoteMeta(snapshotLogProjectedSQL)).WillReturnResult(sqlmock.NewResult(0, 1))
		// 仅 sess-changed 命中 RETURNING，sess-unchanged 因内容未变被 WHERE 跳过。
		mock.ExpectQuery(`INSERT INTO account_identity_session_projection`).WillReturnRows(
			sqlmock.NewRows([]string{"ip", "endpoint_id", "mac"}).
				AddRow("192.0.2.11", "mac:aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:01"),
		)
		// to_close 结束一条已下线会话。
		mock.ExpectQuery(`WITH to_close AS MATERIALIZED[\s\S]*UPDATE account_identity_session_projection p`).WillReturnRows(
			sqlmock.NewRows([]string{"ip", "endpoint_id", "mac"}).
				AddRow("192.0.2.13", "mac:aa:bb:cc:dd:ee:03", "aa:bb:cc:dd:ee:03"),
		)
		mock.ExpectExec(`INSERT INTO shared_observation_wakes`).WillReturnResult(sqlmock.NewResult(0, 2))
		// 仅允许变更项(01)与下线项(03)进入 shared_device_profile_jobs，不得包含未变更项(02)。
		mock.ExpectExec(`INSERT INTO shared_device_profile_jobs`).
			WithArgs(
				unorderedPGTextArrayMatcher{want: []string{"mac:aa:bb:cc:dd:ee:01", "mac:aa:bb:cc:dd:ee:03"}},
				unorderedPGTextArrayMatcher{want: []string{"aabbccddee01", "aabbccddee03"}},
				reconcileObserved,
			).
			WillReturnResult(sqlmock.NewResult(0, 2))
		mock.ExpectExec(`UPDATE shared_observation_wakes SET received_at`).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err = projectIdentitySnapshot(context.Background(), tx, snapshot); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err = mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("no changes skips profile job enqueue completely", func(t *testing.T) {
		db, mock := newReconcileMock(t)
		snapshot := IdentitySnapshot{
			IdentityScope:   reconcileScope,
			SnapshotID:      "snap-noop",
			ObservedAt:      reconcileObserved,
			IntervalSeconds: 1800,
			Events: []normalized.Event{
				makeEvent("sess-unchanged", "a2", "192.0.2.12", "aa:bb:cc:dd:ee:02"),
			},
		}
		mock.ExpectBegin()
		mock.ExpectExec(`SELECT pg_advisory_xact_lock`).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`SELECT set_config\('statement_timeout'`).WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(regexp.QuoteMeta(identityWriteLockSQL)).WillReturnRows(sqlmock.NewRows([]string{"locked"}).AddRow(true))
		mock.ExpectQuery(`INSERT INTO account_identity_projection_sources`).WillReturnRows(sqlmock.NewRows([]string{"latest"}).AddRow(true))
		mock.ExpectExec(regexp.QuoteMeta(snapshotLogProjectedSQL)).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`INSERT INTO account_identity_session_projection`).WillReturnRows(sqlmock.NewRows([]string{"ip", "endpoint_id", "mac"}))
		mock.ExpectQuery(`WITH to_close AS MATERIALIZED[\s\S]*UPDATE account_identity_session_projection p`).WillReturnRows(sqlmock.NewRows([]string{"ip", "endpoint_id", "mac"}))
		// 无变更也无下线，不得触发 shared_observation_wakes(snapshot_ip) 与 shared_device_profile_jobs。
		mock.ExpectExec(`UPDATE shared_observation_wakes SET received_at`).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err = projectIdentitySnapshot(context.Background(), tx, snapshot); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err = mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}

// Coverage from the log matches the old per-snapshot computation: each snapshot covers three
// intervals, overlapping windows merge, and a source outage leaves a gap.
func TestCoverageFromLogMatchesOldComputation(t *testing.T) {
	base := reconcileObserved
	at := func(m int) time.Time { return base.Add(time.Duration(m) * time.Minute) }
	log := []snapshotMeta{
		{Scope: reconcileScope, SnapshotID: "1", ObservedAt: at(0), IntervalSeconds: 1800},
		{Scope: reconcileScope, SnapshotID: "2", ObservedAt: at(30), IntervalSeconds: 1800},
		{Scope: reconcileScope, SnapshotID: "3", ObservedAt: at(300), IntervalSeconds: 1800},
	}
	var old []IdentitySnapshot
	for _, s := range log {
		old = append(old, IdentitySnapshot{IdentityScope: s.Scope, SnapshotID: s.SnapshotID, ObservedAt: s.ObservedAt, IntervalSeconds: s.IntervalSeconds})
	}
	want := reconcileIdentitySessions([]policy.Session{eventRow("x", "a", "10.0.0.9", at(-1))}, old, at(400))[0].SourceCoverage
	got := coverageFromLog(log, at(400))[reconcileScope]
	if len(got) != 2 || len(want) != 2 || !got[0].From.Equal(want[0].From) || !got[0].To.Equal(want[0].To) || !got[1].From.Equal(want[1].From) || !got[1].To.Equal(want[1].To) {
		t.Fatalf("coverage got=%v want=%v", got, want)
	}
}

func TestSnapshotLogMigrationBackfillsProjectedState(t *testing.T) {
	raw, err := os.ReadFile("../../migrations/postgres/149_identity_snapshot_log.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"CREATE TABLE IF NOT EXISTS identity_snapshot_log", "projected boolean NOT NULL DEFAULT false", "FROM identity_full_snapshots", "account_identity_projection_sources"} {
		if !strings.Contains(string(raw), required) {
			t.Fatalf("migration lacks %q", required)
		}
	}
}

// eventRow is a session written from the realtime identity event path, still open.
func eventRow(id, account, ip string, confirmedAt time.Time) policy.Session {
	return policy.Session{
		ID: id, AccountID: account, IP: ip, Source: reconcileScope.Source, SensorID: reconcileScope.SensorID,
		CampusID: reconcileScope.CampusID, AccessDomain: reconcileScope.AccessDomain,
		Status: "start", StartedAt: confirmedAt.Add(-time.Minute), ConfirmedAt: confirmedAt,
		Confirmations: []time.Time{confirmedAt}, HeartbeatSeconds: 1800,
	}
}
