package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"proxy-sentinel/internal/fingerprint"
	"proxy-sentinel/internal/recognitiondiag"
)

func TestFreshSnapshotCountsOnlyContributingEventAndDimension(t *testing.T) {
	s := freshJobSnapshot{}
	s.Summary.Brand, s.Summary.OS = "Dell", "Windows"
	s.Summary.Conflict, s.Summary.Conflicts = true, []string{"model"}
	s.Summary.Evidence = []fingerprint.DimensionEvidence{
		{Dimension: "brand", Value: "Dell", Layer: "model_catalog", Field: "ssdp_model", Confidence: .95, Refs: []fingerprint.EvidenceRef{{EventID: "other"}}},
		{Dimension: "os_family", Value: "Windows", Layer: "device_rule", Field: "snmp_sysdescr", Confidence: .9, Refs: []fingerprint.EvidenceRef{{EventID: "current"}}},
		{Dimension: "brand", Value: "Dell", Layer: "device_rule", Field: "hostname", Confidence: .6, Refs: []fingerprint.EvidenceRef{{EventID: "current"}}},
	}
	got := freshSnapshotJob(s, "current")
	if got.Candidates != 2 || got.Conclusions != 1 || got.Reason == "conflict" {
		t.Fatalf("unrelated event/conflict or weak evidence inflated conclusions: %+v", got)
	}
	s.Summary.Conflicts = []string{"os_family"}
	got = freshSnapshotJob(s, "current")
	if got.Conclusions != 0 || got.Reason != "conflict" {
		t.Fatalf("contributing dimension conflict was hidden: %+v", got)
	}
	if got = freshSnapshotJob(s, ""); got.Candidates != 0 || got.Conclusions != 0 {
		t.Fatalf("missing event reference must not count unrelated evidence: %+v", got)
	}
}

func TestFreshObserverStopsRapidPollingAfterFixedDeadline(t *testing.T) {
	accepted := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	if got := freshRecognitionCheckDelay("processing", accepted, accepted.Add(9*time.Second)); got != 2*time.Second {
		t.Fatalf("fresh processing delay=%s", got)
	}
	if got := freshRecognitionCheckDelay("processing", accepted, accepted.Add(11*time.Second)); got != 30*time.Second {
		t.Fatalf("overdue processing delay=%s", got)
	}
	if got := freshRecognitionCheckDelay("processing", accepted, accepted.Add(5*time.Minute)); got != 5*time.Minute {
		t.Fatalf("aged processing delay=%s", got)
	}
	if got := freshRecognitionCheckDelay("unattributed", accepted, accepted.Add(3*time.Second)); got != 30*time.Second {
		t.Fatalf("unattributed delay=%s", got)
	}
}

func TestFreshObserverRollsBackFailedReceiptWrite(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := &DBStore{pg: &PostgresStore{db: db}}
	at := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	input, _ := json.Marshal(recognitiondiag.Input{Protocol: "ssdp", Parsed: true, ValidUntil: at.Add(time.Hour), Targets: []recognitiondiag.Target{{Endpoint: "e", Generation: 3}}})
	for _, fail := range []bool{true, false} {
		mock.ExpectBegin()
		mock.ExpectQuery("WITH picked AS MATERIALIZED").WillReturnRows(sqlmock.NewRows([]string{"month", "epoch", "scope", "key", "accepted", "input", "result", "now", "jobs"}).AddRow(at, "fresh", "scope", "key", at, input, []byte(`{"last_error":"prior failure"}`), at.Add(10*time.Second), []byte(`[{"endpoint_id":"e","processed":3,"completed_at":"2026-10-28T12:00:03Z","summary":{}}]`)))
		write := mock.ExpectExec("UPDATE stream_discovery_receipts r SET").WithArgs(sqlmock.AnyArg())
		if fail {
			write.WillReturnError(errors.New("write failed"))
			mock.ExpectRollback()
		} else {
			write.WillReturnResult(sqlmock.NewResult(0, 1))
			mock.ExpectCommit()
		}
		n, err := s.observeFreshRecognition(context.Background())
		if fail && (err == nil || n != 0) || !fail && (err != nil || n != 1) {
			t.Fatalf("n=%d err=%v fail=%v", n, err, fail)
		}
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestFreshObserverSkipsWhenDiscoveryDisabled(t *testing.T) {
	clearEnv := func(t *testing.T) {
		t.Helper()
		t.Setenv("PROXY_SENTINEL_STREAM_DISCOVERY_PROJECTION_DISABLED", "")
		t.Setenv("PROXY_SENTINEL_PASSIVE_DISCOVERY_DISABLED", "")
		t.Setenv("PROXY_SENTINEL_DISCOVERY_V2", "")
		t.Setenv("PROXY_SENTINEL_DISCOVERY_ENABLED", "")
	}

	t.Run("default enabled", func(t *testing.T) {
		clearEnv(t)
		if streamDiscoveryReceiptObserverDisabled() {
			t.Fatal("未设置禁用环境变量时不应跳过 stream_discovery_receipts 观测刷新")
		}
		t.Setenv("PROXY_SENTINEL_DISCOVERY_V2", "true")
		if streamDiscoveryReceiptObserverDisabled() {
			t.Fatal("PROXY_SENTINEL_DISCOVERY_V2=true 时不应跳过观测刷新")
		}
	})

	cases := []struct {
		key string
		val string
	}{
		{"PROXY_SENTINEL_DISCOVERY_V2", "false"},
		{"PROXY_SENTINEL_DISCOVERY_ENABLED", "false"},
		{"PROXY_SENTINEL_PASSIVE_DISCOVERY_DISABLED", "true"},
		{"PROXY_SENTINEL_STREAM_DISCOVERY_PROJECTION_DISABLED", "true"},
	}
	for _, tc := range cases {
		t.Run(tc.key+"="+tc.val, func(t *testing.T) {
			clearEnv(t)
			t.Setenv(tc.key, tc.val)
			db, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			s := &DBStore{pg: &PostgresStore{db: db}}
			n, err := s.observeFreshRecognition(context.Background())
			if err != nil || n != 0 {
				t.Fatalf("禁用 discovery 时应直接返回 (0, nil)，实际 n=%d err=%v", n, err)
			}
			// 确认未向数据库发起任何事务或 SQL。
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
