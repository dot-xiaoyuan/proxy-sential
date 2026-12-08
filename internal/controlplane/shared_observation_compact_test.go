package controlplane

import (
	"context"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"proxy-sentinel/internal/sharedaccess"
)

func TestPersistSharedObservationDecisionCompactModeSkipsInsufficientPolicyRow(t *testing.T) {
	t.Setenv("PROXY_SENTINEL_COMPACT_POLICY_DECISIONS", "true")
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock: %v", err)
	}
	defer db.Close()

	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO shared_decision_trend_buckets").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	decision := &sharedaccess.ObservationDecision{
		DecisionID:  "dec-insufficient-1",
		Result:      "insufficient",
		EvaluatedAt: time.Date(2026, 11, 27, 5, 30, 12, 0, time.UTC),
	}
	if err := persistSharedObservationDecision(context.Background(), tx, decision); err != nil {
		t.Fatalf("persist compact insufficient: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSharedDecisionTrendBufferAggregatesAndFlushesBatch(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock: %v", err)
	}
	defer db.Close()

	buf := newSharedDecisionTrendBuffer(db)
	ts := time.Date(2026, 11, 29, 8, 40, 12, 0, time.UTC)
	buf.add(&sharedaccess.ObservationDecision{Result: "matched", EvaluatedAt: ts})
	buf.add(&sharedaccess.ObservationDecision{Result: "insufficient", EvaluatedAt: ts.Add(10 * time.Second)})
	buf.add(&sharedaccess.ObservationDecision{Result: "expired", EvaluatedAt: ts.Add(20 * time.Second)})
	buf.add(&sharedaccess.ObservationDecision{Result: "expired", EvaluatedAt: ts.Add(30 * time.Second)})

	mock.ExpectBegin()
	mock.ExpectExec("SET LOCAL synchronous_commit = off").
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec("INSERT INTO shared_decision_trend_buckets").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	if err := buf.flush(context.Background()); err != nil {
		t.Fatalf("flush trend buffer: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSharedObservationAsyncCommitEligibility(t *testing.T) {
	t.Run("default_mode_keeps_sync_commit", func(t *testing.T) {
		t.Setenv("PROXY_SENTINEL_COMPACT_POLICY_DECISIONS", "")
		for _, res := range []string{"matched", "whitelist_suppressed", "insufficient", "expired"} {
			if sharedObservationAsyncCommitEligible(res) {
				t.Fatalf("default mode should keep synchronous_commit=on for %s", res)
			}
		}
	})
	t.Run("compact_mode_allows_async_only_for_non_audit_results", func(t *testing.T) {
		t.Setenv("PROXY_SENTINEL_COMPACT_POLICY_DECISIONS", "true")
		if !sharedObservationAsyncCommitEligible("insufficient") || !sharedObservationAsyncCommitEligible("expired") {
			t.Fatal("compact mode should allow async commit for insufficient and expired")
		}
		for _, res := range []string{"matched", "whitelist_suppressed", ""} {
			if sharedObservationAsyncCommitEligible(res) {
				t.Fatalf("compact mode must keep synchronous_commit=on for %q", res)
			}
		}
	})
}
