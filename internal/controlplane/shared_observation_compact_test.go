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
