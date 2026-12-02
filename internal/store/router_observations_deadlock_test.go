package store

import (
	"context"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"proxy-sentinel/internal/evidence"
)

func TestWriteRouterObservationsOrdersRepeatedEvidenceAndSkipsUnchangedRuleVersion(t *testing.T) {
	db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(passthroughConverter{}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s := &PostgresStore{db: db}
	now := time.Now().UTC().Format(time.RFC3339)

	mock.ExpectBegin()
	mock.ExpectExec(`UPDATE router_rule_versions SET active=false`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`IS DISTINCT FROM EXCLUDED\.config`).WillReturnResult(sqlmock.NewResult(0, 0))

	// 验证存在重复 evidence_id 时仍按 evidence_id 升序写入，避免反序持锁死锁
	mock.ExpectExec(`INSERT INTO router_evidence_facts`).
		WithArgs("ev-a", sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`INSERT INTO router_evidence_facts`).
		WithArgs("ev-b", sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`INSERT INTO router_evidence_facts`).
		WithArgs("ev-b", sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	result := evidence.RouterResult{
		RuleVersion: "v-test",
		Evidence: []evidence.RouterEvidence{
			{EvidenceID: "ev-b", FirstSeen: now, LastSeen: now, ExpiresAt: now},
			{EvidenceID: "ev-a", FirstSeen: now, LastSeen: now, ExpiresAt: now},
			{EvidenceID: "ev-b", FirstSeen: now, LastSeen: now, ExpiresAt: now},
		},
	}
	if err := s.WriteRouterObservations(context.Background(), result); err != nil {
		t.Fatalf("WriteRouterObservations failed: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
