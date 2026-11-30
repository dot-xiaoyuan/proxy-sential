package controlplane

import (
	"context"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"proxy-sentinel/internal/policy"
	"proxy-sentinel/internal/sharedaccess"
)

func TestPersistRecordOnlySharedStageDecisionsProgressiveTimeline(t *testing.T) {
	previousBypass := legacyTransportTestBypass.Swap(false)
	defer legacyTransportTestBypass.Store(previousBypass)
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	base := time.Date(2026, 11, 30, 14, 0, 0, 0, time.UTC)
	s := &Server{
		operations: &operationsState{
			doc: operationsDocument{
				Policies: map[string]policy.Definition{
					"shared-4stage-record-only": {
						ID:         "shared-4stage-record-only",
						Name:       "共享上网四级分级策略（仅记录）",
						Enabled:    true,
						Mode:       "observe",
						RecordOnly: true,
						Revision:   1,
						Trigger:    "shared_access",
						Stages: []policy.Stage{
							{Action: "notify", AfterSeconds: 60, Template: "提醒文案"},
							{Action: "rate_limit", AfterSeconds: 180, RateKbps: 2048, DurationSeconds: 1800},
							{Action: "disconnect", AfterSeconds: 300},
							{Action: "disable_account", AfterSeconds: 480, DurationSeconds: 86400},
						},
					},
				},
			},
		},
	}

	item := sharedaccess.BehaviorAssessment{
		ObservationID: "obs-4stage-test",
		FirstSeen:     base,
		LastSeen:      base.Add(4 * time.Minute),
	}
	decision := sharedaccess.ObservationDecision{
		DecisionID:      "dec-base",
		ExecutionID:     "exec-base",
		ObservationID:   "obs-4stage-test",
		EvidenceVersion: "ev-v1",
		AccountID:       "2024010815",
		IP:              "10.133.2.88",
		CampusID:        "ncu",
		Result:          "matched",
		Known:           true,
		Violated:        true,
		EvaluatedAt:     base.Add(4 * time.Minute),
	}

	// 4 minutes sustained -> only stage 0 (1m notify) and stage 1 (3m rate_limit) should be persisted.
	mock.ExpectBegin()
	for range 2 {
		mock.ExpectExec("INSERT INTO policy_decision_records").WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec("INSERT INTO enforcement_actions").WillReturnResult(sqlmock.NewResult(0, 1))
	}
	mock.ExpectCommit()

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.persistRecordOnlySharedStageDecisions(context.Background(), tx, item, decision, nil); err != nil {
		t.Fatalf("persistRecordOnlySharedStageDecisions failed: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected sql expectations: %v", err)
	}
}
