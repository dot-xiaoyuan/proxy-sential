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

func TestPersistRecordOnlySharedStageDecisionsHonorsSustainAndSyncNotify(t *testing.T) {
	previousBypass := legacyTransportTestBypass.Swap(false)
	defer legacyTransportTestBypass.Store(previousBypass)
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	base := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	s := &Server{
		operations: &operationsState{
			doc: operationsDocument{
				Policies: map[string]policy.Definition{
					"shared-sync-notify": {
						ID:             "shared-sync-notify",
						Name:           "共享同步提醒策略",
						Enabled:        true,
						Mode:           "observe",
						RecordOnly:     true,
						Revision:       1,
						Trigger:        "shared_access",
						SustainSeconds: 120,
						Stages: []policy.Stage{
							{Action: "rate_limit", AfterSeconds: 60, RateKbps: 2048, DurationSeconds: 1800, SyncNotify: true, Template: "限速并同步提醒"},
						},
					},
				},
			},
		},
	}

	// 仅持续 90 秒（小于 SustainSeconds=120），不应写入任何阶段记录。
	shortItem := sharedaccess.BehaviorAssessment{ObservationID: "obs-short", FirstSeen: base, LastSeen: base.Add(90 * time.Second)}
	shortDec := sharedaccess.ObservationDecision{DecisionID: "dec-s", ExecutionID: "exec-s", ObservationID: "obs-short", EvidenceVersion: "ev1", AccountID: "acc1", IP: "10.0.0.1", Result: "matched", Known: true, Violated: true, EvaluatedAt: base.Add(90 * time.Second)}
	mock.ExpectBegin()
	mock.ExpectCommit()
	tx1, _ := db.Begin()
	if err := s.persistRecordOnlySharedStageDecisions(context.Background(), tx1, shortItem, shortDec, nil); err != nil {
		t.Fatal(err)
	}
	_ = tx1.Commit()

	// 持续 180 秒（满足 SustainSeconds），且 SyncNotify=true，应写入 1 条决策 + 1 条 rate_limit 动作 + 1 条 sync-notify 动作。
	longItem := sharedaccess.BehaviorAssessment{ObservationID: "obs-long", FirstSeen: base, LastSeen: base.Add(180 * time.Second)}
	longDec := sharedaccess.ObservationDecision{DecisionID: "dec-l", ExecutionID: "exec-l", ObservationID: "obs-long", EvidenceVersion: "ev1", AccountID: "acc1", IP: "10.0.0.1", Result: "matched", Known: true, Violated: true, EvaluatedAt: base.Add(180 * time.Second)}
	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO policy_decision_records").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO enforcement_actions").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO enforcement_actions").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	tx2, _ := db.Begin()
	if err := s.persistRecordOnlySharedStageDecisions(context.Background(), tx2, longItem, longDec, nil); err != nil {
		t.Fatal(err)
	}
	_ = tx2.Commit()
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected sql expectations: %v", err)
	}
}
