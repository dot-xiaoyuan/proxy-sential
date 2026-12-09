package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	mock.ExpectExec("INSERT INTO policy_decision_records").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO enforcement_actions").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO behavior_report_outbox").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO policy_decision_records").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO enforcement_actions").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	actionID, err := s.persistRecordOnlySharedStageDecisions(context.Background(), tx, item, decision, nil)
	if err != nil {
		t.Fatalf("persistRecordOnlySharedStageDecisions failed: %v", err)
	}
	if actionID == "" {
		t.Fatal("expected non-empty recorded actionID for matched stages")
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
	if actionID, err := s.persistRecordOnlySharedStageDecisions(context.Background(), tx1, shortItem, shortDec, nil); err != nil {
		t.Fatal(err)
	} else if actionID != "" {
		t.Fatalf("expected empty actionID below sustain threshold, got %q", actionID)
	}
	_ = tx1.Commit()

	// 持续 180 秒（满足 SustainSeconds），且 SyncNotify=true，应写入 1 条决策 + 1 条 rate_limit 动作 + 1 条上报记账 + 1 条 sync-notify 动作。
	longItem := sharedaccess.BehaviorAssessment{ObservationID: "obs-long", FirstSeen: base, LastSeen: base.Add(180 * time.Second)}
	longDec := sharedaccess.ObservationDecision{DecisionID: "dec-l", ExecutionID: "exec-l", ObservationID: "obs-long", EvidenceVersion: "ev1", AccountID: "acc1", IP: "10.0.0.1", Result: "matched", Known: true, Violated: true, EvaluatedAt: base.Add(180 * time.Second)}
	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO policy_decision_records").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO enforcement_actions").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO behavior_report_outbox").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO enforcement_actions").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	tx2, _ := db.Begin()
	if actionID, err := s.persistRecordOnlySharedStageDecisions(context.Background(), tx2, longItem, longDec, nil); err != nil {
		t.Fatal(err)
	} else if actionID == "" {
		t.Fatal("expected non-empty actionID above sustain threshold")
	}
	_ = tx2.Commit()
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected sql expectations: %v", err)
	}
}

func TestPoliciesListOmitsBuiltinObservePolicy(t *testing.T) {
	s := &Server{
		sharedObservationEnabled: true,
		operations: &operationsState{
			doc: operationsDocument{
				Policies: map[string]policy.Definition{
					sharedaccess.ObservationPolicyID: sharedaccess.ObservationPolicy(),
					"custom-shared-record": {
						ID:         "custom-shared-record",
						Name:       "自定义共享仅记录策略",
						Enabled:    true,
						Mode:       "observe",
						RecordOnly: true,
						Trigger:    "shared_access",
					},
				},
			},
		},
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/policies", nil)
	w := httptest.NewRecorder()
	s.handlePolicies(w, r, "/policies")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /policies status=%d body=%s", w.Code, w.Body.String())
	}
	var body struct {
		Items []policy.Definition `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(body.Items) != 1 || body.Items[0].ID != "custom-shared-record" {
		t.Fatalf("expected only custom policy without builtin:shared-access-observe, got %+v", body.Items)
	}
}

func TestPersistRecordOnlySharedStageDecisionsSkipsWhenNoPoliciesEnabled(t *testing.T) {
	previousBypass := legacyTransportTestBypass.Swap(false)
	defer legacyTransportTestBypass.Store(previousBypass)
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	base := time.Date(2026, 12, 9, 6, 0, 0, 0, time.UTC)
	s := &Server{
		operations: &operationsState{
			doc: operationsDocument{
				Policies: map[string]policy.Definition{
					sharedaccess.ObservationPolicyID: sharedaccess.ObservationPolicy(),
					"disabled-shared": {
						ID:         "disabled-shared",
						Name:       "停用的共享策略",
						Enabled:    false,
						Mode:       "observe",
						RecordOnly: true,
						Trigger:    "shared_access",
						Stages:     []policy.Stage{{Action: "notify"}},
					},
				},
			},
		},
	}
	item := sharedaccess.BehaviorAssessment{ObservationID: "obs-zero-policy", FirstSeen: base, LastSeen: base.Add(5 * time.Minute)}
	decision := sharedaccess.ObservationDecision{DecisionID: "dec-z", ExecutionID: "exec-z", ObservationID: "obs-zero-policy", EvidenceVersion: "ev1", AccountID: "acc1", IP: "10.0.0.2", Result: "matched", Known: true, Violated: true, EvaluatedAt: base.Add(5 * time.Minute)}

	// 无启用策略时不应产生任何 policy_decision_records、enforcement_actions 或 behavior_report_outbox 写入。
	mock.ExpectBegin()
	mock.ExpectCommit()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	actionID, err := s.persistRecordOnlySharedStageDecisions(context.Background(), tx, item, decision, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if actionID != "" {
		t.Fatalf("expected empty actionID when no policies enabled, got %q", actionID)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected sql expectations: %v", err)
	}
}

func TestWritePolicyDefinitionSyncsInMemoryPolicyCache(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ops := &operationsState{
		db:  db,
		doc: emptyOperationsDocument(),
	}
	p := policy.Definition{
		ID:         "policy-sync-test",
		Name:       "内存同步验证策略",
		Enabled:    true,
		Mode:       "observe",
		RecordOnly: true,
		Trigger:    "shared_access",
	}

	mock.ExpectBegin()
	mock.ExpectExec("SELECT pg_advisory_xact_lock").WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery("SELECT document FROM account_policy_definitions").WillReturnError(sql.ErrNoRows)
	mock.ExpectExec("INSERT INTO account_policy_definitions").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	saved, err := ops.writePolicyDefinition(context.Background(), p, true)
	if err != nil {
		t.Fatalf("writePolicyDefinition failed: %v", err)
	}
	got, ok := ops.doc.Policies[saved.ID]
	if !ok || got.Revision != 1 || !got.Enabled || !got.RecordOnly {
		t.Fatalf("expected in-memory policy cache to sync immediately, got ok=%v policy=%+v", ok, got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected sql expectations: %v", err)
	}
}
