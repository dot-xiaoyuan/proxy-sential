package controlplane

import (
	"bytes"
	"context"
	"database/sql/driver"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"proxy-sentinel/internal/policy"
	"proxy-sentinel/internal/sharedaccess"
	"proxy-sentinel/internal/store"
)

func shanghaiAt(year int, month time.Month, day, hour, minute int) time.Time {
	return time.Date(year, month, day, hour, minute, 0, 0, time.FixedZone("Asia/Shanghai", 8*3600))
}

func intPtr(v int) *int { return &v }

func TestProcessAccountPoliciesRespectsDeferAndStaggeredWindow(t *testing.T) {
	limit := 0
	day1 := shanghaiAt(2026, 12, 10, 14, 0)
	day2Daytime := shanghaiAt(2026, 12, 11, 14, 0)
	day2Night := shanghaiAt(2026, 12, 11, 23, 30)

	s := NewServer(Options{ShadowDir: t.TempDir(), ReadOnly: true})
	s.operations.doc.Connectors["c1"] = ActionConnector{
		ConnectorID: "c1",
		Enabled:     true,
		Mode:        "active",
		ShadowReady: true,
		ActionMapping: map[string]string{
			"account_policy_v1": "supported",
			"account.rate_limit": "limit",
		},
	}
	s.identitySources = []identitySourceRegistration{{
		IdentityScope:   store.IdentityScope{Source: "auth", SensorID: "auth-1", CampusID: "ncu", AccessDomain: "dorm"},
		IntervalSeconds: 600,
	}}
	p := policy.Definition{
		ID:                   "defer-night-quota",
		Name:                 "延迟复验+夜间错峰",
		Enabled:              true,
		Mode:                 "automatic",
		Trigger:              "quota_exceeded",
		ActionModel:          "dpi-strategy/v1",
		Limits:               policy.Limits{Total: &limit},
		DeferObservationDays: 1,
		ExecutionWindow:      &policy.ExecutionWindow{StartMinute: intPtr(23 * 60), EndMinute: intPtr(7 * 60)},
		Stages:               []policy.Stage{{Action: "rate_limit", ConnectorID: "c1", RateKbps: 1024, DurationSeconds: 600}},
	}
	s.operations.doc.Policies[p.ID] = p

	setSessionAt := func(at time.Time) {
		s.reader = policySandboxReader{sessions: []policy.Session{{
			ID:               "sess-1",
			AccountID:        "stu-100",
			EndpointID:       "ep-1",
			IP:               "10.133.1.10",
			CampusID:         "ncu",
			AccessDomain:     "dorm",
			Source:           "auth",
			SensorID:         "auth-1",
			StartedAt:        at.Add(-time.Hour),
			ConfirmedAt:      at,
			HeartbeatSeconds: 600,
		}}}
	}

	// 第 1 天下午：进入跨天观察期，不创建动作。
	setSessionAt(day1)
	s.processAccountPolicies(day1)
	execID := policy.StableID(p.ID, "stu-100")
	ex := s.operations.doc.PolicyExecutions[execID]
	if ex.State != policy.StatusObserving || len(s.operations.doc.Actions) != 0 {
		t.Fatalf("第 1 天应处于 observing 且无动作: state=%s actions=%d", ex.State, len(s.operations.doc.Actions))
	}

	// 第 2 天白天：跨天复验完成但未到夜间错峰窗口，进入 waiting_window，仍不创建动作。
	setSessionAt(day2Daytime)
	s.processAccountPolicies(day2Daytime)
	ex = s.operations.doc.PolicyExecutions[execID]
	if ex.State != policy.StatusWaitingWindow || !ex.DeferSatisfied || ex.InExecutionWindow || len(s.operations.doc.Actions) != 0 {
		t.Fatalf("第 2 天白天应处于 waiting_window 且无动作: %+v actions=%d", ex, len(s.operations.doc.Actions))
	}
	wantEst := shanghaiAt(2026, 12, 11, 23, 0)
	if ex.EstimatedExecuteAt == nil || !ex.EstimatedExecuteAt.Equal(wantEst) {
		t.Fatalf("预计执行时间不符: got=%v want=%v", ex.EstimatedExecuteAt, wantEst)
	}

	// 第 2 天 23:30：进入错峰执行窗口，创建待执行动作并记录延迟复验元数据。
	setSessionAt(day2Night)
	s.processAccountPolicies(day2Night)
	ex = s.operations.doc.PolicyExecutions[execID]
	if ex.State != "pending_action" || len(s.operations.doc.Actions) != 1 {
		t.Fatalf("夜间窗口内应创建 1 条动作: state=%s actions=%d", ex.State, len(s.operations.doc.Actions))
	}
	for _, act := range s.operations.doc.Actions {
		if act.PolicyParameters.DeferObservationDays != 1 || act.PolicyParameters.ObservedDayCount != 2 || act.PolicyParameters.ExecutionWindowLabel != "23:00–07:00" {
			t.Fatalf("动作参数未携带延迟错峰元数据: %+v", act.PolicyParameters)
		}
	}
}

func TestValidatePolicyDeliveryBlocksOutsideExecutionWindow(t *testing.T) {
	now := time.Now().UTC()
	localNow := now.In(time.FixedZone("Asia/Shanghai", 8*3600))
	// 构造一个必然不包含当前时刻的 1 小时错峰窗口，验证投递预检严格拦截窗口外动作。
	outsideStart := ((localNow.Hour() + 2) % 24) * 60
	outsideEnd := ((localNow.Hour() + 3) % 24) * 60

	limit := 0
	s := NewServer(Options{ShadowDir: t.TempDir(), ReadOnly: true})
	s.identitySources = []identitySourceRegistration{{
		IdentityScope:   store.IdentityScope{Source: "auth", SensorID: "auth-1", CampusID: "ncu", AccessDomain: "dorm"},
		IntervalSeconds: 600,
	}}
	s.reader = policySandboxReader{sessions: []policy.Session{{
		ID:               "sess-1",
		AccountID:        "stu-101",
		EndpointID:       "ep-1",
		IP:               "10.133.1.11",
		CampusID:         "ncu",
		AccessDomain:     "dorm",
		Source:           "auth",
		SensorID:         "auth-1",
		StartedAt:        now.Add(-time.Hour),
		ConfirmedAt:      now,
		HeartbeatSeconds: 600,
	}}}
	s.operations.doc.Connectors["c1"] = ActionConnector{
		ConnectorID:   "c1",
		Enabled:       true,
		Mode:          "active",
		ShadowReady:   true,
		ActionMapping: map[string]string{"account_policy_v1": "supported", "account.rate_limit": "limit"},
	}
	p := policy.Definition{
		ID:              "window-delivery-gate",
		Name:            "投递窗口门控",
		Enabled:         true,
		Mode:            "automatic",
		Trigger:         "quota_exceeded",
		Revision:        1,
		Limits:          policy.Limits{Total: &limit},
		ExecutionWindow: &policy.ExecutionWindow{StartMinute: &outsideStart, EndMinute: &outsideEnd},
		Stages:          []policy.Stage{{Action: "rate_limit", ConnectorID: "c1", RateKbps: 1024, DurationSeconds: 600}},
	}
	ex := policy.Execution{
		ID:         policy.StableID(p.ID, "stu-101"),
		PolicyID:   p.ID,
		AccountID:  "stu-101",
		State:      "pending_action",
		Definition: p,
		Stages:     []policy.StageState{{Key: "lease-1", Status: "pending_action"}},
	}
	s.operations.doc.Policies[p.ID] = p
	s.operations.doc.PolicyExecutions[ex.ID] = ex

	act := EnforcementAction{
		ActionID:         "act-window-gate",
		ConnectorID:      "c1",
		ActionType:       "account.rate_limit",
		SubjectType:      "account",
		SubjectID:        "stu-101",
		AccountID:        "stu-101",
		CampusID:         "ncu",
		Status:           "pending",
		Mode:             "active",
		PolicyParameters: PolicyActionParameters{ExecutionID: ex.ID, LeaseID: "lease-1", Operation: "rate_limit"},
	}
	if err := s.validatePolicyDelivery(act); err == nil {
		t.Fatal("错峰执行窗口外必须阻止动作下发")
	}
}

type jsonFieldMatcher struct {
	check func(map[string]any) bool
}

func (m jsonFieldMatcher) Match(v driver.Value) bool {
	var payload map[string]any
	switch raw := v.(type) {
	case []byte:
		if err := json.Unmarshal(raw, &payload); err != nil {
			return false
		}
	case string:
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return false
		}
	default:
		return false
	}
	return m.check(payload)
}

func TestRecordOnlySharedStageDecisionsRecordsDeferAndWindow(t *testing.T) {
	previousBypass := legacyTransportTestBypass.Swap(false)
	defer legacyTransportTestBypass.Store(previousBypass)
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	day1 := shanghaiAt(2026, 12, 9, 15, 0)
	day2 := shanghaiAt(2026, 12, 10, 14, 0)

	s := &Server{
		operations: &operationsState{
			doc: operationsDocument{
				Policies: map[string]policy.Definition{
					"shared-defer-record-only": {
						ID:                   "shared-defer-record-only",
						Name:                 "南大共享延迟错峰（仅记录）",
						Enabled:              true,
						Mode:                 "observe",
						RecordOnly:           true,
						Revision:             1,
						Trigger:              "shared_access",
						DeferObservationDays: 2,
						ExecutionWindow:      &policy.ExecutionWindow{StartMinute: intPtr(23 * 60), EndMinute: intPtr(7 * 60)},
						Stages:               []policy.Stage{{Action: "disconnect", AfterSeconds: 60}},
					},
				},
			},
		},
	}

	item := sharedaccess.BehaviorAssessment{
		ObservationID: "obs-defer-rec",
		FirstSeen:     day2.Add(-5 * time.Minute),
		LastSeen:      day2,
	}
	decision := sharedaccess.ObservationDecision{
		DecisionID:      "dec-defer",
		ExecutionID:     "exec-defer",
		ObservationID:   "obs-defer-rec",
		EvidenceVersion: "ev-defer-v1",
		AccountID:       "2024010999",
		IP:              "10.133.9.9",
		CampusID:        "ncu",
		Result:          "matched",
		Known:           true,
		Violated:        true,
		EvaluatedAt:     day2,
	}

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT to_char\\(evaluated_at AT TIME ZONE 'Asia/Shanghai'").
		WithArgs("2024010999", "shared-defer-record-only", sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"day", "min_at"}).AddRow("2026-12-09", day1))

	decisionMatcher := jsonFieldMatcher{check: func(m map[string]any) bool {
		return m["delivery_status"] == "record_only" &&
			m["defer_observation_days"] == float64(2) &&
			m["observed_day_count"] == float64(2) &&
			m["required_observation_days"] == float64(3) &&
			m["defer_satisfied"] == false &&
			m["execution_window_label"] == "23:00–07:00" &&
			m["in_execution_window"] == false &&
			m["record_status"] == "仅记录、未执行" &&
			m["estimated_execute_at"] != ""
	}}
	actionParamMatcher := jsonFieldMatcher{check: func(m map[string]any) bool {
		return m["defer_observation_days"] == float64(2) &&
			m["observed_day_count"] == float64(2) &&
			m["required_observation_days"] == float64(3) &&
			m["defer_satisfied"] == false &&
			m["execution_window_label"] == "23:00–07:00" &&
			m["in_execution_window"] == false &&
			m["record_status"] == "仅记录、未执行" &&
			m["estimated_execute_at"] != ""
	}}

	mock.ExpectExec("INSERT INTO policy_decision_records").
		WithArgs(sqlmock.AnyArg(), "exec-defer", "shared-defer-record-only", 1, "2024010999", true, true, sqlmock.AnyArg(), decisionMatcher, "10.133.9.9", "matched", "obs-defer-rec", "ev-defer-v1").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO enforcement_actions").
		WithArgs(sqlmock.AnyArg(), "disconnect", "2024010999", "10.133.9.9", "ncu", "obs-defer-rec", "ev-defer-v1", actionParamMatcher, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO behavior_report_outbox").
		WillReturnResult(sqlmock.NewResult(0, 1))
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
		t.Fatal("expected recorded actionID")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations unmet: %v", err)
	}
}

func TestPolicyCreateRejectsInvalidDeferAndWindow(t *testing.T) {
	s := NewServer(Options{ShadowDir: t.TempDir(), ReadOnly: true})
	for _, body := range []string{
		`{"name":"bad-defer","trigger":"quota_exceeded","limits":{"total":2},"defer_observation_days":4}`,
		`{"name":"bad-window","trigger":"quota_exceeded","limits":{"total":2},"execution_window":{"start_minute":1380}}`,
		`{"name":"equal-window","trigger":"quota_exceeded","limits":{"total":2},"execution_window":{"start_minute":600,"end_minute":600}}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/policies", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		s.handlePolicies(rec, req, "/policies")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for body=%s, got=%d %s", body, rec.Code, rec.Body.String())
		}
	}
}
