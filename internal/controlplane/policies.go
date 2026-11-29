package controlplane

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"proxy-sentinel/internal/proxyprotocol"
	"proxy-sentinel/internal/sharedaccess"
	"reflect"
	"sort"
	"strings"
	"time"

	"proxy-sentinel/internal/policy"
	"proxy-sentinel/internal/store"
)

// evaluatePolicyQuota augments the identity-derived device quota with current
// router observations.  Router evidence is only attributable when the
// observation carries an exact, unambiguous authentication binding in the
// policy scope; an IP-only correlation is deliberately not enough.
func (s *Server) evaluatePolicyQuota(ctx context.Context, account string, sessions []policy.Session, scope policy.Scope, limits policy.Limits, at time.Time) policy.Quota {
	quota := policy.EvaluateQuotaForScope(account, sessions, scope, limits, at)
	if limits.Router == nil {
		return quota
	}
	reader, ok := s.reader.(store.RouterObservationReader)
	if !ok {
		quota.CoverageComplete = false
		quota.State = "unknown"
		quota.Reasons = append(quota.Reasons, "router_observation_unavailable")
		return quota
	}
	matchedSessions := map[string]bool{}
	for _, session := range sessions {
		if session.AccountID == account && session.State(at) == "active" && scope.MatchSession(account, session, at) {
			matchedSessions[session.ID] = true
		}
	}
	seen := map[string]bool{}
	cursor := ""
	for {
		hasBinding := true
		page, err := reader.ListRouterObservations(ctx, store.RouterQuery{Role: "router", HasAuthBinding: &hasBinding, Limit: 100, SeekCursor: cursor})
		if err != nil {
			quota.CoverageComplete = false
			quota.State = "unknown"
			quota.Reasons = append(quota.Reasons, "router_observation_unavailable")
			return quota
		}
		for _, item := range page.Items {
			if item.AssessmentID == "" || seen[item.AssessmentID] || item.Ambiguous || item.Infrastructure || item.Status != "likely" && item.Status != "confirmed" {
				continue
			}
			for _, binding := range item.AuthBindings {
				if binding.AccountID == account && !binding.Ambiguous && matchedSessions[binding.SessionID] {
					seen[item.AssessmentID] = true
					break
				}
			}
		}
		if page.Page.NextCursor == nil || *page.Page.NextCursor == "" {
			break
		}
		next := *page.Page.NextCursor
		if next == cursor {
			quota.CoverageComplete = false
			quota.State = "unknown"
			quota.Reasons = append(quota.Reasons, "router_observation_pagination_stalled")
			return quota
		}
		cursor = next
	}
	quota.Router = len(seen)
	if quota.CoverageComplete && quota.Router > *limits.Router {
		quota.State = "exceeded"
		quota.Reasons = append(quota.Reasons, "router_exceeded")
	}
	return quota
}

func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request, path string) {
	if r.Method != http.MethodGet && strings.Contains(path, sharedaccess.ObservationPolicyID) {
		writeError(w, 403, "builtin_policy_read_only", "内置共享记录策略不提供修改或执行入口")
		return
	}
	if s.operations == nil {
		writeError(w, 503, "policies_unavailable", "策略存储不可用")
		return
	}
	if strings.HasPrefix(path, "/policy-executions/") {
		if r.Method == http.MethodGet && strings.HasSuffix(path, "/approval-preview") {
			s.handlePolicyApprovalPreview(w, r, strings.TrimSuffix(strings.TrimPrefix(path, "/policy-executions/"), "/approval-preview"))
			return
		}

		s.handlePolicyExecutionMutation(w, r, path)
		return
	}
	if strings.HasPrefix(path, "/accounts/") && strings.HasSuffix(path, "/quota") {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed for account quota")
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/accounts/"), "/quota")
		s.policySimulation(w, r, id, "")
		return
	}
	if path == "/policy-executions" && r.Method == http.MethodGet {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		items, err := s.operations.readPolicyExecutions(ctx, r.URL.Query().Get("account_id"))
		if err != nil {
			writeError(w, 503, "policy_storage_failed", err.Error())
			return
		}
		sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
		rows := []proxyprotocol.Result{}
		var evidenceSessions []policy.Session
		needsProxyEvidence := false
		for _, item := range items {
			if len(item.EvidenceIDs) > 0 && (item.Definition.Trigger == "explicit_proxy" || item.Definition.Trigger == "") {
				needsProxyEvidence = true
				break
			}
		}
		if needsProxyEvidence {
			rows, err = s.proxyRows(ctx)
			if err != nil {
				writeError(w, 503, "proxy_evidence_unavailable", err.Error())
				return
			}
			if len(rows) > 0 {
				if reader, ok := s.reader.(store.PolicyIdentityReader); ok {
					evidenceSessions, err = s.policySessions(ctx, reader, time.Now().UTC())
					if err != nil {
						writeError(w, 503, "identity_unavailable", err.Error())
						return
					}
				}
			}
		}
		views := []struct {
			policy.Execution
			ProxyEvidence []proxyprotocol.Result `json:"proxy_evidence"`
		}{}
		for _, e := range items {
			proof := []proxyprotocol.Result{}
			for _, row := range rows {
				for _, id := range e.EvidenceIDs {
					if row.ID == id {
						proof = append(proof, proxyprotocol.Attribute(row, evidenceSessions))
					}
				}
			}
			views = append(views, struct {
				policy.Execution
				ProxyEvidence []proxyprotocol.Result `json:"proxy_evidence"`
			}{e, proof})
		}
		writeJSON(w, 200, map[string]any{"items": views})
		return
	}
	id := strings.TrimPrefix(path, "/policies/")
	if strings.HasSuffix(id, "/simulate") && r.Method == http.MethodPost {
		s.policySimulation(w, r, "", strings.TrimSuffix(id, "/simulate"))
		return
	}
	if path == "/policies" && r.Method == http.MethodGet {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		items, err := s.operations.readPolicyDefinitions(ctx)
		if err != nil {
			writeError(w, 503, "policy_storage_failed", err.Error())
			return
		}
		builtinFound := false
		for i := range items {
			if items[i].ID == sharedaccess.ObservationPolicyID {
				items[i] = sharedaccess.ObservationPolicy()
				items[i].Enabled = s.sharedObservationEnabled
				builtinFound = true
			}
		}
		if !builtinFound {
			builtin := sharedaccess.ObservationPolicy()
			builtin.Enabled = s.sharedObservationEnabled
			items = append(items, builtin)
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].Priority != items[j].Priority {
				return items[i].Priority > items[j].Priority
			}
			return items[i].ID < items[j].ID
		})
		writeJSON(w, 200, map[string]any{"items": items})
		return
	}
	if (path == "/policies" && r.Method == http.MethodPost) || (strings.HasPrefix(path, "/policies/") && r.Method == http.MethodPut) {
		var p policy.Definition
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			writeError(w, 400, "invalid_policy", err.Error())
			return
		}
		if p.ID == sharedaccess.ObservationPolicyID {
			writeError(w, 403, "builtin_policy_read_only", "内置共享记录策略不提供修改或执行入口")
			return
		}
		creating := r.Method == http.MethodPost
		if creating {
			if p.ID == "" {
				p.ID = policy.StableID(p.Name, time.Now().UTC().String())
			}
			p.Enabled = false
		} else if p.ID != id {
			writeError(w, 400, "invalid_policy", "策略 ID 与路径不一致")
			return
		}
		if err := s.bindSRunPolicyConnector(r.Context(), &p); err != nil {
			writeError(w, 400, "invalid_srun4k_policy", err.Error())
			return
		}
		if err := p.Validate(); err != nil {
			writeError(w, 400, "invalid_policy", err.Error())
			return
		}
		if s.operations.db != nil {
			ctx, cancel := contextWithRequestTimeout(r.Context())
			defer cancel()
			saved, err := s.operations.writePolicyDefinition(ctx, p, creating)
			if err == errPolicyConflict {
				writeError(w, 409, "policy_conflict", err.Error())
				return
			}
			if err != nil {
				writeError(w, 503, "policy_storage_failed", err.Error())
				return
			}
			s.appendAudit(r.Context(), "policies.write", saved.ID, "success")
			writeJSON(w, 200, saved)
			return
		}
		s.operations.mu.Lock()
		old, exists := s.operations.doc.Policies[p.ID]
		if s.operations.lockErr != nil {
			err := s.operations.lockErr
			s.operations.mu.Unlock()
			writeError(w, 503, "policy_storage_failed", err.Error())
			return
		}
		if creating && exists || !creating && !exists {
			s.operations.mu.Unlock()
			writeError(w, 409, "policy_conflict", "策略已存在或待更新策略不存在")
			return
		}
		p.Revision = old.Revision + 1
		s.operations.doc.Policies[p.ID] = p
		err := s.operations.saveLocked()
		if err != nil {
			if exists {
				s.operations.doc.Policies[p.ID] = old
			} else {
				delete(s.operations.doc.Policies, p.ID)
			}
		}
		s.operations.mu.Unlock()
		if err != nil {
			writeError(w, 503, "policy_storage_failed", err.Error())
			return
		}
		s.appendAudit(r.Context(), "policies.write", p.ID, "success")
		writeJSON(w, 200, p)
		return
	}
	writeError(w, 405, "method_not_allowed", "不支持的策略操作")
}

// bindSRunPolicyConnector makes the 4K source the authority for choosing its
// execution connector. This prevents API clients from accidentally routing a
// matched 4K identity to another 4K instance or a generic gateway.
func (s *Server) bindSRunPolicyConnector(ctx context.Context, definition *policy.Definition) error {
	srunSource := ""
	for _, source := range definition.Scope.Sources {
		if !strings.HasPrefix(source, "srun4k:") {
			continue
		}
		if srunSource != "" || len(definition.Scope.Sources) != 1 {
			return fmt.Errorf("4K策略必须且只能绑定一个4K身份来源")
		}
		srunSource = source
	}
	if srunSource == "" {
		return nil
	}
	if s.operations == nil || s.operations.db == nil {
		return fmt.Errorf("4K策略连接器目录不可用")
	}
	if len(definition.Stages) == 0 {
		return fmt.Errorf("4K策略至少需要一个处理动作")
	}
	var connectorID string
	if err := s.operations.db.QueryRowContext(ctx, `SELECT connector_id FROM srun4k_integrations WHERE source=$1`, srunSource).Scan(&connectorID); err != nil {
		return fmt.Errorf("4K身份来源没有对应的执行连接器")
	}
	for index := range definition.Stages {
		switch definition.Stages[index].Action {
		case "notify", "disconnect", "disable_account":
			definition.Stages[index].ConnectorID = connectorID
		default:
			return fmt.Errorf("4K策略仅支持消息提醒、强制下线和用户禁用")
		}
	}
	return nil
}

func (s *Server) policySimulation(w http.ResponseWriter, r *http.Request, account, id string) {
	at := time.Now().UTC()
	if r.Method == http.MethodPost {
		var body struct {
			AccountID string     `json:"account_id"`
			At        *time.Time `json:"at"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			writeError(w, 400, "invalid_simulation", err.Error())
			return
		}
		account = body.AccountID
		if body.At != nil {
			at = *body.At
		}
	}
	if account == "" {
		writeError(w, 400, "account_required", "需要账号 ID")
		return
	}
	reader, ok := s.reader.(store.PolicyIdentityReader)
	if !ok {
		writeError(w, 503, "identity_unavailable", "身份数据源不支持配额查询")
		return
	}
	sessions, err := s.policySessions(r.Context(), reader, at)
	if err != nil {
		writeError(w, 503, "identity_unavailable", err.Error())
		return
	}
	defs, err := s.operations.readPolicyDefinitions(r.Context())
	if err != nil {
		writeError(w, 503, "policy_storage_failed", err.Error())
		return
	}
	found := false
	for _, definition := range defs {
		if definition.ID == id {
			found = true
			break
		}
	}
	if id != "" && !found {
		writeError(w, 404, "policy_not_found", "策略不存在")
		return
	}
	selected, explanations := policy.Select(defs, account, sessions, at)
	sharedRows, sharedErr := s.sharedWindows(r.Context(), at)
	evaluations := []map[string]any{}
	for _, p := range defs {
		if id != "" && p.ID != id {
			continue
		}
		input := policy.Input{AccountID: account, Reasons: []string{"risk_evidence_not_evaluated"}}
		item := map[string]any{"policy_id": p.ID}
		if p.Trigger == "quota_exceeded" {
			q := s.evaluatePolicyQuota(r.Context(), account, sessions, p.Scope, p.Limits, at)
			item["quota"] = q
			input.Known = q.CoverageComplete
			input.Violated = q.CoverageComplete && q.State == "exceeded"
			input.Reasons = q.Reasons
			input.DeviceCount, input.MobileCount, input.PCCount, input.RouterCount, input.CoverageComplete = &q.Total, &q.Mobile, &q.PC, &q.Router, &q.CoverageComplete
		}
		if p.Trigger == "session_quota_exceeded" {
			q := policy.EvaluateSessionQuota(account, sessions, p.Scope, p.Limits.Sessions, at)
			item["session_quota"] = q
			input.Known = q.State != "unknown"
			input.Violated = q.State == "exceeded"
			input.Reasons = q.Reasons
			input.EvidenceIDs = append([]string{}, q.SessionIDs...)
			input.SessionCount, input.CoverageComplete = &q.Sessions, &q.CoverageComplete
		}
		if p.Trigger == "explicit_proxy" {
			input = s.proxyPolicyInput(r.Context(), p, account, sessions, at)
			rows, err := s.proxyRows(r.Context())
			if err != nil {
				writeError(w, 503, "proxy_evidence_unavailable", err.Error())
				return
			}
			proof := []proxyprotocol.Result{}
			for _, row := range rows {
				for _, id := range input.EvidenceIDs {
					if row.ID == id {
						proof = append(proof, proxyprotocol.Attribute(row, sessions))
					}
				}
			}
			item["proxy_evidence"] = proof
		}
		if p.Trigger == "shared_access" {
			input = policy.Input{AccountID: account, Reasons: []string{"shared_evidence_unavailable"}}
			if sharedErr == nil {
				rows := sharedaccess.AccountResults(account, sharedRows, s.sharedConfig, sessions, at, time.Duration(p.WindowSeconds)*time.Second)
				item["shared_evaluation"] = rows
				input = sharedaccess.InputWithRecordOnly(account, rows, p.Mode, p.RecordOnly)
			} else {
				item["shared_error"] = sharedErr.Error()
			}
		}
		item["input"] = input
		evaluations = append(evaluations, item)
	}
	sort.Slice(evaluations, func(i, j int) bool {
		return evaluations[i]["policy_id"].(string) < evaluations[j]["policy_id"].(string)
	})
	accountSessions := []policy.Session{}
	for _, session := range sessions {
		if session.AccountID == account {
			accountSessions = append(accountSessions, session)
		}
	}
	writeJSON(w, 200, map[string]any{"account_id": account, "at": at, "inventory": policy.EvaluateQuota(account, sessions, policy.Limits{}, at), "sessions": accountSessions, "selected": selected, "explanations": explanations, "evaluations": evaluations})
}

func (s *Server) handlePolicyExecutionMutation(w http.ResponseWriter, r *http.Request, path string) {
	if strings.HasPrefix(path, "/policy-executions/shared-observe-") {
		writeError(w, 403, "observe_only", "共享记录不支持执行或撤销")
		return
	}
	if s.operations.db != nil && !s.operations.readView {
		s.mutatePolicyExecutionPostgres(w, r, path)
		return
	}
	parts := strings.Split(strings.TrimPrefix(path, "/policy-executions/"), "/")
	if len(parts) != 2 || r.Method != http.MethodPost || (parts[1] != "approve" && parts[1] != "revoke") {
		writeError(w, 405, "invalid_execution_operation", "操作不支持")
		return
	}
	var confirmation struct {
		Fingerprint string `json:"fingerprint"`
	}
	if parts[1] == "approve" && r.Body != nil && r.ContentLength != 0 {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if dec.Decode(&confirmation) != nil {
			writeError(w, 400, "bad_approval", "确认请求格式错误")
			return
		}
		var trailing any
		if dec.Decode(&trailing) != io.EOF {
			writeError(w, 400, "bad_approval", "确认请求存在多余内容")
			return
		}

	}
	var approvalSessions []policy.Session
	var approvalSharedRows []sharedaccess.Window
	var approvalSharedErr error
	if parts[1] == "approve" {
		approvalSharedRows, approvalSharedErr = s.sharedWindows(r.Context(), time.Now().UTC())
		if reader, ok := s.reader.(store.PolicyIdentityReader); ok {
			var err error
			approvalSessions, err = s.policySessions(r.Context(), reader, time.Now().UTC())
			if err != nil {
				writeError(w, 503, "identity_unavailable", err.Error())
				return
			}
		}
	}
	s.operations.mu.Lock()
	e, ok := s.operations.doc.PolicyExecutions[parts[0]]
	if s.operations.lockErr != nil {
		err := s.operations.lockErr
		s.operations.mu.Unlock()
		writeError(w, 503, "policy_storage_failed", err.Error())
		return
	}
	if !ok {
		s.operations.mu.Unlock()
		writeError(w, 404, "execution_not_found", "执行轮次不存在")
		return
	}
	before := e
	actionsBefore := make(map[string]EnforcementAction, len(s.operations.doc.Actions))
	for id, a := range s.operations.doc.Actions {
		actionsBefore[id] = a
	}
	e.Stages = append([]policy.StageState(nil), e.Stages...)
	now := time.Now().UTC()
	if parts[1] == "revoke" {
		s.releasePolicyActionsLocked(e, now, "manual-revoke")
		e = policy.Revoke(e, now)
	} else {
		definitions := []policy.Definition{}
		for _, p := range s.operations.doc.Policies {
			definitions = append(definitions, p)
		}
		if e.Definition.Mode != "manual" || validateCurrentPolicySelection(e, definitions, approvalSessions, now) != nil {
			s.operations.mu.Unlock()
			writeError(w, 409, "policy_review_invalid", "策略已变化或不再适用，请重新试算")
			return
		}
		if e.Definition.Trigger == "quota_exceeded" {
			q := s.evaluatePolicyQuota(r.Context(), e.AccountID, approvalSessions, e.Definition.Scope, e.Definition.Limits, now)
			if !q.CoverageComplete || q.State != "exceeded" {
				s.operations.mu.Unlock()
				writeError(w, 409, "quota_review_invalid", "当前配额违规无法确认")
				return
			}
		}
		if e.Definition.Trigger == "session_quota_exceeded" && policy.EvaluateSessionQuota(e.AccountID, approvalSessions, e.Definition.Scope, e.Definition.Limits.Sessions, now).State != "exceeded" {
			s.operations.mu.Unlock()
			writeError(w, 409, "quota_review_invalid", "当前会话配额违规无法确认")
			return
		}
		if e.Definition.Trigger == "shared_access" {
			input := sharedaccess.InputWithRecordOnly(e.AccountID, sharedaccess.AccountResults(e.AccountID, approvalSharedRows, s.sharedConfig, approvalSessions, now, time.Duration(e.Definition.WindowSeconds)*time.Second), e.Definition.Mode, e.Definition.RecordOnly)
			if approvalSharedErr != nil || !input.Known || !input.Violated || !reflect.DeepEqual(input.EvidenceIDs, e.EvidenceIDs) {
				s.operations.mu.Unlock()
				writeError(w, 409, "shared_review_invalid", "共享证据已变化、过期或账号身份无法确认，请重新试算")
				return
			}
		}
		if e.Definition.Trigger == "explicit_proxy" {
			defs := []policy.Definition{}
			for _, p := range s.operations.doc.Policies {
				defs = append(defs, p)
			}
			chosen, _ := policy.Select(defs, e.AccountID, approvalSessions, now)
			selected := false
			for _, p := range chosen {
				if p.ID == e.PolicyID && p.Revision == e.Definition.Revision && p.Mode == "manual" {
					selected = true
				}
			}
			if !selected {
				s.operations.mu.Unlock()
				writeError(w, 409, "proxy_policy_changed", "策略已变更或账号已豁免，请重新试算")
				return
			}
			input := s.proxyPolicyInput(r.Context(), e.Definition, e.AccountID, approvalSessions, now)
			if e.Definition.Mode != "manual" || !input.Known || !input.Violated || !reflect.DeepEqual(input.EvidenceIDs, e.EvidenceIDs) {
				s.operations.mu.Unlock()
				writeError(w, 409, "proxy_review_invalid", "证据已过期、身份变化或需重新复核")
				return
			}
		}
		found := false
		for i := range e.Stages {
			if e.Stages[i].Status == "awaiting_approval" {
				if e.Definition.Trigger == "shared_access" && (i >= len(e.Definition.Stages) || e.Definition.Stages[i].Action != "disconnect") {
					s.operations.mu.Unlock()
					writeError(w, 409, "shared_action_unavailable", "共享证据当前仅支持人工确认下线")
					return
				}
				if i < len(e.Definition.Stages) && (e.Definition.Stages[i].Action == "disconnect" || confirmation.Fingerprint != "") {
					preview, err := buildPolicyApprovalPreview(e, approvalSessions, now)
					if err != nil || confirmation.Fingerprint == "" || preview.Fingerprint != confirmation.Fingerprint {
						s.operations.mu.Unlock()
						writeError(w, 409, "approval_changed", "确认内容已变化，请重新预览会话、策略与证据")
						return
					}
				}

				if i < len(e.Definition.Stages) && e.Definition.Stages[i].Action == "disconnect" {
					bindings, err := policy.SessionApprovalBindings(e.AccountID, approvalSessions, now)
					if err != nil || len(bindings) == 0 {
						s.operations.mu.Unlock()
						writeError(w, 409, "session_approval_unavailable", "账号会话身份不完整，请刷新后重新确认")
						return
					}
					if err := s.resetUnsentDisconnectsLocked(&e, i, confirmation.Fingerprint, now); err != nil {
						s.operations.mu.Unlock()
						writeError(w, 409, "prior_action_uncertain", "已有动作结果尚未核清，不能通过重新确认重发")
						return
					}
					e.Stages[i].ApprovedSessionBindings = bindings
				}

				e.Stages[i].ApprovedEvidenceIDs = append([]string{}, e.EvidenceIDs...)
				e.Stages[i].Status = "pending_action"
				e.State = "pending_action"
				if i < len(e.Definition.Stages) && e.Definition.Stages[i].Action == "disconnect" {
					s.createPolicyActionsLocked(&e, i, approvalSessions, now)
					e.State = e.Stages[i].Status
				}
				found = true
				break
			}
		}
		if !found {
			s.operations.mu.Unlock()
			writeError(w, 409, "no_pending_approval", "没有待确认阶段")
			return
		}
	}
	s.operations.doc.PolicyExecutions[e.ID] = e
	err := s.operations.saveLocked()
	if err != nil {
		s.operations.doc.PolicyExecutions[e.ID] = before
		s.operations.doc.Actions = actionsBefore
	}
	s.operations.mu.Unlock()
	if err != nil {
		writeError(w, 503, "policy_storage_failed", err.Error())
		return
	}
	s.appendAudit(r.Context(), "policies."+parts[1], e.ID, "success")
	writeJSON(w, 200, e)
}
