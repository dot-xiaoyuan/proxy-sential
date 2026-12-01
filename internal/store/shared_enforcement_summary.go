package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/sharedaccess"
)

type latestEnforcementSummary struct {
	PolicyID       string
	DecisionResult string
	ActionType     string
	ActionStatus   string
	ActionMode     string
	ActionAt       string
}

// buildDeviceTypeCounts 按归一化设备类型统计识别出的终端数量，缺失类型不进行伪造归类。
func buildDeviceTypeCounts(devices []sharedaccess.KnownDevice) map[string]int {
	if len(devices) == 0 {
		return nil
	}
	counts := make(map[string]int)
	for _, dev := range devices {
		kind := normalizeDisplayDeviceType(dev.DeviceType)
		if kind == "" {
			continue
		}
		counts[kind]++
	}
	if len(counts) == 0 {
		return nil
	}
	return counts
}

func normalizeDisplayDeviceType(value string) string {
	v := strings.ToLower(strings.TrimSpace(value))
	switch v {
	case "", "unknown", "other_unknown":
		return ""
	case "mobile":
		return "phone"
	case "desktop":
		return "pc"
	case "access_point":
		return "ap"
	default:
		return v
	}
}

// loadLatestEnforcementByObservationIDs 单次按索引批量查询各 observation_id 最新的策略判定与执行动作摘要。
// 查询发生非致命错误时安全降级返回空映射，避免影响主列表可用性。
func loadLatestEnforcementByObservationIDs(ctx context.Context, db *sql.DB, observationIDs []string, actionIDs []string) map[string]latestEnforcementSummary {
	out := make(map[string]latestEnforcementSummary)
	if db == nil || (len(observationIDs) == 0 && len(actionIDs) == 0) {
		return out
	}

	uniqueObs := dedupeNonEmptyStrings(observationIDs)
	executionIDs := make([]string, 0, len(uniqueObs))
	execToObs := make(map[string][]string, len(uniqueObs))
	actionToObs := make(map[string][]string, len(actionIDs))

	for idx, obsID := range observationIDs {
		if idx < len(actionIDs) {
			actID := strings.TrimSpace(actionIDs[idx])
			if actID != "" && obsID != "" {
				actionToObs[actID] = append(actionToObs[actID], obsID)
			}
		}
	}

	if len(uniqueObs) > 0 {
		rows, err := db.QueryContext(ctx, `
			SELECT DISTINCT ON (observation_id)
			       observation_id,
			       result,
			       evaluated_at,
			       COALESCE(document->>'policy_id', ''),
			       COALESCE(document->>'planned_action', ''),
			       COALESCE(document->>'mode', ''),
			       COALESCE(document->>'execution_id', ''),
			       COALESCE(document->>'delivery_status', '')
			FROM policy_decision_records
			WHERE observation_id = ANY($1)
			ORDER BY observation_id, evaluated_at DESC, decision_id DESC
		`, uniqueObs)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var obsID, result, policyID, plannedAction, mode, executionID, deliveryStatus string
				var evaluatedAt time.Time
				if scanErr := rows.Scan(&obsID, &result, &evaluatedAt, &policyID, &plannedAction, &mode, &executionID, &deliveryStatus); scanErr != nil {
					continue
				}
				summary := latestEnforcementSummary{
					PolicyID:       policyID,
					DecisionResult: result,
					ActionType:     plannedAction,
					ActionMode:     mode,
					ActionAt:       evaluatedAt.UTC().Format(time.RFC3339Nano),
				}
				if deliveryStatus != "" {
					summary.ActionStatus = deliveryStatus
				} else if result == "matched" && (mode == "" || mode == "record_only" || mode == "shadow") {
					summary.ActionStatus = "record_only"
				}
				out[obsID] = summary
				if executionID != "" {
					executionIDs = append(executionIDs, executionID)
					execToObs[executionID] = append(execToObs[executionID], obsID)
				}
			}
		}
	}

	uniqueExecIDs := dedupeNonEmptyStrings(executionIDs)
	uniqueActIDs := dedupeNonEmptyStrings(actionIDs)
	if len(uniqueExecIDs) > 0 || len(uniqueActIDs) > 0 {
		if uniqueActIDs == nil {
			uniqueActIDs = []string{}
		}
		if uniqueExecIDs == nil {
			uniqueExecIDs = []string{}
		}
		rows, err := db.QueryContext(ctx, `
			SELECT action_id,
			       COALESCE(policy_parameters->>'execution_id', ''),
			       action_type,
			       status,
			       mode,
			       created_at
			FROM enforcement_actions
			WHERE ($1::text[] <> '{}'::text[] AND action_id = ANY($1))
			   OR ($2::text[] <> '{}'::text[] AND (policy_parameters->>'execution_id') = ANY($2))
			ORDER BY created_at DESC, action_id DESC
		`, uniqueActIDs, uniqueExecIDs)
		if err == nil {
			defer rows.Close()
			applied := make(map[string]bool)
			for rows.Next() {
				var actID, execID, actType, actStatus, actMode string
				var createdAt time.Time
				if scanErr := rows.Scan(&actID, &execID, &actType, &actStatus, &actMode, &createdAt); scanErr != nil {
					continue
				}
				targetObs := append([]string{}, actionToObs[actID]...)
				targetObs = append(targetObs, execToObs[execID]...)
				for _, obsID := range dedupeNonEmptyStrings(targetObs) {
					if applied[obsID] {
						continue
					}
					applied[obsID] = true
					cur := out[obsID]
					cur.ActionType = actType
					cur.ActionStatus = actStatus
					cur.ActionMode = actMode
					cur.ActionAt = createdAt.UTC().Format(time.RFC3339Nano)
					out[obsID] = cur
				}
			}
		}
	}

	return out
}

func dedupeNonEmptyStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		v := strings.TrimSpace(value)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

func applySummaryToSharedBehavior(items []sharedaccess.BehaviorAssessment, summaries map[string]latestEnforcementSummary) {
	for i := range items {
		summary, ok := summaries[strings.TrimSpace(items[i].ObservationID)]
		if !ok {
			continue
		}
		items[i].LatestPolicyID = summary.PolicyID
		items[i].LatestDecisionResult = summary.DecisionResult
		items[i].LatestActionType = summary.ActionType
		items[i].LatestActionStatus = summary.ActionStatus
		items[i].LatestActionMode = summary.ActionMode
		items[i].LatestActionAt = summary.ActionAt
	}
}

func buildRouterSharedDevices(devices []sharedaccess.KnownDevice) []evidence.RouterSharedDevice {
	if len(devices) == 0 {
		return nil
	}
	out := make([]evidence.RouterSharedDevice, 0, min(len(devices), 12))
	for _, d := range devices {
		if len(out) >= 12 {
			break
		}
		item := evidence.RouterSharedDevice{
			DeviceType: normalizeDisplayDeviceType(d.DeviceType),
			Brand:      d.Brand,
			Model:      d.Model,
			OSFamily:   d.OSFamily,
		}
		if !d.FirstSeen.IsZero() {
			item.FirstSeen = d.FirstSeen.UTC().Format(time.RFC3339Nano)
		}
		if !d.LastSeen.IsZero() {
			item.LastSeen = d.LastSeen.UTC().Format(time.RFC3339Nano)
		}
		if item.DeviceType == "" && item.Brand == "" && item.Model == "" && item.OSFamily == "" {
			continue
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func routerSharedSummaryPriorityBetter(a, b sharedaccess.BehaviorAssessment) bool {
	if a.Current != b.Current {
		return a.Current
	}
	rank := func(s string) int {
		switch s {
		case "confirmed":
			return 3
		case "likely":
			return 2
		case "candidate":
			return 1
		default:
			return 0
		}
	}
	if ra, rb := rank(a.Status), rank(b.Status); ra != rb {
		return ra > rb
	}
	return !slices.Equal([]time.Time{a.LastSeen}, []time.Time{b.LastSeen}) && a.LastSeen.After(b.LastSeen)
}
