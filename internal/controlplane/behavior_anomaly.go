package controlplane

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxy-sentinel/internal/behavioranomaly"
	"proxy-sentinel/internal/behaviorreport"
	"proxy-sentinel/internal/store"
)

// BehaviorAnomalyRun 记录一次异常上网行为分析扫描任务。
type BehaviorAnomalyRun struct {
	RunID         string `json:"run_id"`
	Trigger       string `json:"trigger"`
	Status        string `json:"status"`
	LookbackHours int    `json:"lookback_hours"`
	FindingsCount int    `json:"findings_count"`
	HighRiskCount int    `json:"high_risk_count"`
	DurationMS    int64  `json:"duration_ms"`
	ErrorMessage  string `json:"error_message,omitempty"`
	StartedAt     string `json:"started_at"`
	FinishedAt    string `json:"finished_at"`
}

// BehaviorAnomalyOverview 为总览页与异常行为研判页顶部统计视图。
type BehaviorAnomalyOverview struct {
	Enabled             bool                `json:"enabled"`
	BuiltinPackVersion  string              `json:"builtin_pack_version"`
	TotalOpen           int                 `json:"total_open"`
	CriticalCount       int                 `json:"critical_count"`
	HighCount           int                 `json:"high_count"`
	MediumCount         int                 `json:"medium_count"`
	LowCount            int                 `json:"low_count"`
	AffectedIPs         int                 `json:"affected_ips"`
	AffectedAccounts    int                 `json:"affected_accounts"`
	CategoryCounts      map[string]int      `json:"category_counts"`
	StatusCounts        map[string]int      `json:"status_counts"`
	LatestRun           *BehaviorAnomalyRun `json:"latest_run,omitempty"`
}

// BehaviorAnomalyListResponse 为异常行为列表分页响应。
type BehaviorAnomalyListResponse struct {
	Items []behavioranomaly.Finding `json:"items"`
	Total int                       `json:"total"`
	Page  int                       `json:"page"`
	Limit int                       `json:"limit"`
}

// BehaviorAnomalyRulesResponse 返回当前配置、内置情报包统计、自定义规则与近期运行记录。
type BehaviorAnomalyRulesResponse struct {
	Config             behavioranomaly.Config       `json:"config"`
	BuiltinPackVersion string                       `json:"builtin_pack_version"`
	BuiltinDomains     int                          `json:"builtin_domains"`
	BuiltinPorts       int                          `json:"builtin_ports"`
	BuiltinWhitelist   int                          `json:"builtin_whitelist"`
	CustomRules        []behavioranomaly.CustomRule `json:"custom_rules"`
	RecentRuns         []BehaviorAnomalyRun         `json:"recent_runs"`
}

type behaviorAnomalyReviewRequest struct {
	Status       string `json:"status"` // confirmed | false_positive | whitelisted | open
	Note         string `json:"note"`
	AddWhitelist bool   `json:"add_whitelist"`
	WhitelistVal string `json:"whitelist_value"`
	WhitelistTyp string `json:"whitelist_type"` // whitelist_domain | whitelist_ip
}

type behaviorAnomalyImportRequest struct {
	RuleType string `json:"rule_type"` // intel_domain | high_risk_port | whitelist_domain | whitelist_ip
	Category string `json:"category"`
	Severity string `json:"severity"`
	Label    string `json:"label"`
	Lines    string `json:"lines"`
}

type behaviorAnomalyFileDoc struct {
	Config   behavioranomaly.Config       `json:"config"`
	Rules    []behavioranomaly.CustomRule `json:"rules"`
	Findings []behavioranomaly.Finding    `json:"findings"`
	Runs     []BehaviorAnomalyRun         `json:"runs"`
}

type behaviorAnomalyManager struct {
	mu       sync.RWMutex
	db       *sql.DB
	filePath string
	scanMu   sync.Mutex
	doc      behaviorAnomalyFileDoc
}

func newBehaviorAnomalyManager(db *sql.DB, filePath string) *behaviorAnomalyManager {
	mgr := &behaviorAnomalyManager{
		db:       db,
		filePath: filePath,
		doc: behaviorAnomalyFileDoc{
			Config:   behavioranomaly.DefaultConfig(),
			Rules:    []behavioranomaly.CustomRule{},
			Findings: []behavioranomaly.Finding{},
			Runs:     []BehaviorAnomalyRun{},
		},
	}
	if db == nil && strings.TrimSpace(filePath) != "" {
		if raw, err := os.ReadFile(filePath); err == nil {
			loaded := behaviorAnomalyFileDoc{Config: behavioranomaly.DefaultConfig()}
			if json.Unmarshal(raw, &loaded) == nil {
				loaded.Config = loaded.Config.Normalize()
				mgr.doc = loaded
			}
		}
	}
	return mgr
}

func (m *behaviorAnomalyManager) saveFileLocked() {
	if m.db != nil || strings.TrimSpace(m.filePath) == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(m.filePath), 0o700); err != nil {
		return
	}
	raw, err := json.MarshalIndent(m.doc, "", "  ")
	if err != nil {
		return
	}
	tmp := m.filePath + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, m.filePath)
	}
}

func (m *behaviorAnomalyManager) loadConfig(ctx context.Context) (behavioranomaly.Config, error) {
	if m.db == nil {
		m.mu.RLock()
		defer m.mu.RUnlock()
		return m.doc.Config.Normalize(), nil
	}
	var raw []byte
	err := m.db.QueryRowContext(ctx, `SELECT config_json FROM behavior_anomaly_config WHERE id = 'default'`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return behavioranomaly.DefaultConfig(), nil
	}
	if err != nil {
		return behavioranomaly.DefaultConfig(), err
	}
	cfg := behavioranomaly.DefaultConfig()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return behavioranomaly.DefaultConfig(), err
	}
	return cfg.Normalize(), nil
}

func (m *behaviorAnomalyManager) saveConfig(ctx context.Context, cfg behavioranomaly.Config) (behavioranomaly.Config, error) {
	cfg = cfg.Normalize()
	if m.db == nil {
		m.mu.Lock()
		m.doc.Config = cfg
		m.saveFileLocked()
		m.mu.Unlock()
		return cfg, nil
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return cfg, err
	}
	_, err = m.db.ExecContext(ctx, `
		INSERT INTO behavior_anomaly_config (id, config_json, updated_at)
		VALUES ('default', $1::jsonb, now())
		ON CONFLICT (id) DO UPDATE SET config_json = EXCLUDED.config_json, updated_at = now()
	`, string(raw))
	return cfg, err
}

func (m *behaviorAnomalyManager) listRules(ctx context.Context) ([]behavioranomaly.CustomRule, error) {
	if m.db == nil {
		m.mu.RLock()
		defer m.mu.RUnlock()
		out := make([]behavioranomaly.CustomRule, len(m.doc.Rules))
		copy(out, m.doc.Rules)
		return out, nil
	}
	rows, err := m.db.QueryContext(ctx, `
		SELECT rule_id, rule_type, category, severity, value, label, source, enabled, created_by, created_at
		FROM behavior_anomaly_rules
		ORDER BY created_at DESC, rule_id ASC
		LIMIT 2000
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []behavioranomaly.CustomRule{}
	for rows.Next() {
		var r behavioranomaly.CustomRule
		var createdAt time.Time
		if err := rows.Scan(&r.RuleID, &r.RuleType, &r.Category, &r.Severity, &r.Value, &r.Label, &r.Source, &r.Enabled, &r.CreatedBy, &createdAt); err != nil {
			return nil, err
		}
		r.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (m *behaviorAnomalyManager) upsertRule(ctx context.Context, rule behavioranomaly.CustomRule) (behavioranomaly.CustomRule, error) {
	rule.Value = strings.ToLower(strings.TrimSpace(rule.Value))
	if rule.Value == "" {
		return rule, errors.New("规则值不能为空")
	}
	if rule.RuleID == "" {
		h := sha1.Sum([]byte(string(rule.RuleType) + "|" + rule.Value))
		rule.RuleID = "bar-" + hex.EncodeToString(h[:8])
	}
	if rule.Source == "" {
		rule.Source = "custom"
	}
	if rule.CreatedAt == "" {
		rule.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}

	if m.db == nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		for i := range m.doc.Rules {
			if m.doc.Rules[i].RuleType == rule.RuleType && strings.EqualFold(m.doc.Rules[i].Value, rule.Value) {
				rule.RuleID = m.doc.Rules[i].RuleID
				m.doc.Rules[i] = rule
				m.saveFileLocked()
				return rule, nil
			}
		}
		m.doc.Rules = append([]behavioranomaly.CustomRule{rule}, m.doc.Rules...)
		m.saveFileLocked()
		return rule, nil
	}
	_, err := m.db.ExecContext(ctx, `
		INSERT INTO behavior_anomaly_rules (rule_id, rule_type, category, severity, value, label, source, enabled, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
		ON CONFLICT (rule_type, lower(value)) DO UPDATE SET
			category = EXCLUDED.category,
			severity = EXCLUDED.severity,
			label = EXCLUDED.label,
			source = EXCLUDED.source,
			enabled = EXCLUDED.enabled
	`, rule.RuleID, string(rule.RuleType), string(rule.Category), string(rule.Severity), rule.Value, rule.Label, rule.Source, rule.Enabled, rule.CreatedBy)
	return rule, err
}

func (m *behaviorAnomalyManager) deleteRule(ctx context.Context, ruleID string) error {
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" {
		return errors.New("规则 ID 不能为空")
	}
	if m.db == nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		next := m.doc.Rules[:0]
		for _, r := range m.doc.Rules {
			if r.RuleID != ruleID {
				next = append(next, r)
			}
		}
		m.doc.Rules = next
		m.saveFileLocked()
		return nil
	}
	_, err := m.db.ExecContext(ctx, `DELETE FROM behavior_anomaly_rules WHERE rule_id = $1`, ruleID)
	return err
}

func (m *behaviorAnomalyManager) upsertFindings(ctx context.Context, bucketDate string, findings []behavioranomaly.Finding) error {
	activeIDs := make(map[string]struct{}, len(findings))
	for _, f := range findings {
		activeIDs[f.FindingID] = struct{}{}
	}
	if m.db == nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		// 同步清理不再活跃的未研判(open)线索（含跨天重复与规则升级后已失效的旧误报），永久保留所有已人工研判记录
		filtered := make([]behavioranomaly.Finding, 0, len(m.doc.Findings)+len(findings))
		index := make(map[string]int, len(m.doc.Findings))
		for _, f := range m.doc.Findings {
			if bucketDate != "" && f.Status == behavioranomaly.StatusOpen {
				if _, stillActive := activeIDs[f.FindingID]; !stillActive {
					continue
				}
			}
			index[f.FindingID] = len(filtered)
			filtered = append(filtered, f)
		}
		for _, f := range findings {
			if idx, ok := index[f.FindingID]; ok {
				existing := filtered[idx]
				// 保留已人工研判的状态与备注
				if existing.Status != behavioranomaly.StatusOpen {
					f.Status = existing.Status
					f.ReviewedBy = existing.ReviewedBy
					f.ReviewNote = existing.ReviewNote
				}
				filtered[idx] = f
			} else {
				index[f.FindingID] = len(filtered)
				filtered = append(filtered, f)
			}
		}
		m.doc.Findings = filtered
		m.saveFileLocked()
		return nil
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if len(findings) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO behavior_anomaly_findings (
				finding_id, bucket_date, subject_ip, account_id, campus_id, sensor_id,
				category, rule_key, rule_name, severity, score, status, title, summary,
				primary_value, evidence_json, metrics_json, first_seen, last_seen, updated_at
			) VALUES (
				$1, $2, $3, $4, $5, $6,
				$7, $8, $9, $10, $11, $12, $13, $14,
				$15, $16::jsonb, $17::jsonb, $18, $19, now()
			)
			ON CONFLICT (finding_id) DO UPDATE SET
				account_id = CASE WHEN EXCLUDED.account_id != '' THEN EXCLUDED.account_id ELSE behavior_anomaly_findings.account_id END,
				campus_id = CASE WHEN EXCLUDED.campus_id != '' THEN EXCLUDED.campus_id ELSE behavior_anomaly_findings.campus_id END,
				category = EXCLUDED.category,
				severity = EXCLUDED.severity,
				score = EXCLUDED.score,
				rule_name = EXCLUDED.rule_name,
				title = EXCLUDED.title,
				summary = EXCLUDED.summary,
				evidence_json = EXCLUDED.evidence_json,
				metrics_json = EXCLUDED.metrics_json,
				first_seen = LEAST(behavior_anomaly_findings.first_seen, EXCLUDED.first_seen),
				last_seen = GREATEST(behavior_anomaly_findings.last_seen, EXCLUDED.last_seen),
				updated_at = now()
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()

		for _, f := range findings {
			evJSON, _ := json.Marshal(f.Evidence)
			metJSON, _ := json.Marshal(f.Metrics)
			firstT, _ := time.Parse(time.RFC3339, f.FirstSeen)
			if firstT.IsZero() {
				firstT = time.Now().UTC()
			}
			lastT, _ := time.Parse(time.RFC3339, f.LastSeen)
			if lastT.IsZero() {
				lastT = firstT
			}
			if _, err := stmt.ExecContext(ctx,
				f.FindingID, f.BucketDate, f.SubjectIP, f.AccountID, f.CampusID, f.SensorID,
				string(f.Category), f.RuleKey, f.RuleName, string(f.Severity), f.Score, string(f.Status), f.Title, f.Summary,
				f.PrimaryValue, string(evJSON), string(metJSON), firstT, lastT,
			); err != nil {
				return err
			}
		}
	}

	// 同步清理不再活跃的未研判(open)线索（含跨天重复与规则升级后已失效的旧误报），永久保留 confirmed/false_positive/whitelisted 人工研判记录
	if bucketDate != "" {
		if len(findings) == 0 {
			if _, err := tx.ExecContext(ctx, `
				DELETE FROM behavior_anomaly_findings
				WHERE status = 'open'
			`); err != nil {
				return err
			}
		} else {
			keepIDs := make([]string, 0, len(findings))
			for _, f := range findings {
				keepIDs = append(keepIDs, f.FindingID)
			}
			keepJSON, _ := json.Marshal(keepIDs)
			if _, err := tx.ExecContext(ctx, `
				DELETE FROM behavior_anomaly_findings
				WHERE status = 'open'
				  AND NOT (finding_id = ANY(ARRAY(SELECT jsonb_array_elements_text($1::jsonb))))
			`, string(keepJSON)); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (m *behaviorAnomalyManager) recordRun(ctx context.Context, run BehaviorAnomalyRun) error {
	if m.db == nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.doc.Runs = append([]BehaviorAnomalyRun{run}, m.doc.Runs...)
		if len(m.doc.Runs) > 30 {
			m.doc.Runs = m.doc.Runs[:30]
		}
		m.saveFileLocked()
		return nil
	}
	startedAt, _ := time.Parse(time.RFC3339, run.StartedAt)
	finishedAt, _ := time.Parse(time.RFC3339, run.FinishedAt)
	_, err := m.db.ExecContext(ctx, `
		INSERT INTO behavior_anomaly_runs (
			run_id, trigger, status, lookback_hours, findings_count, high_risk_count,
			duration_ms, error_message, started_at, finished_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, run.RunID, run.Trigger, run.Status, run.LookbackHours, run.FindingsCount, run.HighRiskCount,
		run.DurationMS, run.ErrorMessage, startedAt, finishedAt)
	return err
}

func (m *behaviorAnomalyManager) listRecentRuns(ctx context.Context, limit int) ([]BehaviorAnomalyRun, error) {
	if limit <= 0 {
		limit = 10
	}
	if m.db == nil {
		m.mu.RLock()
		defer m.mu.RUnlock()
		n := len(m.doc.Runs)
		if n > limit {
			n = limit
		}
		out := make([]BehaviorAnomalyRun, n)
		copy(out, m.doc.Runs[:n])
		return out, nil
	}
	rows, err := m.db.QueryContext(ctx, `
		SELECT run_id, trigger, status, lookback_hours, findings_count, high_risk_count,
		       duration_ms, error_message, started_at, finished_at
		FROM behavior_anomaly_runs
		ORDER BY started_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BehaviorAnomalyRun{}
	for rows.Next() {
		var r BehaviorAnomalyRun
		var startedAt, finishedAt time.Time
		if err := rows.Scan(&r.RunID, &r.Trigger, &r.Status, &r.LookbackHours, &r.FindingsCount, &r.HighRiskCount,
			&r.DurationMS, &r.ErrorMessage, &startedAt, &finishedAt); err != nil {
			return nil, err
		}
		r.StartedAt = startedAt.UTC().Format(time.RFC3339)
		r.FinishedAt = finishedAt.UTC().Format(time.RFC3339)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (m *behaviorAnomalyManager) listFindings(ctx context.Context, category, severity, status, ruleKey, keyword string, page, limit int) (BehaviorAnomalyListResponse, error) {
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > 100 {
		limit = 20
	}
	category = strings.TrimSpace(category)
	severity = strings.TrimSpace(severity)
	status = strings.TrimSpace(status)
	ruleKey = strings.TrimSpace(ruleKey)
	keyword = strings.ToLower(strings.TrimSpace(keyword))

	if m.db == nil {
		m.mu.RLock()
		defer m.mu.RUnlock()
		filtered := make([]behavioranomaly.Finding, 0, len(m.doc.Findings))
		for _, f := range m.doc.Findings {
			if category != "" && string(f.Category) != category {
				continue
			}
			if severity != "" && string(f.Severity) != severity {
				continue
			}
			if status != "" && string(f.Status) != status {
				continue
			}
			if ruleKey != "" && f.RuleKey != ruleKey {
				continue
			}
			if keyword != "" {
				haystack := strings.ToLower(f.SubjectIP + " " + f.AccountID + " " + f.Title + " " + f.Summary + " " + f.PrimaryValue + " " + strings.Join(f.Evidence, " "))
				if !strings.Contains(haystack, keyword) {
					continue
				}
			}
			filtered = append(filtered, f)
		}
		sort.Slice(filtered, func(i, j int) bool {
			if filtered[i].Score != filtered[j].Score {
				return filtered[i].Score > filtered[j].Score
			}
			return filtered[i].LastSeen > filtered[j].LastSeen
		})
		total := len(filtered)
		start := (page - 1) * limit
		if start >= total {
			return BehaviorAnomalyListResponse{Items: []behavioranomaly.Finding{}, Total: total, Page: page, Limit: limit}, nil
		}
		end := start + limit
		if end > total {
			end = total
		}
		return BehaviorAnomalyListResponse{Items: filtered[start:end], Total: total, Page: page, Limit: limit}, nil
	}

	where := []string{"1=1"}
	args := []any{}
	argIdx := 1
	if category != "" {
		where = append(where, fmt.Sprintf("category = $%d", argIdx))
		args = append(args, category)
		argIdx++
	}
	if severity != "" {
		where = append(where, fmt.Sprintf("severity = $%d", argIdx))
		args = append(args, severity)
		argIdx++
	}
	if status != "" {
		where = append(where, fmt.Sprintf("status = $%d", argIdx))
		args = append(args, status)
		argIdx++
	}
	if ruleKey != "" {
		where = append(where, fmt.Sprintf("rule_key = $%d", argIdx))
		args = append(args, ruleKey)
		argIdx++
	}
	if keyword != "" {
		where = append(where, fmt.Sprintf("(lower(subject_ip) LIKE $%d OR lower(account_id) LIKE $%d OR lower(title) LIKE $%d OR lower(primary_value) LIKE $%d)", argIdx, argIdx, argIdx, argIdx))
		args = append(args, "%"+keyword+"%")
		argIdx++
	}
	whereSQL := strings.Join(where, " AND ")

	var total int
	if err := m.db.QueryRowContext(ctx, "SELECT count(*) FROM behavior_anomaly_findings WHERE "+whereSQL, args...).Scan(&total); err != nil {
		return BehaviorAnomalyListResponse{}, err
	}

	offset := (page - 1) * limit
	querySQL := fmt.Sprintf(`
		SELECT finding_id, bucket_date, subject_ip, account_id, campus_id, sensor_id,
		       category, rule_key, rule_name, severity, score, status, title, summary,
		       primary_value, evidence_json, metrics_json, first_seen, last_seen, updated_at,
		       reviewed_by, review_note
		FROM behavior_anomaly_findings
		WHERE %s
		ORDER BY score DESC, last_seen DESC
		LIMIT $%d OFFSET $%d
	`, whereSQL, argIdx, argIdx+1)
	args = append(args, limit, offset)
	rows, err := m.db.QueryContext(ctx, querySQL, args...)
	if err != nil {
		return BehaviorAnomalyListResponse{}, err
	}
	defer rows.Close()
	items := []behavioranomaly.Finding{}
	for rows.Next() {
		f, err := scanBehaviorAnomalyFinding(rows)
		if err != nil {
			return BehaviorAnomalyListResponse{}, err
		}
		items = append(items, f)
	}
	return BehaviorAnomalyListResponse{Items: items, Total: total, Page: page, Limit: limit}, rows.Err()
}

func scanBehaviorAnomalyFinding(scanner interface{ Scan(...any) error }) (behavioranomaly.Finding, error) {
	var f behavioranomaly.Finding
	var evRaw, metRaw []byte
	var firstT, lastT, updT time.Time
	err := scanner.Scan(
		&f.FindingID, &f.BucketDate, &f.SubjectIP, &f.AccountID, &f.CampusID, &f.SensorID,
		&f.Category, &f.RuleKey, &f.RuleName, &f.Severity, &f.Score, &f.Status, &f.Title, &f.Summary,
		&f.PrimaryValue, &evRaw, &metRaw, &firstT, &lastT, &updT,
		&f.ReviewedBy, &f.ReviewNote,
	)
	if err != nil {
		return f, err
	}
	_ = json.Unmarshal(evRaw, &f.Evidence)
	if f.Evidence == nil {
		f.Evidence = []string{}
	}
	_ = json.Unmarshal(metRaw, &f.Metrics)
	if f.Metrics == nil {
		f.Metrics = map[string]any{}
	}
	f.FirstSeen = firstT.UTC().Format(time.RFC3339)
	f.LastSeen = lastT.UTC().Format(time.RFC3339)
	f.UpdatedAt = updT.UTC().Format(time.RFC3339)
	return f, nil
}

func (m *behaviorAnomalyManager) overview(ctx context.Context) (BehaviorAnomalyOverview, error) {
	cfg, _ := m.loadConfig(ctx)
	ov := BehaviorAnomalyOverview{
		Enabled:            cfg.Enabled,
		BuiltinPackVersion: behavioranomaly.BuiltinPackVersion,
		CategoryCounts: map[string]int{
			string(behavioranomaly.CategoryC2Tunnel):      0,
			string(behavioranomaly.CategoryMalwareMining): 0,
			string(behavioranomaly.CategoryBaselineAbuse): 0,
			string(behavioranomaly.CategoryCompliance):    0,
		},
		StatusCounts: map[string]int{
			string(behavioranomaly.StatusOpen):          0,
			string(behavioranomaly.StatusConfirmed):     0,
			string(behavioranomaly.StatusFalsePositive): 0,
			string(behavioranomaly.StatusWhitelisted):   0,
		},
	}
	if runs, err := m.listRecentRuns(ctx, 1); err == nil && len(runs) > 0 {
		ov.LatestRun = &runs[0]
	}

	if m.db == nil {
		m.mu.RLock()
		defer m.mu.RUnlock()
		ips := map[string]struct{}{}
		accs := map[string]struct{}{}
		for _, f := range m.doc.Findings {
			ov.StatusCounts[string(f.Status)]++
			if f.Status == behavioranomaly.StatusOpen || f.Status == behavioranomaly.StatusConfirmed {
				ov.TotalOpen++
				ov.CategoryCounts[string(f.Category)]++
				switch f.Severity {
				case behavioranomaly.SeverityCritical:
					ov.CriticalCount++
				case behavioranomaly.SeverityHigh:
					ov.HighCount++
				case behavioranomaly.SeverityMedium:
					ov.MediumCount++
				default:
					ov.LowCount++
				}
				if f.SubjectIP != "" {
					ips[f.SubjectIP] = struct{}{}
				}
				if f.AccountID != "" {
					accs[f.AccountID] = struct{}{}
				}
			}
		}
		ov.AffectedIPs = len(ips)
		ov.AffectedAccounts = len(accs)
		return ov, nil
	}

	rows, err := m.db.QueryContext(ctx, `
		SELECT status, category, severity, count(*), count(DISTINCT subject_ip), count(DISTINCT NULLIF(account_id, ''))
		FROM behavior_anomaly_findings
		GROUP BY status, category, severity
	`)
	if err != nil {
		return ov, err
	}
	defer rows.Close()
	for rows.Next() {
		var status, category, severity string
		var cnt, ips, accs int
		if err := rows.Scan(&status, &category, &severity, &cnt, &ips, &accs); err != nil {
			return ov, err
		}
		ov.StatusCounts[status] += cnt
		if status == string(behavioranomaly.StatusOpen) || status == string(behavioranomaly.StatusConfirmed) {
			ov.TotalOpen += cnt
			ov.CategoryCounts[category] += cnt
			switch behavioranomaly.Severity(severity) {
			case behavioranomaly.SeverityCritical:
				ov.CriticalCount += cnt
			case behavioranomaly.SeverityHigh:
				ov.HighCount += cnt
			case behavioranomaly.SeverityMedium:
				ov.MediumCount += cnt
			default:
				ov.LowCount += cnt
			}
		}
	}
	_ = m.db.QueryRowContext(ctx, `
		SELECT count(DISTINCT subject_ip), count(DISTINCT NULLIF(account_id, ''))
		FROM behavior_anomaly_findings
		WHERE status IN ('open', 'confirmed')
	`).Scan(&ov.AffectedIPs, &ov.AffectedAccounts)
	return ov, rows.Err()
}

func (m *behaviorAnomalyManager) reviewFinding(ctx context.Context, findingID string, status behavioranomaly.FindingStatus, actor, note string) (behavioranomaly.Finding, error) {
	if m.db == nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		for i := range m.doc.Findings {
			if m.doc.Findings[i].FindingID == findingID {
				m.doc.Findings[i].Status = status
				m.doc.Findings[i].ReviewedBy = actor
				m.doc.Findings[i].ReviewNote = note
				m.doc.Findings[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
				m.saveFileLocked()
				return m.doc.Findings[i], nil
			}
		}
		return behavioranomaly.Finding{}, sql.ErrNoRows
	}
	row := m.db.QueryRowContext(ctx, `
		UPDATE behavior_anomaly_findings
		SET status = $2, reviewed_by = $3, review_note = $4, updated_at = now()
		WHERE finding_id = $1
		RETURNING finding_id, bucket_date, subject_ip, account_id, campus_id, sensor_id,
		          category, rule_key, rule_name, severity, score, status, title, summary,
		          primary_value, evidence_json, metrics_json, first_seen, last_seen, updated_at,
		          reviewed_by, review_note
	`, findingID, string(status), actor, note)
	return scanBehaviorAnomalyFinding(row)
}

func (m *behaviorAnomalyManager) whitelistRelatedOpenFindings(ctx context.Context, primaryValue, actor string) {
	val := strings.ToLower(strings.TrimSpace(primaryValue))
	if val == "" {
		return
	}
	if m.db == nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		for i := range m.doc.Findings {
			if m.doc.Findings[i].Status == behavioranomaly.StatusOpen && strings.EqualFold(m.doc.Findings[i].PrimaryValue, val) {
				m.doc.Findings[i].Status = behavioranomaly.StatusWhitelisted
				m.doc.Findings[i].ReviewedBy = actor
				m.doc.Findings[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			}
		}
		m.saveFileLocked()
		return
	}
	_, _ = m.db.ExecContext(ctx, `
		UPDATE behavior_anomaly_findings
		SET status = 'whitelisted', reviewed_by = $2, updated_at = now()
		WHERE status = 'open' AND lower(primary_value) = $1
	`, val, actor)
}

// runBehaviorAnomalyScan 执行一次基于真实流量特征的异常上网行为扫描，并持久化线索与可选北向上报。
func (s *Server) runBehaviorAnomalyScan(ctx context.Context, trigger string) (BehaviorAnomalyRun, error) {
	if s.behaviorAnomalies == nil {
		return BehaviorAnomalyRun{}, errors.New("异常行为分析模块未初始化")
	}
	s.behaviorAnomalies.scanMu.Lock()
	defer s.behaviorAnomalies.scanMu.Unlock()

	started := time.Now().UTC()
	cfg, err := s.behaviorAnomalies.loadConfig(ctx)
	if err != nil {
		return BehaviorAnomalyRun{}, err
	}
	rules, err := s.behaviorAnomalies.listRules(ctx)
	if err != nil {
		return BehaviorAnomalyRun{}, err
	}
	run := BehaviorAnomalyRun{
		RunID:         fmt.Sprintf("ba-run-%d", started.UnixNano()),
		Trigger:       trigger,
		Status:        "completed",
		LookbackHours: cfg.LookbackHours,
		StartedAt:     started.Format(time.RFC3339),
	}

	var batch behavioranomaly.ObservationBatch
	if source, ok := s.reader.(store.BehaviorAnomalySource); ok {
		scanCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		batch, err = source.CollectBehaviorAnomalyObservations(scanCtx, cfg, rules)
		if err != nil {
			// 核心采集查询失败时立刻中止并记录失败运行，严禁继续执行 upsertFindings 清空历史 open 线索。
			log.Printf("behavior anomaly collection failed (open findings preserved): trigger=%s err=%v", trigger, err)
			run.Status = "failed"
			run.ErrorMessage = err.Error()
			run.FinishedAt = time.Now().UTC().Format(time.RFC3339)
			run.DurationMS = time.Since(started).Milliseconds()
			_ = s.behaviorAnomalies.recordRun(ctx, run)
			return run, err
		}
	} else {
		batch = behavioranomaly.ObservationBatch{Now: started}
	}

	eval := behavioranomaly.NewEvaluator(cfg, rules)
	findings := eval.Evaluate(batch)

	// 为命中的异常线索反查实名账号（只读，绝不影响防代理评分）
	if resolver, ok := s.reader.(store.BehaviorAnomalyAccountResolver); ok {
		accountCache := map[string]string{}
		for i := range findings {
			ip := findings[i].SubjectIP
			if acc, cached := accountCache[ip]; cached {
				findings[i].AccountID = acc
				continue
			}
			at, _ := time.Parse(time.RFC3339, findings[i].LastSeen)
			if at.IsZero() {
				at = started
			}
			lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			acc, lookupErr := resolver.LookupBehaviorAnomalyAccount(lookupCtx, ip, at)
			cancel()
			if lookupErr == nil {
				accountCache[ip] = acc
				findings[i].AccountID = acc
			}
		}
	}

	bucketDate := batch.Now.UTC().Format("2006-01-02")
	if batch.Now.IsZero() {
		bucketDate = started.Format("2006-01-02")
	}
	if err := s.behaviorAnomalies.upsertFindings(ctx, bucketDate, findings); err != nil {
		run.Status = "failed"
		run.ErrorMessage = err.Error()
		run.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		run.DurationMS = time.Since(started).Milliseconds()
		_ = s.behaviorAnomalies.recordRun(ctx, run)
		return run, err
	}

	highRiskCount := 0
	for _, f := range findings {
		if f.Severity == behavioranomaly.SeverityHigh || f.Severity == behavioranomaly.SeverityCritical {
			highRiskCount++
			// 可选北向行为上报（仅非只读模式且显式开启时入队，绝不自动封禁/下线）
			if !s.readOnly && cfg.ReportHighRiskNorthbound {
				s.enqueueAbnormalBehaviorNorthbound(ctx, f)
			}
		}
	}

	run.FindingsCount = len(findings)
	run.HighRiskCount = highRiskCount
	run.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	run.DurationMS = time.Since(started).Milliseconds()
	_ = s.behaviorAnomalies.recordRun(ctx, run)
	return run, nil
}

func (s *Server) enqueueAbnormalBehaviorNorthbound(ctx context.Context, f behavioranomaly.Finding) {
	storage, ok := s.behaviorReports()
	if !ok {
		return
	}
	channels, err := storage.ListBehaviorReportChannels(ctx)
	if err != nil {
		return
	}
	occurredAt, _ := time.Parse(time.RFC3339, f.LastSeen)
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	occurredStr := occurredAt.UTC().Format(time.RFC3339)
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		reportID := fmt.Sprintf("ba-%s-%s", ch.ChannelID, f.FindingID)
		detail := abnormalBehaviorReportDetail(f)
		_ = storage.EnqueueBehaviorReport(ctx, store.BehaviorReportOutboxRow{
			ReportID:       reportID,
			IdempotencyKey: reportID,
			ChannelID:      ch.ChannelID,
			EventType:      behaviorreport.EventAbnormalBehavior,
			SubjectType:    "ip",
			SubjectID:      f.SubjectIP,
			AccountID:      f.AccountID,
			IP:             f.SubjectIP,
			Target:         f.PrimaryValue,
			TargetType:     string(f.Category),
			OccurredAt:     occurredStr,
			Status:         "pending",
			NextAttemptAt:  nowStr,
			CreatedAt:      nowStr,
			UpdatedAt:      nowStr,
			Detail:         detail,
		})
	}
}

// abnormalBehaviorReportDetail 将异常上网行为线索转换为北向上报标准扩展字段。
func abnormalBehaviorReportDetail(f behavioranomaly.Finding) map[string]string {
	behaviorType := "malware"
	switch f.RuleKey {
	case "circumvention_vpn_domain", "restricted_overseas_media", "tor_proxy_port":
		behaviorType = "circumvention"
	}
	threatLevel := "medium"
	if f.Severity == behavioranomaly.SeverityCritical || f.Severity == behavioranomaly.SeverityHigh {
		threatLevel = "high"
	} else if f.Severity == behavioranomaly.SeverityLow {
		threatLevel = "low"
	}
	detail := map[string]string{
		"behavior_type":       behaviorType,
		"threat_level":        threatLevel,
		"intelligence_type":   string(f.Category),
		"intelligence_source": "DPI",
	}
	if f.PrimaryValue != "" {
		detail["ioc"] = f.PrimaryValue
		if strings.Contains(f.PrimaryValue, ".") {
			detail["domain"] = f.PrimaryValue
		}
	}
	if dom, ok := f.Metrics["domain"].(string); ok && strings.TrimSpace(dom) != "" {
		detail["domain"] = strings.TrimSpace(dom)
	}
	if rootDom, ok := f.Metrics["root_domain"].(string); ok && strings.TrimSpace(rootDom) != "" {
		detail["domain"] = strings.TrimSpace(rootDom)
	}
	if portNum, ok := f.Metrics["dst_port"].(int); ok && portNum >= 1 && portNum <= 65535 {
		detail["destination_port"] = strconv.Itoa(portNum)
	} else if portFloat, ok := f.Metrics["dst_port"].(float64); ok && portFloat >= 1 && portFloat <= 65535 {
		detail["destination_port"] = strconv.Itoa(int(portFloat))
	}
	if ips, ok := f.Metrics["sample_dst_ips"].([]string); ok && len(ips) > 0 && strings.TrimSpace(ips[0]) != "" {
		detail["destination_ip"] = strings.TrimSpace(ips[0])
	}
	return detail
}

func (s *Server) startBehaviorAnomalyWorker(ctx context.Context) {
	if s.behaviorAnomalies == nil {
		return
	}
	if _, ok := s.reader.(store.BehaviorAnomalySource); !ok {
		return
	}
	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		// 延迟 45 秒后做首次后台扫描，避免抢占启动阶段资源
		timer := time.NewTimer(45 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				interval := 15 * time.Minute
				cfg, err := s.behaviorAnomalies.loadConfig(ctx)
				if err == nil && cfg.Enabled {
					interval = time.Duration(cfg.ScanIntervalMinutes) * time.Minute
					if _, scanErr := s.runBehaviorAnomalyScan(ctx, "scheduled"); scanErr != nil {
						log.Printf("behavior anomaly scheduled scan error: %v", scanErr)
					}
				}
				timer.Reset(interval)
			}
		}
	}()
}

// behaviorAnomalyMutationAllowedInReadOnly 异常行为分析本身属于只读可观测研判与误报加白，
// 绝不修改防代理评分或触发封禁/下线，因此观察模式下允许人工触发分析与误报加白。
func behaviorAnomalyMutationAllowedInReadOnly(method, path string) bool {
	if strings.HasPrefix(path, "/behavior-anomalies") {
		return method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete
	}
	return false
}

func (s *Server) handleBehaviorAnomalies(w http.ResponseWriter, r *http.Request, path string) {
	if s.behaviorAnomalies == nil {
		writeError(w, http.StatusServiceUnavailable, "behavior_anomaly_unavailable", "异常行为分析服务未初始化")
		return
	}
	switch {
	case r.Method == http.MethodGet && path == "/behavior-anomalies/overview":
		ov, err := s.behaviorAnomalies.overview(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "query_failed", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, ov)

	case r.Method == http.MethodGet && path == "/behavior-anomalies":
		q := r.URL.Query()
		page, _ := strconv.Atoi(q.Get("page"))
		limit, _ := strconv.Atoi(q.Get("page_size"))
		if limit == 0 {
			limit, _ = strconv.Atoi(q.Get("limit"))
		}
		resp, err := s.behaviorAnomalies.listFindings(
			r.Context(),
			q.Get("category"),
			q.Get("severity"),
			q.Get("status"),
			q.Get("rule_key"),
			q.Get("keyword"),
			page,
			limit,
		)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "query_failed", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)

	case r.Method == http.MethodPost && path == "/behavior-anomalies/scan":
		run, err := s.runBehaviorAnomalyScan(r.Context(), "manual")
		if err != nil {
			s.appendAudit(r.Context(), "behavior_anomaly.scan", run.RunID, "failed: "+err.Error())
			writeError(w, http.StatusInternalServerError, "scan_failed", err.Error())
			return
		}
		s.appendAudit(r.Context(), "behavior_anomaly.scan", run.RunID, fmt.Sprintf("findings:%d", run.FindingsCount))
		writeJSON(w, http.StatusOK, run)

	case r.Method == http.MethodPost && strings.HasPrefix(path, "/behavior-anomalies/") && strings.HasSuffix(path, "/review"):
		findingID := strings.TrimSuffix(strings.TrimPrefix(path, "/behavior-anomalies/"), "/review")
		var req behaviorAnomalyReviewRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", "请求体 JSON 格式错误")
			return
		}
		status := behavioranomaly.FindingStatus(strings.TrimSpace(req.Status))
		switch status {
		case behavioranomaly.StatusOpen, behavioranomaly.StatusConfirmed, behavioranomaly.StatusFalsePositive, behavioranomaly.StatusWhitelisted:
		default:
			writeError(w, http.StatusBadRequest, "invalid_status", "不支持的研判状态")
			return
		}
		actor := "admin"
		if session := sessionFromContext(r.Context()); strings.TrimSpace(session.User.ID) != "" {
			actor = session.User.ID
		}
		updated, err := s.behaviorAnomalies.reviewFinding(r.Context(), findingID, status, actor, strings.TrimSpace(req.Note))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeError(w, http.StatusNotFound, "not_found", "未找到指定异常线索")
				return
			}
			writeError(w, http.StatusInternalServerError, "review_failed", err.Error())
			return
		}
		if req.AddWhitelist || status == behavioranomaly.StatusWhitelisted {
			val := strings.TrimSpace(req.WhitelistVal)
			if val == "" {
				val = updated.PrimaryValue
			}
			rType := behavioranomaly.RuleType(strings.TrimSpace(req.WhitelistTyp))
			if rType == "" {
				if val == updated.SubjectIP {
					rType = behavioranomaly.RuleTypeWhitelistIP
				} else {
					rType = behavioranomaly.RuleTypeWhitelistDomain
				}
			}
			if val != "" {
				_, _ = s.behaviorAnomalies.upsertRule(r.Context(), behavioranomaly.CustomRule{
					RuleType:  rType,
					Value:     val,
					Label:     "研判误报加白: " + updated.RuleName,
					Source:    "false_positive",
					Enabled:   true,
					CreatedBy: actor,
				})
				s.behaviorAnomalies.whitelistRelatedOpenFindings(r.Context(), val, actor)
			}
		}
		s.appendAudit(r.Context(), "behavior_anomaly.review", findingID, string(status))
		writeJSON(w, http.StatusOK, updated)

	case r.Method == http.MethodGet && path == "/behavior-anomalies/rules":
		cfg, err := s.behaviorAnomalies.loadConfig(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "query_failed", err.Error())
			return
		}
		rules, err := s.behaviorAnomalies.listRules(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "query_failed", err.Error())
			return
		}
		runs, _ := s.behaviorAnomalies.listRecentRuns(r.Context(), 10)
		writeJSON(w, http.StatusOK, BehaviorAnomalyRulesResponse{
			Config:             cfg,
			BuiltinPackVersion: behavioranomaly.BuiltinPackVersion,
			BuiltinDomains:     len(behavioranomaly.BuiltinDomainIndicators),
			BuiltinPorts:       len(behavioranomaly.BuiltinHighRiskPorts),
			BuiltinWhitelist:   len(behavioranomaly.BuiltinCampusNoiseWhitelist) + len(behavioranomaly.BuiltinPopularSafeDomains),
			CustomRules:        rules,
			RecentRuns:         runs,
		})

	case r.Method == http.MethodPut && path == "/behavior-anomalies/config":
		cfg := behavioranomaly.DefaultConfig()
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", "配置 JSON 格式错误")
			return
		}
		saved, err := s.behaviorAnomalies.saveConfig(r.Context(), cfg)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "save_failed", err.Error())
			return
		}
		s.appendAudit(r.Context(), "behavior_anomaly.config", "default", "updated")
		writeJSON(w, http.StatusOK, saved)

	case r.Method == http.MethodPost && path == "/behavior-anomalies/rules/import":
		var req behaviorAnomalyImportRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", "导入 JSON 格式错误")
			return
		}
		rType := behavioranomaly.RuleType(strings.TrimSpace(req.RuleType))
		switch rType {
		case behavioranomaly.RuleTypeIntelDomain, behavioranomaly.RuleTypeHighRiskPort, behavioranomaly.RuleTypeWhitelistDomain, behavioranomaly.RuleTypeWhitelistIP:
		default:
			writeError(w, http.StatusBadRequest, "invalid_rule_type", "不支持的规则类型")
			return
		}
		actor := "admin"
		if session := sessionFromContext(r.Context()); strings.TrimSpace(session.User.ID) != "" {
			actor = session.User.ID
		}
		imported := 0
		for _, rawLine := range strings.Split(req.Lines, "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			// 支持 "value,label" 或纯每行一个值
			parts := strings.SplitN(line, ",", 2)
			val := strings.TrimSpace(parts[0])
			label := strings.TrimSpace(req.Label)
			if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
				label = strings.TrimSpace(parts[1])
			}
			if val == "" {
				continue
			}
			if _, err := s.behaviorAnomalies.upsertRule(r.Context(), behavioranomaly.CustomRule{
				RuleType:  rType,
				Category:  behavioranomaly.Category(strings.TrimSpace(req.Category)),
				Severity:  behavioranomaly.Severity(strings.TrimSpace(req.Severity)),
				Value:     val,
				Label:     label,
				Source:    "custom",
				Enabled:   true,
				CreatedBy: actor,
			}); err == nil {
				imported++
			}
		}
		s.appendAudit(r.Context(), "behavior_anomaly.rules_import", string(rType), fmt.Sprintf("imported:%d", imported))
		writeJSON(w, http.StatusOK, map[string]any{"imported": imported})

	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/behavior-anomalies/rules/"):
		ruleID := strings.TrimPrefix(path, "/behavior-anomalies/rules/")
		if err := s.behaviorAnomalies.deleteRule(r.Context(), ruleID); err != nil {
			writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
			return
		}
		s.appendAudit(r.Context(), "behavior_anomaly.rule_delete", ruleID, "deleted")
		w.WriteHeader(http.StatusNoContent)

	default:
		writeError(w, http.StatusNotFound, "not_found", "behavior anomaly route not found")
	}
}
