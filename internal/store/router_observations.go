package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/fingerprint"
	"proxy-sentinel/internal/sharedaccess"
)

type RouterQuery struct {
	Keyword           string
	AccountID         string
	SeedEndpoints     []string
	SeedMACs          []string
	IP                string
	MAC               string
	VLAN              string
	Brand             string
	Model             string
	Role              string
	Status            string
	IncludeCandidates bool
	IncludeExpired    bool
	Source            string
	ConfidenceMin     *int
	ConfidenceMax     *int
	FirstSeenFrom     string
	FirstSeenTo       string
	LastSeenFrom      string
	LastSeenTo        string
	Infrastructure        *bool
	HasAuthBinding        *bool
	SkipAuthBindings      bool
	SkipEndpointLibraries bool
	SkipSharedSummary     bool
	Limit                 int
	SeekCursor            string
}

type routerObservationCursor struct {
	Confidence   int       `json:"confidence"`
	LastSeen     time.Time `json:"last_seen"`
	AssessmentID string    `json:"assessment_id"`
	Scope        string    `json:"scope"`
}

var ErrInvalidRouterObservationCursor = errors.New("invalid router observation cursor")

func routerObservationCursorScope(query RouterQuery) string {
	query.Limit = 0
	query.SeekCursor = ""
	raw, _ := json.Marshal(query)
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

func encodeRouterObservationCursor(cursor routerObservationCursor) string {
	raw, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeRouterObservationCursor(value, scope string) (routerObservationCursor, error) {
	if len(value) > 2048 {
		return routerObservationCursor{}, ErrInvalidRouterObservationCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return routerObservationCursor{}, ErrInvalidRouterObservationCursor
	}
	var cursor routerObservationCursor
	if err = json.Unmarshal(raw, &cursor); err != nil || cursor.LastSeen.IsZero() || cursor.AssessmentID == "" || cursor.Confidence < 0 || cursor.Confidence > 100 || cursor.Scope != scope {
		return routerObservationCursor{}, ErrInvalidRouterObservationCursor
	}
	return cursor, nil
}

type RouterAssessmentPage struct {
	Items []evidence.RouterAssessment `json:"items"`
	Page  RouterAssessmentPageInfo    `json:"page"`
}

type RouterAssessmentPageInfo struct {
	Limit      int     `json:"limit"`
	NextCursor *string `json:"next_cursor"`
	Total      int     `json:"total"` // Legacy field; zero means no exact count was requested.
	HasMore    bool    `json:"has_more"`
}

type RouterAssessmentHistory struct {
	Status      string   `json:"status"`
	Confidence  int      `json:"confidence"`
	RuleVersion string   `json:"rule_version"`
	ChangedAt   string   `json:"changed_at"`
	Conflicts   []string `json:"conflicts"`
}

type RouterObservationDetail struct {
	evidence.RouterAssessment
	Current bool                      `json:"current"`
	History []RouterAssessmentHistory `json:"history"`
}

// The JSON projection preserves source details, while relational timestamps
// preserve monotonic discovery bounds and explicit retirement. Every current
// read model uses the same authoritative bounds.
type routerObservationTimes struct{ first, last, expires time.Time }

func (t routerObservationTimes) applyAssessment(item *evidence.RouterAssessment) {
	item.FirstSeen = t.first.UTC().Format(time.RFC3339Nano)
	item.LastSeen = t.last.UTC().Format(time.RFC3339Nano)
	item.ExpiresAt = t.expires.UTC().Format(time.RFC3339Nano)
}
func (t routerObservationTimes) applyEvidence(item *evidence.RouterEvidence) {
	item.FirstSeen = t.first.UTC().Format(time.RFC3339Nano)
	item.LastSeen = t.last.UTC().Format(time.RFC3339Nano)
	item.ExpiresAt = t.expires.UTC().Format(time.RFC3339Nano)
}

type RouterObservationReader interface {
	ListRouterObservations(context.Context, RouterQuery) (RouterAssessmentPage, error)
	GetRouterObservation(context.Context, string) (RouterObservationDetail, bool, error)
}

type RouterObservationSummaryReader interface {
	RouterObservationSummaries(context.Context, []string) (map[string]evidence.RouterAssessment, error)
}

// RouterEndpointLookup 描述按终端或归一化 MAC 查询路由器协议证据的查找键。
type RouterEndpointLookup struct {
	EndpointID string
	MAC        string
}

// EndpointRouterEvidence 表示可用于提升终端台账类型/品牌/型号与识别度的有效路由协议证据。
type EndpointRouterEvidence struct {
	AssessmentID      string
	Role              string
	Status            string
	Confidence        int
	Brand             string
	Model             string
	Sources           []string
	ProtocolConfirmed bool
}

// EndpointRouterEvidenceReader 按终端标识或归一化 MAC 批量读取有效路由器协议证据。
type EndpointRouterEvidenceReader interface {
	EndpointRouterEvidence(context.Context, []RouterEndpointLookup) (map[string]EndpointRouterEvidence, error)
}

type RouterObservationWriter interface {
	WriteRouterObservations(context.Context, evidence.RouterResult) error
}

func (s *PostgresStore) WriteRouterObservations(ctx context.Context, result evidence.RouterResult) error {
	// 写入 router_assessments 会触发 shared_wake_router_role() 更新 shared_observation_jobs，
	// 并发下偶发与流式共享入队产生 40P01 死锁；按有界退避重试可透明恢复。
	var err error
	for attempt := 0; attempt < 4; attempt++ {
		err = s.writeRouterObservationsTx(ctx, result)
		if err == nil || !isPostgresDeadlock(err) || attempt == 3 {
			return err
		}
		backoff := time.Duration(50<<attempt) * time.Millisecond
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
	}
	return err
}

func (s *PostgresStore) writeRouterObservationsTx(ctx context.Context, result evidence.RouterResult) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	config, _ := json.Marshal(fingerprint.DefaultRouterRuleSet())
	if _, err = tx.ExecContext(ctx, `UPDATE router_rule_versions SET active=false WHERE active AND version<>$1`, result.RuleVersion); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO router_rule_versions(version,active,config) VALUES($1,true,$2)
ON CONFLICT(version) DO UPDATE SET active=true,config=EXCLUDED.config
WHERE NOT router_rule_versions.active OR router_rule_versions.config IS DISTINCT FROM EXCLUDED.config`, result.RuleVersion, config); err != nil {
		return err
	}
	touched := map[string]bool{}
	for _, item := range result.Evidence {
		if item.AssessmentID != "" {
			touched[item.AssessmentID] = true
		}
	}
	batch, repeated, err := prepareRouterEvidenceBatch(result.Evidence)
	if err != nil {
		return err
	}
	if repeated {
		// 存在重复 evidence_id 时仍需顺序写入，但必须按 evidence_id 固定升序加锁，避免并发写入死锁。
		orderedEvidence := append([]evidence.RouterEvidence(nil), result.Evidence...)
		sort.SliceStable(orderedEvidence, func(i, j int) bool {
			return orderedEvidence[i].EvidenceID < orderedEvidence[j].EvidenceID
		})
		for _, item := range orderedEvidence {
			data, marshalErr := json.Marshal(item)
			if marshalErr != nil {
				return marshalErr
			}
			if _, err = tx.ExecContext(ctx, insertRouterEvidenceSingleSQL, item.EvidenceID, item.AssessmentID, item.EndpointID, item.IP, item.MAC, item.VLAN, item.Source, item.SourceFamily, item.Kind, item.RuleID, item.RuleVersion, item.Score, item.Conflict, item.Exclusion, item.FirstSeen, item.LastSeen, item.ExpiresAt, data); err != nil {
				return err
			}
		}
	}
	for start := 0; !repeated && start < len(batch); {
		end := min(start+128, len(batch))
		var raw []byte
		for {
			raw, err = json.Marshal(batch[start:end])
			if err != nil {
				return err
			}
			if len(raw) <= 2<<20 {
				break
			}
			if end-start == 1 {
				return fmt.Errorf("router evidence row exceeds 2 MiB")
			}
			end = start + (end-start)/2
		}
		if _, err = tx.ExecContext(ctx, insertRouterEvidenceBatchSQL, raw); err != nil {
			return err
		}
		start = end
	}
	for _, item := range result.Assessments {
		if item.AssessmentID != "" {
			touched[item.AssessmentID] = true
		}
	}
	ids := make([]string, 0, len(touched))
	for id := range touched {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, assessmentID := range ids {
		if err = rebuildRouterAssessment(ctx, tx, assessmentID, time.Now().UTC()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type routerEvidenceBatchRow struct {
	EvidenceID   string          `json:"evidence_id"`
	AssessmentID string          `json:"assessment_id"`
	EndpointID   string          `json:"endpoint_id"`
	IP           string          `json:"ip"`
	MAC          string          `json:"mac"`
	VLAN         string          `json:"vlan"`
	Source       string          `json:"source"`
	SourceFamily string          `json:"source_family"`
	Kind         string          `json:"kind"`
	RuleID       string          `json:"rule_id"`
	RuleVersion  string          `json:"rule_version"`
	Score        int             `json:"score"`
	Conflict     bool            `json:"conflict"`
	Exclusion    bool            `json:"exclusion"`
	FirstSeen    string          `json:"first_seen"`
	LastSeen     string          `json:"last_seen"`
	ExpiresAt    string          `json:"expires_at"`
	Data         json.RawMessage `json:"data"`
}

// A multi-row upsert needs unique keys. Repeated keys use the old sequential
// path because expiry rules can depend on a row that predates this batch.
func prepareRouterEvidenceBatch(items []evidence.RouterEvidence) ([]routerEvidenceBatchRow, bool, error) {
	seen := make(map[string]bool, len(items))
	rows := make([]routerEvidenceBatchRow, 0, len(items))
	for _, item := range items {
		if seen[item.EvidenceID] {
			return nil, true, nil
		}
		seen[item.EvidenceID] = true
		data, err := json.Marshal(item)
		if err != nil {
			return nil, false, err
		}
		rows = append(rows, routerEvidenceBatchRow{item.EvidenceID, item.AssessmentID, item.EndpointID, item.IP, item.MAC, item.VLAN, item.Source, item.SourceFamily, item.Kind, item.RuleID, item.RuleVersion, item.Score, item.Conflict, item.Exclusion, item.FirstSeen, item.LastSeen, item.ExpiresAt, data})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].EvidenceID < rows[j].EvidenceID })
	return rows, false, nil
}

const insertRouterEvidenceSingleSQL = `INSERT INTO router_evidence_facts(evidence_id,assessment_id,endpoint_id,ip,mac,vlan,source,source_family,kind,rule_id,rule_version,score,conflict,exclusion,first_seen,last_seen,expires_at,data)
VALUES($1,$2,$3,NULLIF($4,'')::inet,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::timestamptz,$16::timestamptz,$17::timestamptz,$18)
ON CONFLICT(evidence_id) DO UPDATE SET endpoint_id=EXCLUDED.endpoint_id,ip=EXCLUDED.ip,mac=EXCLUDED.mac,vlan=EXCLUDED.vlan,source=EXCLUDED.source,source_family=EXCLUDED.source_family,kind=EXCLUDED.kind,rule_id=EXCLUDED.rule_id,rule_version=EXCLUDED.rule_version,score=EXCLUDED.score,conflict=EXCLUDED.conflict,exclusion=EXCLUDED.exclusion,first_seen=LEAST(router_evidence_facts.first_seen,EXCLUDED.first_seen),last_seen=EXCLUDED.last_seen,expires_at=CASE WHEN EXCLUDED.source_family='shared_gateway_behavior' THEN EXCLUDED.expires_at ELSE GREATEST(router_evidence_facts.expires_at,EXCLUDED.expires_at) END,data=EXCLUDED.data
WHERE EXCLUDED.last_seen>=router_evidence_facts.last_seen`

const insertRouterEvidenceBatchSQL = `INSERT INTO router_evidence_facts(evidence_id,assessment_id,endpoint_id,ip,mac,vlan,source,source_family,kind,rule_id,rule_version,score,conflict,exclusion,first_seen,last_seen,expires_at,data)
SELECT evidence_id,assessment_id,endpoint_id,NULLIF(ip,'')::inet,mac,vlan,source,source_family,kind,rule_id,rule_version,score,conflict,exclusion,first_seen,last_seen,expires_at,data
FROM jsonb_to_recordset($1::jsonb) AS v(evidence_id text,assessment_id text,endpoint_id text,ip text,mac text,vlan text,source text,source_family text,kind text,rule_id text,rule_version text,score integer,conflict boolean,exclusion boolean,first_seen timestamptz,last_seen timestamptz,expires_at timestamptz,data jsonb)
ORDER BY evidence_id
ON CONFLICT(evidence_id) DO UPDATE SET endpoint_id=EXCLUDED.endpoint_id,ip=EXCLUDED.ip,mac=EXCLUDED.mac,vlan=EXCLUDED.vlan,source=EXCLUDED.source,source_family=EXCLUDED.source_family,kind=EXCLUDED.kind,rule_id=EXCLUDED.rule_id,rule_version=EXCLUDED.rule_version,score=EXCLUDED.score,conflict=EXCLUDED.conflict,exclusion=EXCLUDED.exclusion,first_seen=LEAST(router_evidence_facts.first_seen,EXCLUDED.first_seen),last_seen=EXCLUDED.last_seen,expires_at=CASE WHEN EXCLUDED.source_family='shared_gateway_behavior' THEN EXCLUDED.expires_at ELSE GREATEST(router_evidence_facts.expires_at,EXCLUDED.expires_at) END,data=EXCLUDED.data
WHERE EXCLUDED.last_seen>=router_evidence_facts.last_seen`

// rebuildRouterAssessment is shared by new facts and complete-window retirement.
// Both paths update the durable current projection and its audit in one transaction.
func rebuildRouterAssessment(ctx context.Context, tx *sql.Tx, assessmentID string, at time.Time) error {
	var err error
	rows, queryErr := tx.QueryContext(ctx, `SELECT data,first_seen,last_seen,expires_at FROM router_evidence_facts
WHERE assessment_id=$1 AND kind<>'confirmed_router' AND expires_at>now()
ORDER BY last_seen,evidence_id`, assessmentID)
	if queryErr != nil {
		return queryErr
	}
	facts := []evidence.RouterEvidence{}
	for rows.Next() {
		var raw []byte
		var times routerObservationTimes
		if queryErr = rows.Scan(&raw, &times.first, &times.last, &times.expires); queryErr != nil {
			rows.Close()
			return queryErr
		}
		var fact evidence.RouterEvidence
		if queryErr = json.Unmarshal(raw, &fact); queryErr != nil {
			rows.Close()
			return queryErr
		}
		times.applyEvidence(&fact)
		facts = append(facts, fact)
	}
	queryErr = rows.Err()
	rows.Close()
	if queryErr != nil {
		return queryErr
	}
	item, present := evidence.AggregateRouterEvidence(facts, fingerprint.DefaultRouterRuleSet(), at)
	if !present {
		// Retain the original facts and prior verdicts for audit; retire only the
		// current projection when its last eligible role fact is withdrawn.
		if _, err := tx.ExecContext(ctx, `UPDATE router_assessments SET expires_at=LEAST(expires_at,$2),assessment=jsonb_set(assessment,'{expires_at}',to_jsonb($2::timestamptz)),updated_at=$2 WHERE assessment_id=$1`, assessmentID, at); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO router_assessment_history(assessment_id,status,confidence,rule_version,changed_at,conflicts) SELECT assessment_id,status,confidence,rule_version,$2,'["shared_gateway_window_retired"]'::jsonb FROM router_assessments WHERE assessment_id=$1`, assessmentID, at)
		return err
	}
	vlans := item.VLANs
	if vlans == nil {
		vlans = []string{}
	}
	sources := item.Sources
	if sources == nil {
		sources = []string{}
	}
	data, _ := json.Marshal(item)
	conflicts, _ := json.Marshal(item.Conflicts)
	_, err = tx.ExecContext(ctx, `INSERT INTO router_assessments(assessment_id,endpoint_id,ip,mac,vlans,brand,series,model,role,status,confidence,sources,infrastructure,brand_reference_only,ambiguous,rule_version,first_seen,last_seen,expires_at,assessment)
VALUES($1,$2,NULLIF($3,'')::inet,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17::timestamptz,$18::timestamptz,$19::timestamptz,$20)
ON CONFLICT(assessment_id) DO UPDATE SET endpoint_id=EXCLUDED.endpoint_id,ip=EXCLUDED.ip,mac=EXCLUDED.mac,vlans=EXCLUDED.vlans,brand=EXCLUDED.brand,series=EXCLUDED.series,model=EXCLUDED.model,role=EXCLUDED.role,status=EXCLUDED.status,confidence=EXCLUDED.confidence,sources=EXCLUDED.sources,infrastructure=EXCLUDED.infrastructure,brand_reference_only=EXCLUDED.brand_reference_only,ambiguous=EXCLUDED.ambiguous,rule_version=EXCLUDED.rule_version,first_seen=LEAST(router_assessments.first_seen,EXCLUDED.first_seen),last_seen=GREATEST(router_assessments.last_seen,EXCLUDED.last_seen),expires_at=EXCLUDED.expires_at,assessment=jsonb_set(jsonb_set(jsonb_set(EXCLUDED.assessment,'{first_seen}',to_jsonb(LEAST(router_assessments.first_seen,EXCLUDED.first_seen))),'{last_seen}',to_jsonb(GREATEST(router_assessments.last_seen,EXCLUDED.last_seen))),'{expires_at}',to_jsonb(EXCLUDED.expires_at)),updated_at=now()`, item.AssessmentID, item.EndpointID, item.IP, item.MAC, vlans, item.Brand, item.Series, item.Model, item.Role, item.Status, item.Confidence, sources, item.Infrastructure, item.BrandReferenceOnly, item.Ambiguous, item.RuleVersion, item.FirstSeen, item.LastSeen, item.ExpiresAt, data)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO router_assessment_history(assessment_id,status,confidence,rule_version,changed_at,conflicts)
SELECT $1,$2,$3,$4,$5::timestamptz,$6 WHERE NOT EXISTS(
 SELECT 1 FROM (SELECT status,confidence,rule_version,conflicts FROM router_assessment_history WHERE assessment_id=$1 ORDER BY history_id DESC LIMIT 1) latest
WHERE latest.status=$2 AND latest.confidence=$3 AND latest.rule_version=$4 AND latest.conflicts=$6::jsonb)`, item.AssessmentID, item.Status, item.Confidence, item.RuleVersion, at, conflicts)
	if err != nil {
		return err
	}
	return nil
}

// Refresh only verdicts whose published score still references an expired fact.
// The small batch runs in the recognition worker, including periods with no new
// traffic, so a surviving weak fact cannot keep yesterday's strong score alive.
func (s *PostgresStore) refreshExpiredRouterAssessments(ctx context.Context, limit int) (int, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT r.assessment_id FROM router_assessments r
WHERE r.expires_at>now() AND r.role IN('router','ap') AND EXISTS(
 SELECT 1 FROM jsonb_array_elements(COALESCE(r.assessment->'score_components','[]'::jsonb)) component
 JOIN router_evidence_facts f ON f.evidence_id=component->>'evidence_id' AND f.assessment_id=r.assessment_id
 WHERE f.expires_at<=now()
) ORDER BY r.expires_at,r.assessment_id FOR UPDATE OF r SKIP LOCKED LIMIT $1`, limit)
	if err != nil {
		return 0, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		if err = rebuildRouterAssessment(ctx, tx, id, time.Now().UTC()); err != nil {
			return 0, err
		}
	}
	return len(ids), tx.Commit()
}

func (s *PostgresStore) ListRouterObservations(ctx context.Context, query RouterQuery) (RouterAssessmentPage, error) {
	if query.Limit <= 0 {
		query.Limit = 20
	}
	if query.Limit > 100 {
		query.Limit = 100
	}
	if strings.TrimSpace(query.AccountID) != "" {
		return s.listRouterObservationsByAccount(ctx, query)
	}
	where, args, err := routerWhere(query)
	if err != nil {
		return RouterAssessmentPage{}, err
	}
	scope := routerObservationCursorScope(query)
	seek := ""
	if query.SeekCursor != "" {
		cursor, err := decodeRouterObservationCursor(query.SeekCursor, scope)
		if err != nil {
			return RouterAssessmentPage{}, err
		}
		args = append(args, cursor.Confidence, cursor.LastSeen, cursor.AssessmentID)
		seek = fmt.Sprintf(` AND (f.confidence < $%d OR (f.confidence = $%d AND f.last_seen < $%d) OR (f.confidence = $%d AND f.last_seen = $%d AND f.assessment_id > $%d))`, len(args)-2, len(args)-2, len(args)-1, len(args)-2, len(args)-1, len(args))
	}
	args = append(args, query.Limit+1)
	// A device may first be observed by MAC and later gain an endpoint identity.
	// Keep both durable assessments for auditability, but expose one current row
	// per physical device so the operator does not see the same router twice.
	// The correlated winner lookup uses router_assessment_device_rank. It makes
	// the chosen row independent of page boundaries without sorting/counting
	// every current assessment before LIMIT.
	var querySQL string
	if strings.TrimSpace(query.Keyword) != "" || query.HasAuthBinding != nil {
		// Materialize once when expensive keyword ILIKE or auth-binding predicates
		// are present, then pick the single winner per device in O(N log N) via
		// DISTINCT ON instead of an O(N^2) correlated scan over the tuplestore.
		querySQL = `WITH filtered AS MATERIALIZED (
 SELECT assessment_id,assessment,confidence,first_seen,last_seen,expires_at,
  device_key,status_rank,(endpoint_id<>'') AS has_endpoint
 FROM router_assessments ` + where + `
), winners AS (
 SELECT DISTINCT ON (device_key)
  assessment_id,assessment,confidence,first_seen,last_seen,expires_at
 FROM filtered
 ORDER BY device_key,status_rank DESC,confidence DESC,has_endpoint DESC,last_seen DESC,assessment_id
)
SELECT f.assessment,f.confidence,f.assessment_id,f.first_seen,f.last_seen,f.expires_at
FROM winners f
WHERE 1=1` + seek + fmt.Sprintf(` ORDER BY f.confidence DESC,f.last_seen DESC,f.assessment_id LIMIT $%d`, len(args))
	} else {
		querySQL = `WITH filtered AS NOT MATERIALIZED (
 SELECT assessment_id,assessment,confidence,first_seen,last_seen,expires_at,
  device_key,status_rank,(endpoint_id<>'') AS has_endpoint
 FROM router_assessments ` + where + `
)
SELECT f.assessment,f.confidence,f.assessment_id,f.first_seen,f.last_seen,f.expires_at
FROM filtered f
WHERE f.assessment_id = (
 SELECT winner.assessment_id FROM filtered winner
 WHERE winner.device_key=f.device_key
 ORDER BY winner.status_rank DESC,winner.confidence DESC,winner.has_endpoint DESC,winner.last_seen DESC,winner.assessment_id
 LIMIT 1
)` + seek + fmt.Sprintf(` ORDER BY f.confidence DESC,f.last_seen DESC,f.assessment_id LIMIT $%d`, len(args))
	}
	rows, err := s.db.QueryContext(ctx, querySQL, args...)
	if err != nil {
		return RouterAssessmentPage{}, err
	}
	defer rows.Close()
	page := RouterAssessmentPage{Items: []evidence.RouterAssessment{}, Page: RouterAssessmentPageInfo{Limit: query.Limit}}
	for rows.Next() {
		var raw []byte
		var confidence int
		var assessmentID string
		var times routerObservationTimes
		if err = rows.Scan(&raw, &confidence, &assessmentID, &times.first, &times.last, &times.expires); err != nil {
			return page, err
		}
		if len(page.Items) == query.Limit {
			page.Page.HasMore = true
			break
		}
		var item evidence.RouterAssessment
		if err = json.Unmarshal(raw, &item); err != nil {
			return page, err
		}
		item.Evidence = nil
		item.AssessmentID = assessmentID
		item.Confidence = confidence
		times.applyAssessment(&item)
		page.Items = append(page.Items, item)
	}
	if err = rows.Err(); err != nil {
		return page, err
	}
	if !query.SkipAuthBindings {
		if err = s.attachRouterAuthBindings(ctx, page.Items); err != nil {
			return page, err
		}
	}
	if !query.SkipEndpointLibraries {
		if err = s.attachEndpointLibraries(ctx, page.Items); err != nil {
			return page, err
		}
	}
	if !query.SkipSharedSummary {
		s.attachRouterSharedSummary(ctx, page.Items)
	}
	if page.Page.HasMore && len(page.Items) > 0 {
		last := page.Items[len(page.Items)-1]
		at, err := time.Parse(time.RFC3339Nano, last.LastSeen)
		if err != nil {
			return page, err
		}
		next := encodeRouterObservationCursor(routerObservationCursor{Confidence: last.Confidence, LastSeen: at, AssessmentID: last.AssessmentID, Scope: scope})
		page.Page.NextCursor = &next
	}
	return page, nil
}

func (s *PostgresStore) GetRouterObservation(ctx context.Context, id string) (RouterObservationDetail, bool, error) {
	var raw []byte
	var times routerObservationTimes
	if err := s.db.QueryRowContext(ctx, `SELECT assessment,first_seen,last_seen,expires_at FROM router_assessments WHERE assessment_id=$1`, id).Scan(&raw, &times.first, &times.last, &times.expires); err != nil {
		if err == sql.ErrNoRows {
			return RouterObservationDetail{}, false, nil
		}
		return RouterObservationDetail{}, false, err
	}
	var result RouterObservationDetail
	if err := json.Unmarshal(raw, &result.RouterAssessment); err != nil {
		return RouterObservationDetail{}, false, err
	}
	times.applyAssessment(&result.RouterAssessment)
	result.Current = times.expires.After(time.Now().UTC())
	// Historical and expired facts remain durable, but the current device page
	// should not repeat evidence from every previous ruleset replay.
	rows, err := s.db.QueryContext(ctx, `SELECT data,first_seen,last_seen,expires_at FROM router_evidence_facts WHERE assessment_id=$1 AND expires_at>now() ORDER BY last_seen DESC,evidence_id`, id)
	if err != nil {
		return RouterObservationDetail{}, false, err
	}
	result.Evidence = []evidence.RouterEvidence{}
	for rows.Next() {
		var itemRaw []byte
		var factTimes routerObservationTimes
		if err = rows.Scan(&itemRaw, &factTimes.first, &factTimes.last, &factTimes.expires); err != nil {
			rows.Close()
			return RouterObservationDetail{}, false, err
		}
		var item evidence.RouterEvidence
		if err = json.Unmarshal(itemRaw, &item); err != nil {
			rows.Close()
			return RouterObservationDetail{}, false, err
		}
		factTimes.applyEvidence(&item)
		result.Evidence = append(result.Evidence, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return RouterObservationDetail{}, false, err
	}
	rows.Close()
	result.Current = result.Current && len(result.Evidence) > 0
	if result.Current {
		items := []evidence.RouterAssessment{result.RouterAssessment}
		if err = s.attachRouterAuthBindings(ctx, items); err != nil {
			return RouterObservationDetail{}, false, err
		}
		result.AuthBindings = items[0].AuthBindings
	}
	historyRows, err := s.db.QueryContext(ctx, `SELECT status,confidence,rule_version,changed_at,conflicts FROM router_assessment_history WHERE assessment_id=$1 ORDER BY history_id`, id)
	if err != nil {
		return RouterObservationDetail{}, false, err
	}
	defer historyRows.Close()
	for historyRows.Next() {
		var item RouterAssessmentHistory
		var at time.Time
		var conflicts []byte
		if err = historyRows.Scan(&item.Status, &item.Confidence, &item.RuleVersion, &at, &conflicts); err != nil {
			return RouterObservationDetail{}, false, err
		}
		item.ChangedAt = at.UTC().Format(time.RFC3339Nano)
		_ = json.Unmarshal(conflicts, &item.Conflicts)
		result.History = append(result.History, item)
	}
	if histErr := historyRows.Err(); histErr != nil {
		return RouterObservationDetail{}, false, histErr
	}
	detailItems := []evidence.RouterAssessment{result.RouterAssessment}
	s.attachRouterSharedSummary(ctx, detailItems)
	result.SharedSummary = detailItems[0].SharedSummary
	return result, true, nil
}

type routerAuthSession struct {
	session   AccountSession
	confirmed string
}

// attachRouterAuthBindings performs one bounded query per page and only links
// exact MAC or endpoint identities. IP, VLAN and time proximity are never
// considered, which prevents every private 192.168.1.1 observation from being
// attributed to the same authenticated account.
// Library hits recorded on the router's device-level summary label the router as well.
// Routers are keyed by MAC; their endpoint summary is "mac:<mac>". Labels never change
// the assessment score.
func (s *PostgresStore) attachEndpointLibraries(ctx context.Context, items []evidence.RouterAssessment) error {
	keys := []string{}
	seen := map[string]bool{}
	for _, item := range items {
		key := routerSummaryKey(item.MAC)
		if key != "" && !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT s.endpoint_id,string_agg(DISTINCT m->>'source_id',',')
FROM endpoint_recognition_summary s CROSS JOIN LATERAL jsonb_array_elements(COALESCE(s.summary->'source_matches','[]'::jsonb)) m
WHERE s.endpoint_id=ANY($1) AND COALESCE(m->>'source_id','')<>''
GROUP BY s.endpoint_id`, keys)
	if err != nil {
		return err
	}
	defer rows.Close()
	summaryLibraries := map[string][]string{}
	for rows.Next() {
		var key, joined string
		if err = rows.Scan(&key, &joined); err != nil {
			return err
		}
		summaryLibraries[key] = strings.Split(joined, ",")
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for index := range items {
		libraries := append(append([]string{}, items[index].Libraries...), summaryLibraries[routerSummaryKey(items[index].MAC)]...)
		items[index].Libraries = distinctSortedStrings(libraries)
	}
	return nil
}

// attachRouterSharedSummary 对当前页或详情中的路由器按 IP 走索引批量关联最新共享行为、
// 下挂已识别设备类型汇总及最新策略处置动作摘要。查询错误安全降级，不影响路由器主列表返回。
func (s *PostgresStore) attachRouterSharedSummary(ctx context.Context, items []evidence.RouterAssessment) {
	if s == nil || s.db == nil || len(items) == 0 {
		return
	}
	ips := make([]string, 0, len(items))
	seenIP := make(map[string]struct{}, len(items))
	for _, item := range items {
		ip := strings.TrimSpace(item.IP)
		if ip == "" {
			continue
		}
		if _, ok := seenIP[ip]; !ok {
			seenIP[ip] = struct{}{}
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return
	}
	// 先通过部分索引 shared_behavior_current_scope_ip（WHERE current）批量命中活跃观测，
	// 仅对未命中活跃记录的 IP 回退走 shared_behavior_observations_ip(ip, last_seen DESC) 取最新 1 条，
	// 避免 ORDER BY current DESC, last_seen DESC 在单 IP 上回表扫描上万条历史记录。
	rows, err := s.db.QueryContext(ctx, `
		WITH current_hit AS MATERIALIZED (
		  SELECT DISTINCT ON (ip) ip, observation_id, observation, current
		  FROM shared_behavior_observations
		  WHERE current AND ip = ANY($1::inet[])
		  ORDER BY ip, last_seen DESC, observation_id DESC
		)
		SELECT host(u.ip),
		       `+strings.ReplaceAll(sharedFindingDocument, "shared_behavior_observations.observation_id", "b.observation_id")+`,
		       b.current
		FROM unnest($1::inet[]) AS u(ip)
		CROSS JOIN LATERAL (
		  SELECT c.observation_id, c.observation, c.current
		  FROM current_hit c
		  WHERE c.ip = u.ip
		  UNION ALL
		  (
		    SELECT o.observation_id, o.observation, o.current
		    FROM shared_behavior_observations o
		    WHERE o.ip = u.ip
		      AND NOT EXISTS (SELECT 1 FROM current_hit c WHERE c.ip = u.ip)
		    ORDER BY o.last_seen DESC, o.observation_id DESC
		    LIMIT 1
		  )
		  LIMIT 1
		) b
	`, ips)
	if err != nil {
		return
	}
	defer rows.Close()
	byIP := make(map[string]sharedaccess.BehaviorAssessment, len(ips))
	orderedKeys := make([]string, 0, len(ips))
	for rows.Next() {
		var ip string
		var raw []byte
		var current bool
		if scanErr := rows.Scan(&ip, &raw, &current); scanErr != nil {
			continue
		}
		var behavior sharedaccess.BehaviorAssessment
		if unmarshalErr := json.Unmarshal(raw, &behavior); unmarshalErr != nil {
			continue
		}
		behavior.Current = current
		if existing, exists := byIP[ip]; !exists || routerSharedSummaryPriorityBetter(behavior, existing) {
			if !exists {
				orderedKeys = append(orderedKeys, ip)
			}
			byIP[ip] = behavior
		}
	}
	if len(byIP) == 0 {
		return
	}
	behaviors := make([]sharedaccess.BehaviorAssessment, 0, len(orderedKeys))
	for _, ip := range orderedKeys {
		behaviors = append(behaviors, byIP[ip])
	}
	s.enrichSharedBehaviorKnownDevices(ctx, behaviors)
	obsIDs := make([]string, 0, len(behaviors))
	actIDs := make([]string, 0, len(behaviors))
	for _, b := range behaviors {
		obsIDs = append(obsIDs, b.ObservationID)
		actIDs = append(actIDs, b.ActionID)
	}
	enforcementMap := loadLatestEnforcementByObservationIDs(ctx, s.db, obsIDs, actIDs)
	applySummaryToSharedBehavior(behaviors, enforcementMap)
	for i, ip := range orderedKeys {
		byIP[ip] = behaviors[i]
	}
	for index := range items {
		b, ok := byIP[strings.TrimSpace(items[index].IP)]
		if !ok {
			continue
		}
		items[index].SharedSummary = &evidence.RouterSharedSummary{
			ObservationID:        b.ObservationID,
			Status:               b.Status,
			Confidence:           b.Confidence,
			ConfirmationBasis:    b.ConfirmationBasis,
			Current:              b.Current,
			DeviceLowerBound:     b.DeviceLowerBound,
			KnownDeviceCount:     b.KnownDeviceCount,
			DeviceTypeCounts:     buildDeviceTypeCounts(b.KnownDevices),
			KnownDevices:         buildRouterSharedDevices(b.KnownDevices),
			LatestPolicyID:       b.LatestPolicyID,
			LatestDecisionResult: b.LatestDecisionResult,
			LatestActionType:     b.LatestActionType,
			LatestActionStatus:   b.LatestActionStatus,
			LatestActionMode:     b.LatestActionMode,
			LatestActionAt:       b.LatestActionAt,
		}
	}
}

func routerSummaryKey(mac string) string {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if mac == "" {
		return ""
	}
	return "mac:" + mac
}

func distinctSortedStrings(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

func (s *PostgresStore) attachRouterAuthBindings(ctx context.Context, items []evidence.RouterAssessment) error {
	macs, endpoints := []string{}, []string{}
	seenMAC, seenEndpoint := map[string]bool{}, map[string]bool{}
	for _, item := range items {
		if mac := normalizedRouterAuthMAC(item.MAC); mac != "" && !seenMAC[mac] {
			seenMAC[mac], macs = true, append(macs, mac)
		}
		if endpoint := strings.TrimSpace(item.EndpointID); endpoint != "" && !seenEndpoint[endpoint] {
			seenEndpoint[endpoint], endpoints = true, append(endpoints, endpoint)
		}
	}
	if len(macs) == 0 && len(endpoints) == 0 {
		return nil
	}
	sessions, err := s.currentAuthSessionsForIdentities(ctx, macs, endpoints)
	if err != nil {
		return err
	}
	for index := range items {
		items[index].AuthBindings = routerBindingsForAssessment(items[index], sessions)
	}
	return nil
}

func (s *PostgresStore) currentAuthSessionsForIdentities(ctx context.Context, macs, endpoints []string) ([]routerAuthSession, error) {
	// Branches mirror the current-session partial indexes from migration 086;
	// duplicates collapse in routerBindingsForAssessment by session key.
	rows, err := s.db.QueryContext(ctx, currentAuthSessionsSQL, macs, endpoints)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sessions := []routerAuthSession{}
	for rows.Next() {
		var raw []byte
		var confirmed time.Time
		if err = rows.Scan(&raw, &confirmed); err != nil {
			return nil, err
		}
		var session AccountSession
		if err = json.Unmarshal(raw, &session); err != nil {
			return nil, err
		}
		if session.SessionID == "" || session.AccountID == "" || session.Source == "" || session.EndedAt != "" {
			continue
		}
		sessions = append(sessions, routerAuthSession{session: session, confirmed: confirmed.UTC().Format(time.RFC3339Nano)})
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return sessions, nil
}

func routerBindingsForAssessment(item evidence.RouterAssessment, sessions []routerAuthSession) []evidence.RouterAuthBinding {
	type groupedBinding struct {
		binding evidence.RouterAuthBinding
		ips     map[string]bool
	}
	groups := map[string]*groupedBinding{}
	itemMAC := normalizedRouterAuthMAC(item.MAC)
	itemEndpoint := strings.TrimSpace(item.EndpointID)
	for _, candidate := range sessions {
		session := candidate.session
		basis := ""
		if itemEndpoint != "" && strings.TrimSpace(session.EndpointID) == itemEndpoint {
			basis = "exact_endpoint"
		} else if itemMAC != "" && normalizedRouterAuthMAC(session.MAC) == itemMAC {
			basis = "exact_mac"
		}
		if basis == "" {
			continue
		}
		key := strings.Join([]string{session.Source, session.SessionID, session.AccountID}, "\x1f")
		group := groups[key]
		if group == nil {
			group = &groupedBinding{binding: evidence.RouterAuthBinding{SessionID: session.SessionID, AccountID: session.AccountID, MAC: session.MAC, VLAN: session.VLAN, NASIP: session.NASIP, AccessID: session.AccessID, Source: session.Source, MatchBasis: basis, StartedAt: session.StartedAt, LastConfirmedAt: firstNonEmpty(candidate.confirmed, session.LastConfirmedAt)}, ips: map[string]bool{}}
			groups[key] = group
		}
		if session.IP != "" {
			group.ips[session.IP] = true
		}
		if basis == "exact_endpoint" {
			group.binding.MatchBasis = basis
		}
		if candidate.confirmed > group.binding.LastConfirmedAt {
			group.binding.LastConfirmedAt = candidate.confirmed
		}
	}
	out := make([]evidence.RouterAuthBinding, 0, len(groups))
	for _, group := range groups {
		for ip := range group.ips {
			group.binding.AssignedIPs = append(group.binding.AssignedIPs, ip)
		}
		slices.Sort(group.binding.AssignedIPs)
		group.binding.Ambiguous = len(groups) > 1
		out = append(out, group.binding)
	}
	slices.SortFunc(out, func(a, b evidence.RouterAuthBinding) int {
		if a.Ambiguous != b.Ambiguous {
			if a.Ambiguous {
				return 1
			}
			return -1
		}
		if a.LastConfirmedAt != b.LastConfirmedAt {
			return strings.Compare(b.LastConfirmedAt, a.LastConfirmedAt)
		}
		return strings.Compare(a.SessionID, b.SessionID)
	})
	return out
}

func normalizedRouterAuthMAC(value string) string {
	var result strings.Builder
	for _, char := range strings.ToLower(value) {
		if (char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') {
			result.WriteRune(char)
		}
	}
	if result.Len() != 12 {
		return ""
	}
	return result.String()
}

// formatNormalizedRouterMAC 将 12 位小写十六进制 MAC 格式化为标准冒号分隔形式。
func formatNormalizedRouterMAC(macHex string) string {
	if len(macHex) != 12 {
		return ""
	}
	return macHex[0:2] + ":" + macHex[2:4] + ":" + macHex[4:6] + ":" + macHex[6:8] + ":" + macHex[8:10] + ":" + macHex[10:12]
}

// lookupAccountRouterIdentities 通过三个走索引的有界查询分支收集指定账号在线及历史关联的终端标识与归一化 MAC，
// 并合并调用方从实时在线缓存透传的种子终端/MAC（避免全表扫描无 account_id 索引的 account_identity_session_projection）。
// 三个分支分别命中：
// 1. inventory_accounts_exact (account_id, endpoint_id) 覆盖索引
// 2. idx_account_sessions_account (account_id, started_at DESC)
// 3. account_sessions_active_account_updated_idx (account_id, updated_at DESC, session_id) WHERE ended_at IS NULL
func (s *PostgresStore) lookupAccountRouterIdentities(ctx context.Context, accountID string, since time.Time, seedEndpoints, seedMACs []string) ([]string, []string, error) {
	rows, err := s.db.QueryContext(ctx, accountRouterIdentitiesSQL, accountID, since)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	endpointSet := map[string]struct{}{}
	macSet := map[string]struct{}{}
	endpointIDs := make([]string, 0, 8)
	macHexes := make([]string, 0, 8)

	addEndpoint := func(eid string) {
		eid = strings.TrimSpace(eid)
		if eid == "" {
			return
		}
		if _, exists := endpointSet[eid]; !exists {
			endpointSet[eid] = struct{}{}
			endpointIDs = append(endpointIDs, eid)
		}
		if strings.HasPrefix(strings.ToLower(eid), "mac:") {
			if hex := normalizedRouterAuthMAC(eid[4:]); hex != "" {
				if _, exists := macSet[hex]; !exists {
					macSet[hex] = struct{}{}
					macHexes = append(macHexes, hex)
				}
			}
		}
	}
	addMAC := func(rawMAC string) {
		hex := normalizedRouterAuthMAC(rawMAC)
		if hex == "" {
			return
		}
		if _, exists := macSet[hex]; !exists {
			macSet[hex] = struct{}{}
			macHexes = append(macHexes, hex)
		}
		// 同步补充规范 mac:<colon-mac> 形态，覆盖仅填 endpoint_id 未填 mac 列的路由评估记录。
		if formatted := formatNormalizedRouterMAC(hex); formatted != "" {
			eid := "mac:" + formatted
			if _, exists := endpointSet[eid]; !exists {
				endpointSet[eid] = struct{}{}
				endpointIDs = append(endpointIDs, eid)
			}
		}
	}

	for _, eid := range seedEndpoints {
		addEndpoint(eid)
	}
	for _, mac := range seedMACs {
		addMAC(mac)
	}
	for rows.Next() {
		var eid, mac string
		if err = rows.Scan(&eid, &mac); err != nil {
			return nil, nil, err
		}
		addEndpoint(eid)
		addMAC(mac)
	}
	if err = rows.Err(); err != nil {
		return nil, nil, err
	}
	return endpointIDs, macHexes, nil
}

// listRouterObservationsByAccount 按认证账号精准查询关联路由评估记录，
// 先按账号走索引收集终端标识与 MAC，再通过 router_assessment_identity 与 LATERAL + shared_device_profile_router_mac 双索引匹配。
func (s *PostgresStore) listRouterObservationsByAccount(ctx context.Context, query RouterQuery) (RouterAssessmentPage, error) {
	accountID := strings.TrimSpace(query.AccountID)
	since := time.Now().UTC().Add(-30 * 24 * time.Hour)
	if strings.TrimSpace(query.LastSeenFrom) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(query.LastSeenFrom))
		if err != nil {
			return RouterAssessmentPage{}, fmt.Errorf("invalid router timestamp %q", query.LastSeenFrom)
		}
		since = parsed.UTC()
	}

	// 预先校验游标与其余过滤参数，保证非法请求尽早失败。
	clauses, filterArgs, err := routerWhereClauses(query, 3)
	if err != nil {
		return RouterAssessmentPage{}, err
	}
	scope := routerObservationCursorScope(query)
	var cursor *routerObservationCursor
	if query.SeekCursor != "" {
		decoded, decErr := decodeRouterObservationCursor(query.SeekCursor, scope)
		if decErr != nil {
			return RouterAssessmentPage{}, decErr
		}
		cursor = &decoded
	}

	endpointIDs, macHexes, err := s.lookupAccountRouterIdentities(ctx, accountID, since, query.SeedEndpoints, query.SeedMACs)
	if err != nil {
		return RouterAssessmentPage{}, err
	}
	page := RouterAssessmentPage{Items: []evidence.RouterAssessment{}, Page: RouterAssessmentPageInfo{Limit: query.Limit}}
	if len(endpointIDs) == 0 && len(macHexes) == 0 {
		return page, nil
	}

	args := make([]any, 0, 2+len(filterArgs)+4)
	args = append(args, endpointIDs, macHexes)
	args = append(args, filterArgs...)
	extraWhere := ""
	if len(clauses) > 0 {
		extraWhere = " AND " + strings.Join(clauses, " AND ")
	}
	seek := ""
	if cursor != nil {
		args = append(args, cursor.Confidence, cursor.LastSeen, cursor.AssessmentID)
		seek = fmt.Sprintf(` AND (f.confidence < $%d OR (f.confidence = $%d AND f.last_seen < $%d) OR (f.confidence = $%d AND f.last_seen = $%d AND f.assessment_id > $%d))`, len(args)-2, len(args)-2, len(args)-1, len(args)-2, len(args)-1, len(args))
	}
	args = append(args, query.Limit+1)

	// 分支 1 命中 router_assessment_identity(endpoint_id, mac, ip)；
	// 分支 2 使用 unnest + LATERAL 等值条件命中表达式索引 shared_device_profile_router_mac，避免 ANY(...) 退化扫描。
	querySQL := `WITH candidates AS (
 SELECT assessment_id,assessment,confidence,first_seen,last_seen,expires_at,
  device_key,status_rank,(endpoint_id<>'') AS has_endpoint
 FROM router_assessments
 WHERE endpoint_id<>'' AND endpoint_id=ANY($1::text[])` + extraWhere + `
 UNION ALL
 SELECT r.assessment_id,r.assessment,r.confidence,r.first_seen,r.last_seen,r.expires_at,
  r.device_key,r.status_rank,(r.endpoint_id<>'') AS has_endpoint
 FROM unnest($2::text[]) AS m(mac_hex)
 JOIN LATERAL (
  SELECT assessment_id,assessment,confidence,first_seen,last_seen,expires_at,
   device_key,status_rank,endpoint_id
  FROM router_assessments
  WHERE mac<>'' AND regexp_replace(lower(mac),'[^0-9a-f]','','g')=m.mac_hex
   AND NOT (COALESCE(endpoint_id,'')=ANY($1::text[]))` + extraWhere + `
  ORDER BY last_seen DESC
  LIMIT 10
 ) r ON true
), winners AS (
 SELECT DISTINCT ON (device_key)
  assessment_id,assessment,confidence,first_seen,last_seen,expires_at
 FROM candidates
 ORDER BY device_key,status_rank DESC,confidence DESC,has_endpoint DESC,last_seen DESC,assessment_id
)
SELECT f.assessment,f.confidence,f.assessment_id,f.first_seen,f.last_seen,f.expires_at
FROM winners f
WHERE 1=1` + seek + fmt.Sprintf(` ORDER BY f.confidence DESC,f.last_seen DESC,f.assessment_id LIMIT $%d`, len(args))

	rows, err := s.db.QueryContext(ctx, querySQL, args...)
	if err != nil {
		return RouterAssessmentPage{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var confidence int
		var assessmentID string
		var times routerObservationTimes
		if err = rows.Scan(&raw, &confidence, &assessmentID, &times.first, &times.last, &times.expires); err != nil {
			return page, err
		}
		if len(page.Items) == query.Limit {
			page.Page.HasMore = true
			break
		}
		var item evidence.RouterAssessment
		if err = json.Unmarshal(raw, &item); err != nil {
			return page, err
		}
		item.Evidence = nil
		item.AssessmentID = assessmentID
		item.Confidence = confidence
		times.applyAssessment(&item)
		page.Items = append(page.Items, item)
	}
	if err = rows.Err(); err != nil {
		return page, err
	}
	if !query.SkipAuthBindings {
		if err = s.attachRouterAuthBindings(ctx, page.Items); err != nil {
			return page, err
		}
	}
	if !query.SkipEndpointLibraries {
		if err = s.attachEndpointLibraries(ctx, page.Items); err != nil {
			return page, err
		}
	}
	if !query.SkipSharedSummary {
		s.attachRouterSharedSummary(ctx, page.Items)
	}
	if page.Page.HasMore && len(page.Items) > 0 {
		last := page.Items[len(page.Items)-1]
		at, err := time.Parse(time.RFC3339Nano, last.LastSeen)
		if err != nil {
			return page, err
		}
		next := encodeRouterObservationCursor(routerObservationCursor{Confidence: last.Confidence, LastSeen: at, AssessmentID: last.AssessmentID, Scope: scope})
		page.Page.NextCursor = &next
	}
	return page, nil
}

func (s *PostgresStore) RouterObservationSummaries(ctx context.Context, endpointIDs []string) (map[string]evidence.RouterAssessment, error) {
	result := map[string]evidence.RouterAssessment{}
	if len(endpointIDs) == 0 {
		return result, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT ON(endpoint_id) endpoint_id,assessment,first_seen,last_seen,expires_at FROM router_assessments r WHERE endpoint_id=ANY($1) AND expires_at>now() AND ip IS NOT NULL AND role='router' AND status IN('likely','confirmed') AND brand_reference_only=false
AND EXISTS(SELECT 1 FROM router_evidence_facts f WHERE f.assessment_id=r.assessment_id AND f.expires_at>now() AND f.conflict=false AND f.exclusion=false AND COALESCE(f.data->>'brand_reference_only','false')='false' AND f.data->>'role'='router')
ORDER BY endpoint_id,confidence DESC,last_seen DESC`, endpointIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var endpointID string
		var raw []byte
		var times routerObservationTimes
		if err = rows.Scan(&endpointID, &raw, &times.first, &times.last, &times.expires); err != nil {
			return nil, err
		}
		var item evidence.RouterAssessment
		if err = json.Unmarshal(raw, &item); err != nil {
			return nil, err
		}
		item.Evidence = nil
		times.applyAssessment(&item)
		result[endpointID] = item
	}
	return result, rows.Err()
}

// EndpointRouterEvidence 按终端标识与归一化 MAC 批量读取有效路由器协议证据（排除纯网卡参考、冲突与排除项）。
func (s *PostgresStore) EndpointRouterEvidence(ctx context.Context, targets []RouterEndpointLookup) (map[string]EndpointRouterEvidence, error) {
	result := map[string]EndpointRouterEvidence{}
	if s == nil || s.db == nil || len(targets) == 0 {
		return result, nil
	}
	endpointSet := map[string]struct{}{}
	endpointIDs := make([]string, 0, len(targets))
	macToEndpoints := map[string][]string{}
	macHexes := make([]string, 0, len(targets))
	for _, target := range targets {
		eid := strings.TrimSpace(target.EndpointID)
		if eid != "" {
			if _, seen := endpointSet[eid]; !seen {
				endpointSet[eid] = struct{}{}
				endpointIDs = append(endpointIDs, eid)
			}
		}
		mac := target.MAC
		if strings.TrimSpace(mac) == "" && strings.HasPrefix(eid, "mac:") {
			mac = strings.TrimPrefix(eid, "mac:")
		}
		if macHex := normalizedRouterAuthMAC(mac); macHex != "" && eid != "" {
			if _, exists := macToEndpoints[macHex]; !exists {
				macHexes = append(macHexes, macHex)
			}
			macToEndpoints[macHex] = append(macToEndpoints[macHex], eid)
		}
	}
	if len(endpointIDs) == 0 && len(macHexes) == 0 {
		return result, nil
	}
	// 使用原生 text[] + ANY($1::text[]) / ANY($2::text[]) 直接命中
	// router_assessment_identity 与 shared_device_profile_router_mac 索引，
	// 避免 jsonb_array_elements_text 导致的笛卡尔扫描与全表正则过滤。
	rows, err := s.db.QueryContext(ctx, `
		WITH candidates AS (
			SELECT r.assessment_id, r.endpoint_id, r.mac, r.role, r.status, r.confidence,
			       r.brand, r.model, r.sources, r.last_seen
			FROM router_assessments r
			WHERE r.endpoint_id = ANY($1::text[])
			  AND r.expires_at > now()
			  AND r.brand_reference_only = false
			  AND r.infrastructure = false
			  AND r.ambiguous = false
			  AND r.role IN ('router', 'access_point', 'gateway')
			UNION ALL
			SELECT r.assessment_id, r.endpoint_id, r.mac, r.role, r.status, r.confidence,
			       r.brand, r.model, r.sources, r.last_seen
			FROM router_assessments r
			WHERE r.mac <> ''
			  AND regexp_replace(lower(r.mac), '[^0-9a-f]', '', 'g') = ANY($2::text[])
			  AND NOT (COALESCE(r.endpoint_id, '') = ANY($1::text[]))
			  AND r.expires_at > now()
			  AND r.brand_reference_only = false
			  AND r.infrastructure = false
			  AND r.ambiguous = false
			  AND r.role IN ('router', 'access_point', 'gateway')
		)
		SELECT c.assessment_id, c.endpoint_id, c.mac, c.role, c.status, c.confidence,
		       c.brand, c.model, COALESCE(array_to_json(c.sources), '[]'::json)
		FROM candidates c
		WHERE EXISTS (
			SELECT 1
			FROM router_evidence_facts f
			WHERE f.assessment_id = c.assessment_id
			  AND f.expires_at > now()
			  AND f.conflict = false
			  AND f.exclusion = false
			  AND COALESCE(f.data->>'brand_reference_only', 'false') = 'false'
			  AND f.data->>'role' = c.role
		)
		ORDER BY CASE c.status WHEN 'confirmed' THEN 3 WHEN 'likely' THEN 2 ELSE 1 END DESC,
		         c.confidence DESC,
		         c.last_seen DESC
	`, endpointIDs, macHexes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			item        EndpointRouterEvidence
			matchedEID  string
			matchedMAC  string
			sourcesJSON []byte
		)
		if err = rows.Scan(
			&item.AssessmentID, &matchedEID, &matchedMAC, &item.Role, &item.Status, &item.Confidence,
			&item.Brand, &item.Model, &sourcesJSON,
		); err != nil {
			return nil, err
		}
		if len(sourcesJSON) > 0 {
			_ = json.Unmarshal(sourcesJSON, &item.Sources)
		}
		item.ProtocolConfirmed = true
		matchedEID = strings.TrimSpace(matchedEID)
		if matchedEID != "" {
			if _, wanted := endpointSet[matchedEID]; wanted {
				if _, exists := result[matchedEID]; !exists {
					result[matchedEID] = item
				}
			}
		}
		if macHex := normalizedRouterAuthMAC(matchedMAC); macHex != "" {
			for _, eid := range macToEndpoints[macHex] {
				if _, exists := result[eid]; !exists {
					result[eid] = item
				}
			}
		}
	}
	return result, rows.Err()
}

// effectiveRouterConfidenceSQL 与前端 routerDeviceRecognitionPercent 及终端融合口径严格同构，
// 确保路由器台账按设备识别度筛选的区间与列表展示百分比完全一致。
const effectiveRouterConfidenceSQL = `(CASE WHEN brand_reference_only OR infrastructure OR ambiguous THEN confidence WHEN status='confirmed' THEN LEAST(99,GREATEST(95,confidence)) WHEN status='likely' THEN LEAST(99,GREATEST(88,confidence)) WHEN status='candidate' AND (brand<>'' OR model<>'') THEN LEAST(99,GREATEST(85,confidence)) WHEN status='candidate' THEN LEAST(99,GREATEST(75,confidence)) ELSE confidence END)`

func routerWhere(query RouterQuery) (string, []any, error) {
	clauses, args, err := routerWhereClauses(query, 1)
	if err != nil {
		return "", nil, err
	}
	return "WHERE " + strings.Join(clauses, " AND "), args, nil
}

// routerWhereClauses 生成 router_assessments 的过滤子句与参数列表，argStart 指定首个占位符编号（默认 1）。
func routerWhereClauses(query RouterQuery, argStart int) ([]string, []any, error) {
	// The operator-facing router list is not a generic vendor/device inventory.
	// Keep raw and excluded observations durable for audit, but surface only
	// addressed routing or wireless-access devices backed by role facts.
	clauses := []string{}
	if !query.IncludeExpired {
		clauses = append(clauses, "expires_at>now()")
	}
	clauses = append(clauses, "ip IS NOT NULL", "brand_reference_only=false")
	args := []any{}
	add := func(clause string, value any) {
		args = append(args, value)
		clauses = append(clauses, fmt.Sprintf(clause, argStart+len(args)-1))
	}
	factExpiry := ""
	if !query.IncludeExpired {
		factExpiry = "active_router_fact.expires_at>now() AND "
	}
	if value := strings.TrimSpace(query.Keyword); value != "" {
		args = append(args, value)
		position := argStart + len(args) - 1
		placeholder := fmt.Sprintf("$%d", position)
		clauses = append(clauses, `(assessment_id ILIKE '%'||`+placeholder+`||'%' OR endpoint_id ILIKE '%'||`+placeholder+`||'%' OR host(ip) ILIKE '%'||`+placeholder+`||'%' OR mac ILIKE '%'||`+placeholder+`||'%' OR brand ILIKE '%'||`+placeholder+`||'%' OR series ILIKE '%'||`+placeholder+`||'%' OR model ILIKE '%'||`+placeholder+`||'%')`)
	}
	role := strings.TrimSpace(query.Role)
	if role == "network" {
		clauses = append(clauses, "role IN ('router','ap','switch','firewall')")
	} else if role == "" {
		clauses = append(clauses, "role='router'")
		clauses = append(clauses, "EXISTS(SELECT 1 FROM router_evidence_facts active_router_fact WHERE active_router_fact.assessment_id=router_assessments.assessment_id AND "+factExpiry+"active_router_fact.conflict=false AND active_router_fact.exclusion=false AND COALESCE(active_router_fact.data->>'brand_reference_only','false')='false' AND active_router_fact.data->>'role'='router')")
	} else if role == "router" || role == "ap" {
		factRole := "router"
		if role == "ap" {
			factRole = "ap"
		}
		clauses = append(clauses, "EXISTS(SELECT 1 FROM router_evidence_facts active_router_fact WHERE active_router_fact.assessment_id=router_assessments.assessment_id AND "+factExpiry+"active_router_fact.conflict=false AND active_router_fact.exclusion=false AND COALESCE(active_router_fact.data->>'brand_reference_only','false')='false' AND active_router_fact.data->>'role'='"+factRole+"')")
	}
	if strings.TrimSpace(query.Status) == "" && !query.IncludeCandidates {
		clauses = append(clauses, "status IN('likely','confirmed')")
	}
	for _, item := range []struct{ value, clause string }{{query.IP, `ip=$%d::inet`}, {strings.ToLower(query.MAC), `lower(mac)=$%d`}, {query.VLAN, `$%d=ANY(vlans)`}, {query.Brand, `lower(brand)=lower($%d)`}, {query.Model, `lower(model)=lower($%d)`}, {func() string {
		if query.Role == "network" {
			return ""
		}
		return query.Role
	}(), `role=$%d`}, {query.Status, `status=$%d`}, {query.Source, `$%d=ANY(sources)`}} {
		if strings.TrimSpace(item.value) != "" {
			add(item.clause, strings.TrimSpace(item.value))
		}
	}
	if query.ConfidenceMin != nil {
		add(effectiveRouterConfidenceSQL+` >= $%d`, *query.ConfidenceMin)
	}
	if query.ConfidenceMax != nil {
		add(effectiveRouterConfidenceSQL+` <= $%d`, *query.ConfidenceMax)
	}
	if query.Infrastructure != nil {
		add(`infrastructure=$%d`, *query.Infrastructure)
	}
	if query.HasAuthBinding != nil {
		// These uncorrelated subqueries are planned as hashed membership sets.
		// Building the current exact-identity sets once is substantially cheaper
		// than probing both session tables for every router assessment.
		predicate := `((router_assessments.endpoint_id<>'' AND router_assessments.endpoint_id IN (
SELECT auth_projection.document->>'endpoint_id' FROM account_identity_session_projection auth_projection
JOIN account_identity_projection_sources auth_source USING(source,sensor_id,campus_id,access_domain)
WHERE COALESCE(auth_projection.document->>'ended_at','')='' AND COALESCE(auth_projection.document->>'endpoint_id','')<>''
AND auth_source.observed_at >= now()-make_interval(secs=>GREATEST(60,LEAST(86400,COALESCE(NULLIF(auth_projection.document->>'reconcile_interval_seconds','')::int,1800)))*3)
UNION
SELECT auth_session.endpoint_id FROM account_sessions auth_session
WHERE auth_session.ended_at IS NULL AND (auth_session.last_confirmed_at>=now()-interval '90 minutes' OR (auth_session.last_confirmed_at IS NULL AND auth_session.updated_at>=now()-interval '90 minutes')) AND COALESCE(auth_session.endpoint_id,'')<>'' AND COALESCE(auth_session.account_id,'')<>''
)) OR (router_assessments.mac<>'' AND regexp_replace(lower(router_assessments.mac),'[^0-9a-f]','','g') IN (
SELECT regexp_replace(lower(COALESCE(auth_projection.document->>'mac','')),'[^0-9a-f]','','g') FROM account_identity_session_projection auth_projection
JOIN account_identity_projection_sources auth_source USING(source,sensor_id,campus_id,access_domain)
WHERE COALESCE(auth_projection.document->>'ended_at','')='' AND COALESCE(auth_projection.document->>'mac','')<>''
AND auth_source.observed_at >= now()-make_interval(secs=>GREATEST(60,LEAST(86400,COALESCE(NULLIF(auth_projection.document->>'reconcile_interval_seconds','')::int,1800)))*3)
UNION
SELECT regexp_replace(lower(COALESCE(auth_session.mac,'')),'[^0-9a-f]','','g') FROM account_sessions auth_session
WHERE auth_session.ended_at IS NULL AND (auth_session.last_confirmed_at>=now()-interval '90 minutes' OR (auth_session.last_confirmed_at IS NULL AND auth_session.updated_at>=now()-interval '90 minutes')) AND COALESCE(auth_session.mac,'')<>'' AND COALESCE(auth_session.account_id,'')<>''
)))`
		if !*query.HasAuthBinding {
			predicate = "NOT " + predicate
		}
		clauses = append(clauses, predicate)
	}
	for _, item := range []struct{ value, clause string }{{query.FirstSeenFrom, `first_seen >= $%d::timestamptz`}, {query.FirstSeenTo, `first_seen <= $%d::timestamptz`}, {query.LastSeenFrom, `last_seen >= $%d::timestamptz`}, {query.LastSeenTo, `last_seen <= $%d::timestamptz`}} {
		if item.value == "" {
			continue
		}
		if _, err := time.Parse(time.RFC3339, item.value); err != nil {
			return nil, nil, fmt.Errorf("invalid router timestamp %q", item.value)
		}
		add(item.clause, item.value)
	}
	return clauses, args, nil
}

func (s *DBStore) WriteRouterObservations(ctx context.Context, result evidence.RouterResult) error {
	return s.pg.WriteRouterObservations(ctx, result)
}

func (s *DBStore) ListRouterObservations(ctx context.Context, query RouterQuery) (RouterAssessmentPage, error) {
	return s.pg.ListRouterObservations(ctx, query)
}

func (s *DBStore) GetRouterObservation(ctx context.Context, id string) (RouterObservationDetail, bool, error) {
	return s.pg.GetRouterObservation(ctx, id)
}

func (s *DBStore) RouterObservationSummaries(ctx context.Context, endpointIDs []string) (map[string]evidence.RouterAssessment, error) {
	return s.pg.RouterObservationSummaries(ctx, endpointIDs)
}

func (s *DBStore) EndpointRouterEvidence(ctx context.Context, targets []RouterEndpointLookup) (map[string]EndpointRouterEvidence, error) {
	return s.pg.EndpointRouterEvidence(ctx, targets)
}

func (s *DBStore) ResolveDeviceAt(ctx context.Context, observation DomainObservation) (IdentityAttribution, bool, error) {
	return s.pg.ResolveDeviceAt(ctx, observation)
}

// accountRouterIdentitiesSQL 按认证账号从三处已建索引来源收集历史及活跃关联的 endpoint_id 与 mac。
// 不扫描 account_identity_session_projection（153 迁移已移除其 account_id 索引，大表会退化为全表扫描）；
// 实时在线会话仅存在于投影中的 MAC/终端由调用方通过 RouterQuery.SeedEndpoints/SeedMACs 补充。
const accountRouterIdentitiesSQL = `SELECT endpoint_id, '' AS mac
FROM (
 SELECT endpoint_id
 FROM endpoint_inventory_accounts
 WHERE account_id=$1
 LIMIT 200
) inv
UNION ALL
SELECT COALESCE(endpoint_id,''), COALESCE(mac,'')
FROM (
 SELECT endpoint_id, mac
 FROM account_sessions
 WHERE account_id=$1
  AND started_at>=$2
 ORDER BY started_at DESC
 LIMIT 200
) hist_sess
UNION ALL
SELECT COALESCE(endpoint_id,''), COALESCE(mac,'')
FROM (
 SELECT endpoint_id, mac
 FROM account_sessions
 WHERE account_id=$1
  AND ended_at IS NULL
 ORDER BY updated_at DESC
 LIMIT 50
) active_sess`

// currentAuthSessionsSQL reads current authentication sessions for router bindings. Projection rows
// report their effective confirmation (projectionConfirmedSQL).
const currentAuthSessionsSQL = `WITH projection AS (
 SELECT p.* FROM account_identity_session_projection p
 WHERE COALESCE(p.document->>'ended_at','')='' AND COALESCE(p.document->>'endpoint_id','')<>'' AND p.document->>'endpoint_id'=ANY($2::text[])
 UNION ALL
 SELECT p.* FROM account_identity_session_projection p
 WHERE COALESCE(p.document->>'ended_at','')='' AND COALESCE(p.document->>'mac','')<>''
  AND regexp_replace(lower(COALESCE(p.document->>'mac','')),'[^0-9a-f]','','g')=ANY($1::text[])
  AND NOT COALESCE(p.document->>'endpoint_id','')=ANY($2::text[])
)
SELECT document,` + projectionConfirmedSQL + ` FROM projection p
JOIN account_identity_projection_sources src USING(source,sensor_id,campus_id,access_domain)
WHERE src.observed_at >= now()-make_interval(secs=>GREATEST(60,LEAST(86400,COALESCE(NULLIF(document->>'reconcile_interval_seconds','')::int,1800)))*3)
UNION ALL
SELECT to_jsonb(s)||COALESCE(s.policy_metadata,'{}'::jsonb),` + accountSessionConfirmedSQL + ` FROM account_sessions s
WHERE s.ended_at IS NULL AND s.endpoint_id IS NOT NULL AND s.endpoint_id<>'' AND s.endpoint_id=ANY($2::text[]) AND (s.last_confirmed_at>=now()-interval '90 minutes' OR (s.last_confirmed_at IS NULL AND s.updated_at>=now()-interval '90 minutes'))
UNION ALL
SELECT to_jsonb(s)||COALESCE(s.policy_metadata,'{}'::jsonb),` + accountSessionConfirmedSQL + ` FROM account_sessions s
WHERE s.ended_at IS NULL AND s.mac IS NOT NULL AND s.mac<>'' AND regexp_replace(lower(COALESCE(s.mac,'')),'[^0-9a-f]','','g')=ANY($1::text[])
 AND NOT COALESCE(s.endpoint_id,'')=ANY($2::text[]) AND (s.last_confirmed_at>=now()-interval '90 minutes' OR (s.last_confirmed_at IS NULL AND s.updated_at>=now()-interval '90 minutes'))`
