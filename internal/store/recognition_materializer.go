package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"proxy-sentinel/internal/fingerprint"
)

type recognitionJob struct {
	Historical      bool
	EndpointID      string
	DirtyGeneration int64
	Attempts        int
	LeaseOwner      string
	Timings         map[string]float64
}

type recognitionTimingContextKey struct{}

var errRecognitionLeaseLost = errors.New("endpoint recognition lease is no longer current")

func (s *DBStore) withRecognitionLease(ctx context.Context, job recognitionJob, write func(*sql.Tx) error) error {
	if job.LeaseOwner == "" {
		return errRecognitionLeaseLost
	}
	tx, err := s.pg.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current bool
	err = tx.QueryRowContext(ctx, `SELECT lease_owner=$2 AND lease_until>clock_timestamp()
FROM endpoint_recognition_jobs WHERE endpoint_id=$1 FOR UPDATE`, job.EndpointID, job.LeaseOwner).Scan(&current)
	if err == sql.ErrNoRows || err == nil && !current {
		return errRecognitionLeaseLost
	}
	if err != nil {
		return err
	}
	if err = write(tx); err != nil {
		return err
	}
	if err = tx.QueryRowContext(ctx, `SELECT lease_until>clock_timestamp() FROM endpoint_recognition_jobs WHERE endpoint_id=$1`, job.EndpointID).Scan(&current); err != nil {
		return err
	}
	if !current {
		return errRecognitionLeaseLost
	}
	return tx.Commit()
}

func (s *DBStore) claimRecognitionJob(ctx context.Context, worker string) (recognitionJob, bool, error) {
	jobs, err := s.claimRecognitionJobs(ctx, worker, 1)
	if err != nil || len(jobs) == 0 {
		return recognitionJob{}, false, err
	}
	return jobs[0], true, nil
}

// claimRecognitionJobs 批量认领待物化的终端识别任务，减少高频单条认领的事务提交开销。
func (s *DBStore) claimRecognitionJobs(ctx context.Context, worker string, limit int) ([]recognitionJob, error) {
	if limit <= 0 {
		limit = 1
	}
	// Each claim needs its own token, including retries by the same worker.
	owner := worker + ":" + appToken()
	lane := 0
	if strings.HasSuffix(worker, "-3") {
		if !fingerprint.HistoryBackfillEnabled() {
			return nil, nil
		}
		lane = 1
	}
	limitClause := "1"
	args := []any{owner, lane}
	if limit > 1 {
		limitClause = "$3"
		args = append(args, limit)
	}
	query := `WITH picked AS (
 SELECT endpoint_id FROM endpoint_recognition_jobs
 WHERE processed_generation<dirty_generation AND not_before<=now() AND lease_until<now() AND lane=$2
 ORDER BY updated_at,endpoint_id FOR UPDATE SKIP LOCKED LIMIT ` + limitClause + `)
UPDATE endpoint_recognition_jobs j SET lease_owner=$1,lease_until=now()+interval '1 minute',updated_at=now()
FROM picked p WHERE j.endpoint_id=p.endpoint_id
RETURNING j.endpoint_id,j.dirty_generation,j.attempts,j.lease_owner`
	tx, err := s.pg.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// 租约认领属于可重试的临时状态；关闭本事务同步刷盘以避免高频认领阻塞在 WALWrite。
	if _, err = tx.ExecContext(ctx, `SET LOCAL synchronous_commit = off`); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	jobs := make([]recognitionJob, 0, min(limit, 16))
	for rows.Next() {
		var job recognitionJob
		if err = rows.Scan(&job.EndpointID, &job.DirtyGeneration, &job.Attempts, &job.LeaseOwner); err != nil {
			rows.Close()
			return nil, err
		}
		job.Historical = lane == 1
		jobs = append(jobs, job)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return jobs, nil
}

func recognitionTimestamp(raw string) any {
	if raw == "" {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return nil
	}
	return parsed
}

func recognitionTimestampPtr(raw string) *time.Time {
	if raw == "" {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return nil
	}
	return &parsed
}

type recognitionSummaryBatchRow struct {
	EndpointID            string          `json:"endpoint_id"`
	Brand                 string          `json:"brand"`
	Model                 string          `json:"model"`
	OSFamily              string          `json:"os_family"`
	Role                  string          `json:"role"`
	RecognitionConfidence float64         `json:"confidence"`
	RecognitionConflict   bool            `json:"conflict"`
	EvidenceCount         int             `json:"evidence_count"`
	RuleVersion           string          `json:"rule_version"`
	Summary               json.RawMessage `json:"summary"`
	FirstSeen             *time.Time      `json:"first_seen"`
	LastSeen              *time.Time      `json:"last_seen"`
	PrimaryMAC            string          `json:"primary_mac"`
	CurrentIP             string          `json:"current_ip"`
	CurrentAccount        string          `json:"current_account"`
	CurrentAccessID       string          `json:"current_access_id"`
	DeviceName            string          `json:"device_name"`
	FilterBrand           string          `json:"filter_brand"`
	FilterOSFamily        string          `json:"filter_os_family"`
	EcosystemHint         string          `json:"ecosystem_hint"`
	ListItem              json.RawMessage `json:"list_item"`
}

type recognitionJobBatchRow struct {
	EndpointID      string          `json:"endpoint_id"`
	DirtyGeneration int64           `json:"dirty_generation"`
	Timings         json.RawMessage `json:"timings"`
}

type preparedRecognitionResult struct {
	Job  recognitionJob
	Item *EndpointDeviceInventory
	Row  *recognitionSummaryBatchRow
}

// prepareRecognitionResult 只读拉取并计算单台终端的识别画像与落库结构，避免在事务内执行重读逻辑。
func (s *DBStore) prepareRecognitionResult(ctx context.Context, job recognitionJob) (preparedRecognitionResult, error) {
	started := time.Now()
	var compute time.Duration
	if job.Timings != nil {
		ctx = context.WithValue(ctx, recognitionTimingContextKey{}, func(stage string, elapsed time.Duration) {
			job.Timings[stage+"_ms"] += float64(elapsed) / float64(time.Millisecond)
			compute += elapsed
		})
	}
	profile, found, err := s.pg.getEndpointIdentity(ctx, job.EndpointID, Query{Limit: 200}, true)
	if job.Timings != nil {
		job.Timings["read_and_prepare_ms"] = float64(max(time.Duration(0), time.Since(started)-compute)) / float64(time.Millisecond)
	}
	if err != nil {
		return preparedRecognitionResult{Job: job}, err
	}
	if !found || profile.Recognition == nil {
		return preparedRecognitionResult{Job: job}, nil
	}
	item := profile.Recognition
	filterBrand, filterOSFamily := deviceFilterValues(*item)
	deviceName := ""
	if item.DeviceName != nil {
		deviceName = item.DeviceName.Value
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return preparedRecognitionResult{Job: job}, err
	}
	listRaw, err := json.Marshal(ProjectDeviceInventoryListItem(*item))
	if err != nil {
		return preparedRecognitionResult{Job: job}, err
	}
	evidenceCount := len(item.RecognitionEvidence) + len(profile.EcosystemEvidence)
	row := &recognitionSummaryBatchRow{
		EndpointID:            job.EndpointID,
		Brand:                 item.Brand,
		Model:                 item.Model,
		OSFamily:              item.OSFamily,
		Role:                  item.DeviceType,
		RecognitionConfidence: item.RecognitionConfidence,
		RecognitionConflict:   item.RecognitionConflict,
		EvidenceCount:         evidenceCount,
		RuleVersion:           item.FingerprintVersion,
		Summary:               raw,
		FirstSeen:             recognitionTimestampPtr(item.FirstSeen),
		LastSeen:              recognitionTimestampPtr(item.LastSeen),
		PrimaryMAC:            item.PrimaryMAC,
		CurrentIP:             item.CurrentIP,
		CurrentAccount:        item.CurrentAccount,
		CurrentAccessID:       item.CurrentAccessID,
		DeviceName:            deviceName,
		FilterBrand:           filterBrand,
		FilterOSFamily:        filterOSFamily,
		EcosystemHint:         item.EcosystemHint,
		ListItem:              listRaw,
	}
	return preparedRecognitionResult{Job: job, Item: item, Row: row}, nil
}

func (s *DBStore) materializeRecognition(ctx context.Context, job recognitionJob) error {
	if job.Timings != nil {
		started := time.Now()
		defer func() { job.Timings["total_ms"] = float64(time.Since(started)) / float64(time.Millisecond) }()
	}
	res, err := s.prepareRecognitionResult(ctx, job)
	if err != nil {
		return err
	}
	if res.Row == nil {
		return s.withRecognitionLease(ctx, job, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM endpoint_recognition_summary WHERE endpoint_id=$1`, job.EndpointID)
			return err
		})
	}
	writeStarted := time.Now()
	err = s.withRecognitionLease(ctx, job, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO endpoint_recognition_summary(
 endpoint_id,brand,model,os_family,role,confidence,conflict,evidence_count,rule_version,summary,first_seen,last_seen,
 primary_mac,current_ip,current_account,current_access_id,device_name,filter_brand,filter_os_family,ecosystem_hint,list_item,updated_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,now())
ON CONFLICT(endpoint_id) DO UPDATE SET brand=EXCLUDED.brand,model=EXCLUDED.model,os_family=EXCLUDED.os_family,
 role=EXCLUDED.role,confidence=EXCLUDED.confidence,conflict=EXCLUDED.conflict,evidence_count=EXCLUDED.evidence_count,
 rule_version=EXCLUDED.rule_version,summary=EXCLUDED.summary,first_seen=EXCLUDED.first_seen,last_seen=EXCLUDED.last_seen,
 primary_mac=EXCLUDED.primary_mac,current_ip=EXCLUDED.current_ip,current_account=EXCLUDED.current_account,
 current_access_id=EXCLUDED.current_access_id,device_name=EXCLUDED.device_name,filter_brand=EXCLUDED.filter_brand,
 filter_os_family=EXCLUDED.filter_os_family,ecosystem_hint=EXCLUDED.ecosystem_hint,list_item=EXCLUDED.list_item,updated_at=now()
WHERE (endpoint_recognition_summary.brand,endpoint_recognition_summary.model,endpoint_recognition_summary.os_family,
 endpoint_recognition_summary.role,endpoint_recognition_summary.confidence,endpoint_recognition_summary.conflict,
 endpoint_recognition_summary.evidence_count,endpoint_recognition_summary.rule_version,endpoint_recognition_summary.summary,
 endpoint_recognition_summary.first_seen,endpoint_recognition_summary.last_seen,endpoint_recognition_summary.primary_mac,
 endpoint_recognition_summary.current_ip,endpoint_recognition_summary.current_account,endpoint_recognition_summary.current_access_id,
 endpoint_recognition_summary.device_name,endpoint_recognition_summary.filter_brand,endpoint_recognition_summary.filter_os_family,
 endpoint_recognition_summary.ecosystem_hint,endpoint_recognition_summary.list_item)
IS DISTINCT FROM
(EXCLUDED.brand,EXCLUDED.model,EXCLUDED.os_family,EXCLUDED.role,EXCLUDED.confidence,EXCLUDED.conflict,
 EXCLUDED.evidence_count,EXCLUDED.rule_version,EXCLUDED.summary,EXCLUDED.first_seen,EXCLUDED.last_seen,
 EXCLUDED.primary_mac,EXCLUDED.current_ip,EXCLUDED.current_account,EXCLUDED.current_access_id,EXCLUDED.device_name,
 EXCLUDED.filter_brand,EXCLUDED.filter_os_family,EXCLUDED.ecosystem_hint,EXCLUDED.list_item)`,
			res.Row.EndpointID, res.Row.Brand, res.Row.Model, res.Row.OSFamily, res.Row.Role, res.Row.RecognitionConfidence,
			res.Row.RecognitionConflict, res.Row.EvidenceCount, res.Row.RuleVersion, []byte(res.Row.Summary), recognitionTimestamp(res.Item.FirstSeen), recognitionTimestamp(res.Item.LastSeen),
			res.Row.PrimaryMAC, res.Row.CurrentIP, res.Row.CurrentAccount, res.Row.CurrentAccessID, res.Row.DeviceName, res.Row.FilterBrand, res.Row.FilterOSFamily, res.Row.EcosystemHint, []byte(res.Row.ListItem))
		return err
	})
	if job.Timings != nil {
		job.Timings["write_ms"] = float64(time.Since(writeStarted)) / float64(time.Millisecond)
	}
	if err == nil {
		s.fingerprintMatches.record(time.Now(), job.Historical, res.Item.SourceMatches)
	}
	return err
}

// commitRecognitionBatch 在单个事务内按固定锁序批量校验租约、更新识别汇总并完成任务结单。
func (s *DBStore) commitRecognitionBatch(ctx context.Context, leaseOwner string, results []preparedRecognitionResult) (int, error) {
	if len(results) == 0 {
		return 0, nil
	}
	if leaseOwner == "" {
		return 0, errRecognitionLeaseLost
	}
	ordered := make([]preparedRecognitionResult, len(results))
	copy(ordered, results)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].Job.EndpointID < ordered[j].Job.EndpointID
	})
	candidateIDs := make([]string, len(ordered))
	for i, res := range ordered {
		candidateIDs[i] = res.Job.EndpointID
	}

	writeStarted := time.Now()
	tx, err := s.pg.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// 识别汇总表为可重算派生读模型，异常掉电未落盘的尾事务会保留 dirty_generation 供自动重试。
	if _, err = tx.ExecContext(ctx, `SET LOCAL synchronous_commit = off`); err != nil {
		return 0, err
	}

	leaseRows, err := tx.QueryContext(ctx, `SELECT endpoint_id FROM endpoint_recognition_jobs
WHERE endpoint_id = ANY($1::text[]) AND lease_owner = $2 AND lease_until > clock_timestamp()
ORDER BY endpoint_id FOR UPDATE`, candidateIDs, leaseOwner)
	if err != nil {
		return 0, err
	}
	held := make(map[string]bool, len(candidateIDs))
	for leaseRows.Next() {
		var id string
		if err = leaseRows.Scan(&id); err != nil {
			leaseRows.Close()
			return 0, err
		}
		held[id] = true
	}
	if err = leaseRows.Err(); err != nil {
		leaseRows.Close()
		return 0, err
	}
	leaseRows.Close()
	if len(held) == 0 {
		return 0, errRecognitionLeaseLost
	}

	deleteIDs := make([]string, 0)
	upserts := make([]recognitionSummaryBatchRow, 0, len(held))
	committed := make([]preparedRecognitionResult, 0, len(held))
	for _, res := range ordered {
		if !held[res.Job.EndpointID] {
			continue
		}
		committed = append(committed, res)
		if res.Row == nil {
			deleteIDs = append(deleteIDs, res.Job.EndpointID)
		} else {
			upserts = append(upserts, *res.Row)
		}
	}

	if len(deleteIDs) > 0 {
		if _, err = tx.ExecContext(ctx, `DELETE FROM endpoint_recognition_summary WHERE endpoint_id = ANY($1::text[])`, deleteIDs); err != nil {
			return 0, err
		}
	}
	if len(upserts) > 0 {
		upsertJSON, marshalErr := json.Marshal(upserts)
		if marshalErr != nil {
			return 0, marshalErr
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO endpoint_recognition_summary(
 endpoint_id,brand,model,os_family,role,confidence,conflict,evidence_count,rule_version,summary,first_seen,last_seen,
 primary_mac,current_ip,current_account,current_access_id,device_name,filter_brand,filter_os_family,ecosystem_hint,list_item,updated_at)
SELECT r.endpoint_id,r.brand,r.model,r.os_family,r.role,r.confidence,r.conflict,r.evidence_count,r.rule_version,r.summary,r.first_seen,r.last_seen,
 r.primary_mac,r.current_ip,r.current_account,r.current_access_id,r.device_name,r.filter_brand,r.filter_os_family,r.ecosystem_hint,r.list_item,now()
FROM jsonb_to_recordset($1::jsonb) AS r(
 endpoint_id text,brand text,model text,os_family text,role text,confidence double precision,conflict boolean,evidence_count integer,
 rule_version text,summary jsonb,first_seen timestamptz,last_seen timestamptz,primary_mac text,current_ip text,current_account text,
 current_access_id text,device_name text,filter_brand text,filter_os_family text,ecosystem_hint text,list_item jsonb)
ORDER BY r.endpoint_id
ON CONFLICT(endpoint_id) DO UPDATE SET brand=EXCLUDED.brand,model=EXCLUDED.model,os_family=EXCLUDED.os_family,
 role=EXCLUDED.role,confidence=EXCLUDED.confidence,conflict=EXCLUDED.conflict,evidence_count=EXCLUDED.evidence_count,
 rule_version=EXCLUDED.rule_version,summary=EXCLUDED.summary,first_seen=EXCLUDED.first_seen,last_seen=EXCLUDED.last_seen,
 primary_mac=EXCLUDED.primary_mac,current_ip=EXCLUDED.current_ip,current_account=EXCLUDED.current_account,
 current_access_id=EXCLUDED.current_access_id,device_name=EXCLUDED.device_name,filter_brand=EXCLUDED.filter_brand,
 filter_os_family=EXCLUDED.filter_os_family,ecosystem_hint=EXCLUDED.ecosystem_hint,list_item=EXCLUDED.list_item,updated_at=now()
WHERE (endpoint_recognition_summary.brand,endpoint_recognition_summary.model,endpoint_recognition_summary.os_family,
 endpoint_recognition_summary.role,endpoint_recognition_summary.confidence,endpoint_recognition_summary.conflict,
 endpoint_recognition_summary.evidence_count,endpoint_recognition_summary.rule_version,endpoint_recognition_summary.summary,
 endpoint_recognition_summary.first_seen,endpoint_recognition_summary.last_seen,endpoint_recognition_summary.primary_mac,
 endpoint_recognition_summary.current_ip,endpoint_recognition_summary.current_account,endpoint_recognition_summary.current_access_id,
 endpoint_recognition_summary.device_name,endpoint_recognition_summary.filter_brand,endpoint_recognition_summary.filter_os_family,
 endpoint_recognition_summary.ecosystem_hint,endpoint_recognition_summary.list_item)
IS DISTINCT FROM
(EXCLUDED.brand,EXCLUDED.model,EXCLUDED.os_family,EXCLUDED.role,EXCLUDED.confidence,EXCLUDED.conflict,
 EXCLUDED.evidence_count,EXCLUDED.rule_version,EXCLUDED.summary,EXCLUDED.first_seen,EXCLUDED.last_seen,
 EXCLUDED.primary_mac,EXCLUDED.current_ip,EXCLUDED.current_account,EXCLUDED.current_access_id,EXCLUDED.device_name,
 EXCLUDED.filter_brand,EXCLUDED.filter_os_family,EXCLUDED.ecosystem_hint,EXCLUDED.list_item)`, upsertJSON); err != nil {
			return 0, err
		}
	}

	writeElapsedMs := float64(time.Since(writeStarted)) / float64(time.Millisecond)
	completions := make([]recognitionJobBatchRow, 0, len(committed))
	for _, res := range committed {
		timings := map[string]float64{}
		for k, v := range res.Job.Timings {
			timings[k] = v
		}
		timings["write_ms"] = writeElapsedMs
		timings["total_ms"] = timings["read_and_prepare_ms"] + writeElapsedMs
		rawTimings, _ := json.Marshal(timings)
		completions = append(completions, recognitionJobBatchRow{
			EndpointID:      res.Job.EndpointID,
			DirtyGeneration: res.Job.DirtyGeneration,
			Timings:         rawTimings,
		})
	}
	completionsJSON, marshalErr := json.Marshal(completions)
	if marshalErr != nil {
		return 0, marshalErr
	}
	updateRes, err := tx.ExecContext(ctx, `UPDATE endpoint_recognition_jobs j
SET processed_generation=GREATEST(j.processed_generation,v.dirty_generation),
 attempts=0,lease_owner='',lease_until='-infinity',last_error='',processed_at=clock_timestamp(),timings=v.timings,updated_at=now()
FROM jsonb_to_recordset($1::jsonb) AS v(endpoint_id text,dirty_generation bigint,timings jsonb)
WHERE j.endpoint_id=v.endpoint_id AND j.lease_owner=$2 AND j.lease_until>clock_timestamp()`, completionsJSON, leaseOwner)
	if err != nil {
		return 0, err
	}
	changed, err := updateRes.RowsAffected()
	if err != nil {
		return 0, err
	}
	if changed != int64(len(completions)) {
		return 0, errRecognitionLeaseLost
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	now := time.Now()
	for _, res := range committed {
		if res.Item != nil {
			s.fingerprintMatches.record(now, res.Job.Historical, res.Item.SourceMatches)
		}
	}
	return len(committed), nil
}

func (s *DBStore) finishRecognitionJob(ctx context.Context, job recognitionJob, runErr error) error {
	if job.LeaseOwner == "" {
		return errRecognitionLeaseLost
	}
	var result sql.Result
	var err error
	if runErr == nil {
		timings, _ := json.Marshal(job.Timings)
		result, err = s.pg.db.ExecContext(ctx, `UPDATE endpoint_recognition_jobs SET processed_generation=GREATEST(processed_generation,$2),
 attempts=0,lease_owner='',lease_until='-infinity',last_error='',processed_at=clock_timestamp(),timings=$4::jsonb,updated_at=now()
 WHERE endpoint_id=$1 AND lease_owner=$3 AND lease_until>clock_timestamp()`, job.EndpointID, job.DirtyGeneration, job.LeaseOwner, timings)
	} else {
		attempts := job.Attempts + 1
		delay := time.Second * time.Duration(1<<min(attempts, 8))
		if delay > 5*time.Minute {
			delay = 5 * time.Minute
		}
		result, err = s.pg.db.ExecContext(ctx, `UPDATE endpoint_recognition_jobs SET attempts=$2,lease_owner='',lease_until='-infinity',
 last_error=$3,not_before=now()+$4::interval,updated_at=now()
 WHERE endpoint_id=$1 AND lease_owner=$5 AND lease_until>clock_timestamp()`, job.EndpointID, attempts, runErr.Error(), delay.String(), job.LeaseOwner)
	}
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errRecognitionLeaseLost
	}
	return nil
}

func (s *DBStore) RunRecognitionMaterializer(ctx context.Context) {
	var workers sync.WaitGroup
	workers.Add(1)
	go func() { defer workers.Done(); s.runFingerprintRebuild(ctx) }()
	workers.Add(1)
	go func() { defer workers.Done(); s.runFingerprintCoverage(ctx) }()
	workers.Add(1)
	go func() { defer workers.Done(); s.runRecognitionFreshObserver(ctx) }()
	workers.Add(1)
	go func() { defer workers.Done(); s.runJobEnqueueDispatchers(ctx) }()
	workers.Add(1)
	go func() { defer workers.Done(); s.runPassiveUserAgentWorker(ctx) }()
	workers.Add(1)
	go func() {
		defer workers.Done()
		s.runSharedDeviceProfileMaterializer(ctx)
		s.runPassiveDiscoveryMaterializer(ctx, s.pg.sensorID)
	}()
	workers.Add(1)
	go func() {
		defer workers.Done()
		s.runSharedBehaviorMaterializer(ctx, s.pg.sensorID)
	}()
	workers.Add(1)
	go func() {
		defer workers.Done()
		s.runRouterRecognitionMaterializer(ctx, s.pg.sensorID)
	}()
	workers.Add(1)
	go func() {
		defer workers.Done()
		s.runStreamRouterRecognitionMaterializer(ctx, s.pg.sensorID)
	}()
	for index := 0; index < 6; index++ {
		workers.Add(1)
		go func(workerIndex int) {
			defer workers.Done()
			s.runRecognitionMaterializerWorker(ctx, fmt.Sprintf("recognition-%d-%d", os.Getpid(), workerIndex))
		}(index)
	}
	workers.Wait()
}

func (s *DBStore) runSharedBehaviorMaterializer(ctx context.Context, sensorID string) {
	// 当流式/实时共享观测归因链路（A 链路）已启用时，由控制面内嵌的
	// shared_observation_worker 独占维护 shared_behavior_observations 与认证出口定性，
	// 此处旧批量扫描直接让位，避免两套管线互相覆盖并节省单机机械盘 ClickHouse 扫描开销。
	if SharedObservationEnabled() {
		<-ctx.Done()
		return
	}
	for ctx.Err() == nil {
		workCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
		_, err := s.materializeSharedBehavior(workCtx, sensorID, time.Now().UTC())
		if err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "shared behavior materialize failed: %v\n", err)
			if reportErr := s.recordSharedBehaviorFailure(ctx, err); reportErr != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "shared behavior failure status write failed: %v\n", reportErr)
			}
		}
		cancel()
		timer := time.NewTimer(30 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// A failed work deadline must not suppress diagnostic writes, but these writes
// must remain bounded and cancel with the service so recovery can continue.
func (s *DBStore) recordSharedBehaviorFailure(parent context.Context, runErr error) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	state, _ := json.Marshal(map[string]any{"error": runErr.Error()})
	_, err := s.pg.db.ExecContext(ctx, `INSERT INTO read_model_runtime_state(name,state,updated_at) VALUES('shared-behavior',$1,now()) ON CONFLICT(name) DO UPDATE SET state=EXCLUDED.state,updated_at=now() WHERE read_model_runtime_state.updated_at < now() - interval '10 seconds'`, state)
	return err
}

const recognitionBatchSize = 16

func (s *DBStore) runRecognitionMaterializerWorker(ctx context.Context, worker string) {
	for ctx.Err() == nil {
		workCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		jobs, err := s.claimRecognitionJobs(workCtx, worker, recognitionBatchSize)
		found := len(jobs) > 0
		if err == nil && found {
			leaseOwner := jobs[0].LeaseOwner
			prepared := make([]preparedRecognitionResult, 0, len(jobs))
			for _, job := range jobs {
				job.Timings = map[string]float64{}
				res, prepErr := s.prepareRecognitionResult(workCtx, job)
				if prepErr != nil {
					fmt.Fprintf(os.Stderr, "recognition materialize failed for %s: %v\n", job.EndpointID, prepErr)
					err = prepErr
					finishCtx, finishCancel := context.WithTimeout(ctx, 20*time.Second)
					if finishErr := s.finishRecognitionJob(finishCtx, job, prepErr); finishErr != nil {
						fmt.Fprintf(os.Stderr, "recognition completion failed for %s: %v\n", job.EndpointID, finishErr)
					}
					finishCancel()
					continue
				}
				prepared = append(prepared, res)
			}
			committedCount := 0
			if len(prepared) > 0 {
				finishCtx, finishCancel := context.WithTimeout(ctx, 30*time.Second)
				committed, commitErr := s.commitRecognitionBatch(finishCtx, leaseOwner, prepared)
				committedCount = committed
				if commitErr != nil {
					fmt.Fprintf(os.Stderr, "recognition batch commit failed (%d items): %v\n", len(prepared), commitErr)
					err = commitErr
					for _, res := range prepared {
						if finishErr := s.finishRecognitionJob(finishCtx, res.Job, commitErr); finishErr != nil {
							fmt.Fprintf(os.Stderr, "recognition completion failed for %s: %v\n", res.Job.EndpointID, finishErr)
						}
					}
				}
				if committedCount > 0 {
					s.touchRecognitionBeacon(finishCtx)
				}
				finishCancel()
			}
		}
		cancel()
		// Drain available work without an unconditional one-second sleep.
		// Keep the worker bound and back off on failures or an empty queue.
		if found && err == nil {
			continue
		}
		delay := time.Second
		if !found {
			delay = 5 * time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

const recognitionBeaconInterval = 10 * time.Second

// touchRecognitionBeacon 在进程内以 10 秒间隔节流刷新 endpoint-recognition 心跳，
// 避免 6 个识别 worker 并发争抢同一行锁并触发同步 WALWrite 刷盘。
func (s *DBStore) touchRecognitionBeacon(ctx context.Context) {
	if s == nil || s.pg == nil || s.pg.db == nil {
		return
	}
	nowUnix := time.Now().UnixNano()
	last := s.recognitionBeaconAt.Load()
	if last > 0 && time.Duration(nowUnix-last) < recognitionBeaconInterval {
		return
	}
	if !s.recognitionBeaconAt.CompareAndSwap(last, nowUnix) {
		return
	}
	tx, err := s.pg.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SET LOCAL synchronous_commit = off`); err != nil {
		return
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO read_model_runtime_state(name,state,updated_at)
VALUES('endpoint-recognition',jsonb_build_object('as_of',now()::text),now())
ON CONFLICT(name) DO UPDATE SET state=EXCLUDED.state,updated_at=now()
WHERE read_model_runtime_state.updated_at < now() - interval '10 seconds'`); err != nil {
		return
	}
	_ = tx.Commit()
}
