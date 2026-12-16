package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	// openBucketRebuildDelay debounces rebuilds of the still-open five-minute bucket.
	openBucketRebuildDelay = 2 * time.Minute

	activityV3FiveMinuteModel = "activity-5m-v3"
	activityV3HourModel       = "activity-hour-v3"
	activityV3DayModel        = "activity-day-v3"
	activityV3CutoverState    = "activity-v3"
	activityV3DispatchState   = "activity-v3-dispatch"
)

type readModelJob struct {
	Model           string
	BucketStart     time.Time
	SensorID        string
	CampusID        string
	DirtyGeneration int64
	Attempts        int
}

func (s *DBStore) ensureActivityV3Cutover(ctx context.Context) (time.Time, error) {
	requested := LoadRuntimeFlags().ActivityV3Cutover
	cutover := time.Now().UTC()
	if requested != "" {
		parsed, err := time.Parse(time.RFC3339Nano, requested)
		if err != nil {
			return time.Time{}, fmt.Errorf("parse PROXY_SENTINEL_ACTIVITY_V3_CUTOVER: %w", err)
		}
		cutover = parsed.UTC()
	}
	_, err := s.pg.db.ExecContext(ctx, `INSERT INTO read_model_runtime_state(name,state)
VALUES($1,jsonb_build_object('cutover',$2::text,'available_from',$2::text)) ON CONFLICT(name) DO NOTHING`, activityV3CutoverState, cutover.Format(time.RFC3339Nano))
	if err != nil {
		return time.Time{}, err
	}
	return s.readActivityV3Cutover(ctx)
}

// GET requests only read worker-owned state. Initialization belongs to workers
// and must never turn a statistics read into an INSERT or wait on a writer.
func (s *DBStore) readActivityV3Cutover(ctx context.Context) (time.Time, error) {
	var raw string
	if err := s.pg.db.QueryRowContext(ctx, `SELECT state->>'cutover' FROM read_model_runtime_state WHERE name=$1`, activityV3CutoverState).Scan(&raw); err != nil {
		return time.Time{}, err
	}
	return parseReadModelTime(raw)
}

// PostgreSQL renders timestamptz::text with a space separator and may shorten
// UTC offsets to +00. Runtime state predates the canonical formatter below, so
// readers remain compatible while the worker rewrites values as RFC3339.
func parseReadModelTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 10 && raw[10] == ' ' {
		raw = raw[:10] + "T" + raw[11:]
	}
	if len(raw) >= 3 {
		offset := raw[len(raw)-3:]
		if (offset[0] == '+' || offset[0] == '-') && offset[1] >= '0' && offset[1] <= '9' && offset[2] >= '0' && offset[2] <= '9' {
			raw += ":00"
		}
	}
	value, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse read-model timestamp %q: %w", raw, err)
	}
	return value, nil
}

// activityV3DispatchQuery 构造活动度 v3 脏桶聚合查询：
// 通过标量 written_at 下界走 ClickHouse 主键裁剪，并对版本子查询按 cutover 与本批脏桶键集裁剪。
func activityV3DispatchQuery(cutover time.Time, cursor activityChartCursor) string {
	cutoverBucketExpr := "toStartOfFiveMinutes(parseDateTimeBestEffort(" + chQuote(cutover.Format(time.RFC3339Nano)) + "))"
	where := "l.written_at>=parseDateTime64BestEffort(" + chQuote(cutover.Format(time.RFC3339Nano)) + ",9)" +
		" AND l.window_start>=" + cutoverBucketExpr
	if cursor.WrittenAt != "" {
		// 先用标量时间下界命中主键裁剪颗粒，再用元组比较保证同微秒续读不重不漏。
		cursorWrittenExpr := "parseDateTime64BestEffort(" + chQuote(cursor.WrittenAt) + ",9)"
		where += " AND l.written_at>=" + cursorWrittenExpr +
			" AND (l.written_at,l.window_start,l.sensor_id,l.campus_id)>(" + cursorWrittenExpr + ",parseDateTimeBestEffort(" + chQuote(cursor.WindowStart) + ")," + chQuote(cursor.SensorID) + "," + chQuote(cursor.CampusID) + ")"
	}
	// 版本子查询按 cutover 下界与本批脏桶键集联合裁剪，避免每次 dispatch 全表扫描 31 天版本表。
	return `SELECT concat(replaceOne(toString(d.written_at),' ','T'),'Z') written_at,formatDateTime(d.window_start,'%Y-%m-%dT%H:%i:%SZ','UTC') window_start,d.sensor_id sensor_id,d.campus_id campus_id,toUInt8(v.source_as_of IS NOT NULL AND v.source_as_of>=d.written_at+INTERVAL 5 SECOND) covered FROM(SELECT max(l.written_at) written_at,l.window_start window_start,l.sensor_id sensor_id,l.campus_id campus_id FROM activity_chart_dirty_log l WHERE ` + where + ` GROUP BY l.window_start,l.sensor_id,l.campus_id) d LEFT JOIN (SELECT bucket_start,sensor_id,campus_id,argMax(source_as_of,published_at) source_as_of FROM activity_chart_bucket_versions_v3 WHERE granularity='5m' AND bucket_start>=` + cutoverBucketExpr + ` AND (bucket_start,sensor_id,campus_id) IN (SELECT l.window_start,l.sensor_id,l.campus_id FROM activity_chart_dirty_log l WHERE ` + where + `) GROUP BY bucket_start,sensor_id,campus_id) v ON v.bucket_start=d.window_start AND v.sensor_id=d.sensor_id AND v.campus_id=d.campus_id ORDER BY d.written_at,d.window_start,d.sensor_id,d.campus_id LIMIT 10000 SETTINGS max_threads=1,max_memory_usage=268435456,max_bytes_before_external_group_by=67108864 FORMAT JSONEachRow`
}

// dispatchActivityV3Jobs advances a cheap receipt cursor independently of all
// ClickHouse aggregation. Repeated receipts collapse into one PostgreSQL job.
// ClickHouse polling happens outside any PostgreSQL transaction so CH latency
// never holds PG row locks, and job writes use bounded unnest batches.
func (s *DBStore) dispatchActivityV3Jobs(ctx context.Context) (int, error) {
	cutover, err := s.ensureActivityV3Cutover(ctx)
	if err != nil {
		return 0, err
	}
	if _, err = s.repairActivityV3Finalization(ctx); err != nil {
		return 0, err
	}
	if _, err = s.pg.db.ExecContext(ctx, `INSERT INTO read_model_runtime_state(name,state) VALUES($1,'{}') ON CONFLICT(name) DO NOTHING`, activityV3DispatchState); err != nil {
		return 0, err
	}
	var prevRaw []byte
	if err = s.pg.db.QueryRowContext(ctx, `SELECT state FROM read_model_runtime_state WHERE name=$1`, activityV3DispatchState).Scan(&prevRaw); err != nil {
		return 0, err
	}
	var cursor activityChartCursor
	if err = json.Unmarshal(prevRaw, &cursor); err != nil {
		return 0, err
	}
	data, err := s.ch.query(ctx, activityV3DispatchQuery(cutover, cursor))
	if err != nil {
		return 0, err
	}
	rows := []activityChartCursor{}
	if err = decodeJSONEachRow(data, &rows); err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		// A "checked, nothing to do" heartbeat: this statement's only effect is its timestamp,
		// which is exactly the shape that carries no information. It runs on every dispatch
		// cycle, and each autocommit pays a WAL fsync (~230 ms on the field). Keep the liveness
		// marker fresh to within ten seconds instead of touching it every cycle.
		_, err = s.pg.db.ExecContext(ctx, `UPDATE read_model_runtime_state SET updated_at=now() WHERE name=$1 AND updated_at < now() - interval '10 seconds'`, activityV3DispatchState)
		return 0, err
	}
	type batchGroup struct {
		buckets    []time.Time
		sensors    []string
		campuses   []string
		notBefores []time.Time
	}
	var openBatch, historicalBatch batchGroup
	seen := map[[3]string]bool{}
	now := time.Now().UTC()
	for _, row := range rows {
		bucket, parseErr := time.Parse(time.RFC3339Nano, row.WindowStart)
		if parseErr != nil {
			return 0, parseErr
		}
		key := [3]string{row.WindowStart, row.SensorID, row.CampusID}
		if seen[key] {
			continue
		}
		seen[key] = true
		if row.Covered == 1 {
			// Already published: skip the rebuild but keep walking, because the cursor below is
			// taken from the last row of this result set and must still advance past it.
			continue
		}
		// A five-minute bucket stays open for its own width, and every dirty receipt used to
		// schedule another rebuild, so one bucket was written ~10-13 times (field: closed
		// buckets carry 20-30 revisions, and only the newest is ever read). Each rebuild
		// appends a full copy of the bucket's facts under a new revision. Two minutes keeps
		// the in-progress bar reasonably fresh while cutting those writes several-fold.
		notBefore := now.Add(openBucketRebuildDelay)
		historical := bucket.Add(5*time.Minute + 90*time.Second).Before(now)
		target := &openBatch
		if historical {
			// Old buckets are normally produced while ingest catches up. Debounce
			// them until receipts have been quiet for 90 seconds, instead of
			// rebuilding the same immutable bucket after every replay batch.
			notBefore = now.Add(90 * time.Second)
			target = &historicalBatch
		}
		target.buckets = append(target.buckets, bucket)
		target.sensors = append(target.sensors, row.SensorID)
		target.campuses = append(target.campuses, row.CampusID)
		target.notBefores = append(target.notBefores, notBefore)
	}
	last, err := json.Marshal(rows[len(rows)-1])
	if err != nil {
		return 0, err
	}
	tx, err := s.pg.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var currentRaw []byte
	if err = tx.QueryRowContext(ctx, `SELECT state FROM read_model_runtime_state WHERE name=$1 FOR UPDATE`, activityV3DispatchState).Scan(&currentRaw); err != nil {
		return 0, err
	}
	var currentCursor activityChartCursor
	if err = json.Unmarshal(currentRaw, &currentCursor); err != nil {
		return 0, err
	}
	if currentCursor != cursor {
		// Another dispatcher already advanced this cursor; do not overwrite it.
		return 0, nil
	}
	upsertBatch := func(group batchGroup, historical bool) error {
		const chunkSize = 500
		notBeforeExpr := `LEAST(read_model_jobs.not_before,EXCLUDED.not_before)`
		if historical {
			notBeforeExpr = `GREATEST(read_model_jobs.not_before,EXCLUDED.not_before)`
		}
		stmt := `INSERT INTO read_model_jobs(model,bucket_start,sensor_id,campus_id,not_before)
SELECT $1,t.bucket_start,t.sensor_id,t.campus_id,t.not_before
FROM unnest($2::timestamptz[],$3::text[],$4::text[],$5::timestamptz[]) AS t(bucket_start,sensor_id,campus_id,not_before)
ORDER BY t.bucket_start,t.sensor_id,t.campus_id
ON CONFLICT(model,bucket_start,sensor_id,campus_id) DO UPDATE SET
dirty_generation=CASE
 WHEN read_model_jobs.status='running' THEN GREATEST(read_model_jobs.dirty_generation,read_model_jobs.processed_generation+2)
 WHEN read_model_jobs.processed_generation<read_model_jobs.dirty_generation THEN read_model_jobs.dirty_generation
 ELSE read_model_jobs.dirty_generation+1 END,
not_before=` + notBeforeExpr + `,
status=CASE WHEN read_model_jobs.status='running' THEN 'running' ELSE 'pending' END,updated_at=now()`
		for start := 0; start < len(group.buckets); start += chunkSize {
			end := min(start+chunkSize, len(group.buckets))
			if _, execErr := tx.ExecContext(ctx, stmt, activityV3FiveMinuteModel, group.buckets[start:end], group.sensors[start:end], group.campuses[start:end], group.notBefores[start:end]); execErr != nil {
				return execErr
			}
		}
		return nil
	}
	if err = upsertBatch(openBatch, false); err != nil {
		return 0, err
	}
	if err = upsertBatch(historicalBatch, true); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE read_model_runtime_state SET state=$2,updated_at=now() WHERE name=$1`, activityV3DispatchState, last); err != nil {
		return 0, err
	}
	return len(seen), tx.Commit()
}

func (s *DBStore) claimReadModelJob(ctx context.Context, models []string, worker string) (readModelJob, bool, error) {
	tx, err := s.pg.db.BeginTx(ctx, nil)
	if err != nil {
		return readModelJob{}, false, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SET LOCAL synchronous_commit = off`); err != nil {
		return readModelJob{}, false, err
	}
	row := tx.QueryRowContext(ctx, `WITH picked AS (
 SELECT model,bucket_start,sensor_id,campus_id FROM read_model_jobs
 WHERE model=ANY($1::text[]) AND processed_generation<dirty_generation AND not_before<=now()
 AND (status<>'running' OR lease_until<now())
 ORDER BY CASE model WHEN 'activity-5m-v3' THEN 0 WHEN 'activity-hour-v3' THEN 1 ELSE 2 END,
 CASE WHEN model='activity-5m-v3' THEN bucket_start END DESC,
 CASE WHEN model<>'activity-5m-v3' THEN bucket_start END ASC
 FOR UPDATE SKIP LOCKED LIMIT 1)
UPDATE read_model_jobs j SET status='running',lease_owner=$2,lease_until=now()+interval '2 minutes',updated_at=now()
FROM picked p WHERE j.model=p.model AND j.bucket_start=p.bucket_start AND j.sensor_id=p.sensor_id AND j.campus_id=p.campus_id
RETURNING j.model,j.bucket_start,j.sensor_id,j.campus_id,j.dirty_generation,j.attempts`, models, worker)
	var job readModelJob
	if err := row.Scan(&job.Model, &job.BucketStart, &job.SensorID, &job.CampusID, &job.DirtyGeneration, &job.Attempts); err != nil {
		if err == sql.ErrNoRows {
			return readModelJob{}, false, nil
		}
		return readModelJob{}, false, err
	}
	if err = tx.Commit(); err != nil {
		return readModelJob{}, false, err
	}
	return job, true, nil
}

func (s *DBStore) finishReadModelJob(ctx context.Context, job readModelJob, runErr error) error {
	if runErr == nil {
		nextNotBefore := activitySuccessfulNotBefore(job.Model, time.Now().UTC())
		_, err := s.pg.db.ExecContext(ctx, `UPDATE read_model_jobs SET processed_generation=GREATEST(processed_generation,$5),
status=CASE WHEN dirty_generation>$5 THEN 'pending' ELSE 'completed' END,
attempts=0,lease_owner='',lease_until='-infinity',last_error='',
not_before=GREATEST(not_before,$6),updated_at=now()
WHERE model=$1 AND bucket_start=$2 AND sensor_id=$3 AND campus_id=$4`, job.Model, job.BucketStart, job.SensorID, job.CampusID, job.DirtyGeneration, nextNotBefore)
		return err
	}
	attempts := job.Attempts + 1
	delay := time.Second * time.Duration(1<<min(attempts, 8))
	if delay > 5*time.Minute {
		delay = 5 * time.Minute
	}
	_, err := s.pg.db.ExecContext(ctx, `UPDATE read_model_jobs SET status='pending',attempts=$5,lease_owner='',lease_until='-infinity',
last_error=$6,not_before=now()+$7::interval,updated_at=now()
WHERE model=$1 AND bucket_start=$2 AND sensor_id=$3 AND campus_id=$4`, job.Model, job.BucketStart, job.SensorID, job.CampusID, attempts, runErr.Error(), delay.String())
	return err
}

// activitySuccessfulNotBefore rate-limits rebuilds after a successful
// publication. Dirty generations are never discarded; they remain pending and
// are folded into the next complete revision. This is especially important
// during catch-up, where late receipts can otherwise rebuild a million-row hour
// every 90 seconds and starve interactive queries.
func activitySuccessfulNotBefore(model string, now time.Time) time.Time {
	switch model {
	case activityV3FiveMinuteModel:
		return now.Add(30 * time.Second)
	case activityV3HourModel:
		return now.Add(10 * time.Minute)
	case activityV3DayModel:
		return now.Add(30 * time.Minute)
	default:
		return now
	}
}

func (s *DBStore) nextReadModelRevision(ctx context.Context) (uint64, error) {
	var revision uint64
	err := s.pg.db.QueryRowContext(ctx, `SELECT nextval('read_model_revision_v3_seq')`).Scan(&revision)
	return revision, err
}

func activityV3Scope(sensorID, campusID string) string {
	return "sensor_id=" + chQuote(sensorID) + " AND campus_id=" + chQuote(campusID)
}

func activityV3AliasedScope(alias, sensorID, campusID string) string {
	if alias != "" {
		alias += "."
	}
	return alias + "sensor_id=" + chQuote(sensorID) + " AND " + alias + "campus_id=" + chQuote(campusID)
}

// publishActivityV3Version records which revision readers should use. sourceAsOf is the
// moment the build began reading its source: every receipt written before it is necessarily
// part of this revision, which is what lets the dispatch skip rebuilds that would only append
// an identical copy. It used to be the publish time, which is later than the read and
// therefore cannot prove coverage.
func (s *DBStore) publishActivityV3Version(ctx context.Context, granularity string, bucket time.Time, sensorID, campusID string, revision uint64, sourceAsOf time.Time, finalized bool) error {
	final := 0
	if finalized {
		final = 1
	}
	query := fmt.Sprintf(`INSERT INTO activity_chart_bucket_versions_v3(granularity,bucket_start,sensor_id,campus_id,revision,source_as_of,published_at,finalized) VALUES(%s,parseDateTimeBestEffort(%s),%s,%s,toUInt64(%d),parseDateTime64BestEffort(%s,9),now64(9),toUInt8(%d))`, chQuote(granularity), chQuote(bucket.UTC().Format(time.RFC3339Nano)), chQuote(sensorID), chQuote(campusID), revision, chQuote(sourceAsOf.UTC().Format(time.RFC3339Nano)), final)
	return s.ch.exec(ctx, query)
}

func (s *DBStore) materializeActivityV3FiveMinute(ctx context.Context, job readModelJob) error {
	return s.materializeActivityV3FiveMinuteAt(ctx, job, time.Now().UTC())
}

func (s *DBStore) materializeActivityV3FiveMinuteAt(ctx context.Context, job readModelJob, now time.Time) error {
	revision, err := s.nextReadModelRevision(ctx)
	if err != nil {
		return err
	}
	from, to := job.BucketStart.UTC(), job.BucketStart.UTC().Add(5*time.Minute)
	sourceFrom := from
	cutover, err := s.ensureActivityV3Cutover(ctx)
	if err != nil {
		return err
	}
	if sourceFrom.Before(cutover) {
		sourceFrom = cutover
	}
	sourceWhere := "timestamp>=parseDateTime64BestEffort(" + chQuote(sourceFrom.Format(time.RFC3339Nano)) + ",6) AND timestamp<parseDateTime64BestEffort(" + chQuote(to.Format(time.RFC3339Nano)) + ",6) AND " + activityV3Scope(job.SensorID, job.CampusID)
	// The read starts here: any receipt written before this instant is in the source table and
	// therefore in the revision this build publishes.
	sourceAsOf := time.Now().UTC()
	query := fmt.Sprintf(`INSERT INTO activity_chart_facts_5m_v3 SELECT toStartOfFiveMinutes(timestamp) bucket_start,sensor_id,campus_id,toUInt64(%d) revision,t.1 dimension,t.2 value,count() event_count,min(timestamp) first_seen,max(timestamp) last_seen FROM(SELECT timestamp,sensor_id,campus_id,arrayJoin(%s) t FROM normalized_event_features WHERE %s) GROUP BY bucket_start,sensor_id,campus_id,dimension,value SETTINGS max_threads=1,max_memory_usage=536870912,max_bytes_before_external_group_by=134217728,max_execution_time=15`, revision, activityChartArray, sourceWhere)
	if err = s.ch.exec(ctx, query); err != nil {
		return err
	}
	finalized := !now.Before(to.Add(90 * time.Second))
	if err = s.publishActivityV3Version(ctx, "5m", from, job.SensorID, job.CampusID, revision, sourceAsOf, finalized); err != nil {
		return err
	}
	if !finalized {
		// A quiet bucket receives no more dirty receipts. Keep one pending
		// generation so the final publication and parent job cannot be skipped.
		_, err = s.pg.db.ExecContext(ctx, `UPDATE read_model_jobs SET dirty_generation=GREATEST(dirty_generation,$5+1),not_before=GREATEST(not_before,$6),updated_at=now()
WHERE model=$1 AND bucket_start=$2 AND sensor_id=$3 AND campus_id=$4`, job.Model, job.BucketStart, job.SensorID, job.CampusID, job.DirtyGeneration, to.Add(90*time.Second))
		if err != nil {
			return err
		}
	} else {
		hour := from.Truncate(time.Hour)
		// Late and replayed receipts can finalize several child buckets for the
		// same hour in quick succession. Push the parent job out after every
		// child publication so the hour is rebuilt once after the stream is
		// quiet, rather than once per child generation.
		notBefore := activityParentNotBefore(hour.Add(time.Hour+5*time.Minute), now, 90*time.Second)
		_, err = s.pg.db.ExecContext(ctx, `INSERT INTO read_model_jobs(model,bucket_start,sensor_id,campus_id,not_before)
VALUES($1,$2,$3,$4,$5) ON CONFLICT(model,bucket_start,sensor_id,campus_id) DO UPDATE SET
dirty_generation=CASE
 WHEN read_model_jobs.status='running' THEN GREATEST(read_model_jobs.dirty_generation,read_model_jobs.processed_generation+2)
 WHEN read_model_jobs.processed_generation<read_model_jobs.dirty_generation THEN read_model_jobs.dirty_generation
 ELSE read_model_jobs.dirty_generation+1 END,
status=CASE WHEN read_model_jobs.status='running' THEN 'running' ELSE 'pending' END,
not_before=GREATEST(read_model_jobs.not_before,EXCLUDED.not_before),updated_at=now()`, activityV3HourModel, hour, job.SensorID, job.CampusID, notBefore)
		if err != nil {
			return err
		}
	}
	asOf := to
	if asOf.After(now) {
		asOf = now
	}
	return s.updateActivityV3State(ctx, "5m", asOf)
}

// Finalize legacy completed children once, including partially published
// children whose hour already has a parent from another child. This is a
// one-time bounded PostgreSQL queue operation; the realtime worker still owns
// all ClickHouse publication, leases, retries, and live-first priority.
func (s *DBStore) repairActivityV3Finalization(ctx context.Context) (int, error) {
	const name = "activity-v3-finalization-repair-v1"
	tx, err := s.pg.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO read_model_runtime_state(name,state) VALUES($1,'{}') ON CONFLICT(name) DO NOTHING`, name); err != nil {
		return 0, err
	}
	var done bool
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE((state->>'complete')::boolean,false) FROM read_model_runtime_state WHERE name=$1 FOR UPDATE`, name).Scan(&done); err != nil {
		return 0, err
	}
	if done {
		return 0, tx.Commit()
	}
	var count int
	if err = tx.QueryRowContext(ctx, `WITH picked AS (
 SELECT j.model,j.bucket_start,j.sensor_id,j.campus_id FROM read_model_jobs j
 WHERE j.model=$1 AND j.status='completed' AND j.processed_generation>=j.dirty_generation
 AND j.bucket_start+interval '6 minutes 30 seconds'<=now()
 ORDER BY j.bucket_start,j.sensor_id,j.campus_id FOR UPDATE OF j LIMIT 100
), repaired AS (
 UPDATE read_model_jobs j SET dirty_generation=j.processed_generation+1,status='pending',not_before=LEAST(j.not_before,now()),updated_at=now()
 FROM picked p WHERE j.model=p.model AND j.bucket_start=p.bucket_start AND j.sensor_id=p.sensor_id AND j.campus_id=p.campus_id RETURNING j.model
) SELECT count(*) FROM repaired`, activityV3FiveMinuteModel).Scan(&count); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE read_model_runtime_state SET state=jsonb_build_object('complete',$2::boolean,'queued',COALESCE((state->>'queued')::int,0)+$3::int),updated_at=now() WHERE name=$1`, name, count < 100, count); err != nil {
		return 0, err
	}
	return count, tx.Commit()
}

func (s *DBStore) materializeActivityV3Coarse(ctx context.Context, job readModelJob) error {
	revision, err := s.nextReadModelRevision(ctx)
	if err != nil {
		return err
	}
	query, granularity, from, err := activityV3CoarseMaterializeSQL(job, revision)
	if err != nil {
		return err
	}
	sourceAsOf := time.Now().UTC()
	if err = s.ch.exec(ctx, query); err != nil {
		return err
	}
	if err = s.publishActivityV3Version(ctx, granularity, from, job.SensorID, job.CampusID, revision, sourceAsOf, true); err != nil {
		return err
	}
	if granularity == "hour" {
		day := from.Truncate(24 * time.Hour)
		notBefore := activityParentNotBefore(day.Add(24*time.Hour+30*time.Minute), time.Now().UTC(), 5*time.Minute)
		_, err = s.pg.db.ExecContext(ctx, `INSERT INTO read_model_jobs(model,bucket_start,sensor_id,campus_id,not_before)
VALUES($1,$2,$3,$4,$5) ON CONFLICT(model,bucket_start,sensor_id,campus_id) DO UPDATE SET
dirty_generation=CASE
 WHEN read_model_jobs.status='running' THEN GREATEST(read_model_jobs.dirty_generation,read_model_jobs.processed_generation+2)
 WHEN read_model_jobs.processed_generation<read_model_jobs.dirty_generation THEN read_model_jobs.dirty_generation
 ELSE read_model_jobs.dirty_generation+1 END,
status=CASE WHEN read_model_jobs.status='running' THEN 'running' ELSE 'pending' END,
not_before=GREATEST(read_model_jobs.not_before,EXCLUDED.not_before),updated_at=now()`, activityV3DayModel, day, job.SensorID, job.CampusID, notBefore)
		if err != nil {
			return err
		}
	}
	return s.updateActivityV3State(ctx, granularity, time.Now().UTC())
}

func activityParentNotBefore(parentReadyAt, now time.Time, settle time.Duration) time.Time {
	quietAt := now.Add(settle)
	if parentReadyAt.After(quietAt) {
		return parentReadyAt
	}
	return quietAt
}

func activityV3CoarseMaterializeSQL(job readModelJob, revision uint64) (string, string, time.Time, error) {
	granularity, childGranularity, targetTable, sourceTable, truncate, width := "hour", "5m", "activity_chart_facts_hour_v3", "activity_chart_facts_5m_v3", "toStartOfHour", time.Hour
	if job.Model == activityV3DayModel {
		granularity, childGranularity, targetTable, sourceTable, truncate, width = "day", "hour", "activity_chart_facts_day_v3", "activity_chart_facts_hour_v3", "toStartOfDay", 24*time.Hour
	} else if job.Model != activityV3HourModel {
		return "", "", time.Time{}, fmt.Errorf("unsupported activity coarse model %q", job.Model)
	}
	from, to := job.BucketStart.UTC(), job.BucketStart.UTC().Add(width)
	fromSQL, toSQL := chQuote(from.Format(time.RFC3339Nano)), chQuote(to.Format(time.RFC3339Nano))
	// Keep the selected revision in a primary-key tuple predicate. A JOIN makes
	// ClickHouse scan every superseded revision before it can apply the match;
	// at campus traffic volume that turns a 2-3 second bucket rebuild into a
	// repeatable 60 second timeout.
	query := fmt.Sprintf(`INSERT INTO %s SELECT %s(f.bucket_start) bucket_start,f.sensor_id,f.campus_id,toUInt64(%d) revision,f.dimension,f.value,sum(f.event_count),min(f.first_seen),max(f.last_seen) FROM %s f PREWHERE f.bucket_start>=parseDateTimeBestEffort(%s) AND f.bucket_start<parseDateTimeBestEffort(%s) AND %s WHERE (f.bucket_start,f.sensor_id,f.campus_id,f.revision) IN(SELECT bucket_start,sensor_id,campus_id,argMax(revision,published_at) revision FROM activity_chart_bucket_versions_v3 WHERE granularity=%s AND bucket_start>=parseDateTimeBestEffort(%s) AND bucket_start<parseDateTimeBestEffort(%s) AND %s GROUP BY bucket_start,sensor_id,campus_id) GROUP BY bucket_start,sensor_id,campus_id,dimension,value SETTINGS max_threads=1,max_memory_usage=1073741824,max_bytes_before_external_group_by=268435456,max_execution_time=30`, targetTable, truncate, revision, sourceTable, fromSQL, toSQL, activityV3AliasedScope("f", job.SensorID, job.CampusID), chQuote(childGranularity), fromSQL, toSQL, activityV3Scope(job.SensorID, job.CampusID))
	return query, granularity, from, nil
}

func (s *DBStore) updateActivityV3State(ctx context.Context, granularity string, asOf time.Time) error {
	name := "activity-v3-" + granularity
	_, err := s.pg.db.ExecContext(ctx, `INSERT INTO read_model_runtime_state(name,state,updated_at)
VALUES($1,jsonb_build_object('as_of',$2::text),now()) ON CONFLICT(name) DO UPDATE SET
state=jsonb_build_object('as_of',GREATEST(
 COALESCE((read_model_runtime_state.state->>'as_of')::timestamptz,'-infinity'::timestamptz),
 $2::timestamptz)),updated_at=now()
-- The watermark is monotonic (GREATEST keeps the maximum), so suppressing intermediate writes
-- loses nothing: the next write past the throttle carries the newer value. Without this the
-- lane rewrote the row every few seconds even when only the timestamp moved.
WHERE read_model_runtime_state.updated_at < now() - interval '10 seconds'`, name, asOf.UTC().Format(time.RFC3339Nano))
	return err
}

// A successful loop proves that receipt dispatch and the ready job queue were
// checked even if no packet arrived. This checkpoint never advances event as_of.
func (s *DBStore) recordActivityV3RealtimeHealth(ctx context.Context, runErr error, at time.Time) error {
	state := map[string]any{"status": "ready", "last_error": ""}
	if runErr != nil {
		state["status"] = "failed"
		state["last_error"] = runErr.Error()
	} else {
		state["last_success_at"] = at.UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	_, err = s.pg.db.ExecContext(ctx, `INSERT INTO read_model_runtime_state(name,state,updated_at) VALUES('activity-v3-realtime-health',$1,$2) ON CONFLICT(name) DO UPDATE SET state=read_model_runtime_state.state||EXCLUDED.state,updated_at=EXCLUDED.updated_at`, raw, at)
	return err
}

func (s *DBStore) RunActivityV3Realtime(ctx context.Context) {
	worker := fmt.Sprintf("realtime-%d", os.Getpid())
	for ctx.Err() == nil {
		// dispatch 与 claim/materialize 使用独立超时上下文，避免 ClickHouse dispatch 慢查级联取消后续任务认领。
		dispatchCtx, dispatchCancel := context.WithTimeout(ctx, 15*time.Second)
		_, dispatchErr := s.dispatchActivityV3Jobs(dispatchCtx)
		dispatchCancel()
		if dispatchErr != nil {
			fmt.Fprintf(os.Stderr, "activity v3 dispatch failed: %v\n", dispatchErr)
		}
		claimCtx, claimCancel := context.WithTimeout(ctx, 20*time.Second)
		job, found, claimErr := s.claimReadModelJob(claimCtx, []string{activityV3FiveMinuteModel}, worker)
		if claimErr != nil {
			fmt.Fprintf(os.Stderr, "activity v3 realtime claim failed: %v\n", claimErr)
		}
		runErr := dispatchErr
		if runErr == nil {
			runErr = claimErr
		}
		if claimErr == nil && found {
			materializeErr := s.materializeActivityV3FiveMinute(claimCtx, job)
			if materializeErr != nil {
				fmt.Fprintf(os.Stderr, "activity v3 realtime materialize failed: %v\n", materializeErr)
			}
			finishCtx, finishCancel := context.WithTimeout(context.WithoutCancel(claimCtx), 5*time.Second)
			finishErr := s.finishReadModelJob(finishCtx, job, materializeErr)
			finishCancel()
			if finishErr != nil {
				fmt.Fprintf(os.Stderr, "activity v3 realtime finish failed: %v\n", finishErr)
			}
			if runErr == nil {
				runErr = materializeErr
			}
			if runErr == nil {
				runErr = finishErr
			}
		}
		claimCancel()
		if ctx.Err() == nil {
			healthCtx, healthCancel := context.WithTimeout(ctx, 5*time.Second)
			if err := s.recordActivityV3RealtimeHealth(healthCtx, runErr, time.Now().UTC()); err != nil {
				fmt.Fprintf(os.Stderr, "activity v3 realtime checkpoint failed: %v\n", err)
			}
			healthCancel()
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

// Fresh source data keeps the existing lag thresholds. A verified quiet worker
// may process coarser windows only while there is no actionable five-minute
// backlog. Missing heartbeat state falls back to the pre-upgrade lag guard.
func (s *DBStore) activityV3RealtimeLag(ctx context.Context, now time.Time) (float64, error) {
	var lag float64
	var heartbeat sql.NullTime
	var status, lastError, asOfRaw, dispatchWindow string
	var backlog bool
	err := s.pg.db.QueryRowContext(ctx, `SELECT EXTRACT(EPOCH FROM $1::timestamptz-(live.state->>'as_of')::timestamptz),health.updated_at,COALESCE(health.state->>'status',''),COALESCE(health.state->>'last_error',''),
 EXISTS(SELECT 1 FROM read_model_jobs j WHERE j.model='activity-5m-v3' AND j.processed_generation<j.dirty_generation
 AND (j.not_before<=$1::timestamptz OR j.attempts>0 OR j.bucket_start+interval '6 minutes 30 seconds'<=$1::timestamptz)),
 COALESCE(live.state->>'as_of',''),COALESCE(dispatch.state->>'window_start','')
 FROM read_model_runtime_state live
 LEFT JOIN read_model_runtime_state health ON health.name='activity-v3-realtime-health'
 LEFT JOIN read_model_runtime_state dispatch ON dispatch.name='activity-v3-dispatch'
 WHERE live.name='activity-v3-5m'`, now).Scan(&lag, &heartbeat, &status, &lastError, &backlog, &asOfRaw, &dispatchWindow)
	if err != nil {
		return 0, err
	}
	if heartbeat.Valid {
		age := now.Sub(heartbeat.Time)
		if age > 30*time.Second || age < -time.Second {
			return lag, fmt.Errorf("activity v3 realtime checkpoint is not current")
		}
		if status != "ready" || lastError != "" {
			return lag, fmt.Errorf("activity v3 realtime checkpoint failed: %s", lastError)
		}
		if !backlog {
			return 0, nil
		}
		// A pending rebuild of a bucket that the published coverage already
		// includes is late-data cleanup, not a wall-clock backlog. The input
		// itself can be quiet while a historical bucket is rebuilt.
		if asOf, asErr := parseReadModelTime(asOfRaw); asErr == nil {
			if window, wErr := parseReadModelTime(dispatchWindow); wErr == nil && !asOf.Before(window.Add(5*time.Minute)) {
				return 0, nil
			}
		}
	}
	return max(0, lag), nil
}

func (s *DBStore) RunActivityV3Coarse(ctx context.Context) {
	worker := fmt.Sprintf("coarse-%d", os.Getpid())
	healthySince := time.Time{}
	paused := true
	for ctx.Err() == nil {
		// Realtime lag pauses all coarse work without consuming a job lease.
		lagSeconds, lagErr := s.activityV3RealtimeLag(ctx, time.Now().UTC())
		if lagErr != nil || lagSeconds > 90 {
			paused = true
			healthySince = time.Time{}
		} else if paused {
			if lagSeconds <= 60 {
				if healthySince.IsZero() {
					healthySince = time.Now()
				} else if time.Since(healthySince) >= 5*time.Minute {
					paused = false
				}
			} else {
				healthySince = time.Time{}
			}
		}
		if !paused {
			workCtx, cancel := context.WithTimeout(ctx, 70*time.Second)
			job, found, err := s.claimReadModelJob(workCtx, []string{activityV3HourModel, activityV3DayModel}, worker)
			if err != nil {
				fmt.Fprintf(os.Stderr, "activity v3 coarse claim failed: %v\n", err)
			}
			if err == nil && found {
				err = s.materializeActivityV3Coarse(workCtx, job)
				if err != nil {
					fmt.Fprintf(os.Stderr, "activity v3 coarse materialize failed: %v\n", err)
				}
				_ = s.finishReadModelJob(context.WithoutCancel(workCtx), job, err)
			}
			cancel()
		}
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *DBStore) ReadModelStatus(ctx context.Context) (map[string]any, error) {
	rows, err := s.pg.db.QueryContext(ctx, `SELECT name,state,updated_at FROM read_model_runtime_state ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	states := map[string]any{}
	for rows.Next() {
		var name string
		var state []byte
		var updatedAt time.Time
		if err = rows.Scan(&name, &state, &updatedAt); err != nil {
			return nil, err
		}
		var value map[string]any
		if err = json.Unmarshal(state, &value); err != nil {
			return nil, err
		}
		value["updated_at"] = updatedAt.UTC().Format(time.RFC3339Nano)
		states[name] = value
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	jobRows, err := s.pg.db.QueryContext(ctx, `SELECT model,count(*) FILTER(WHERE processed_generation<dirty_generation),
 COALESCE(EXTRACT(EPOCH FROM now()-(min(bucket_start) FILTER(WHERE processed_generation<dirty_generation))),0),
 count(*) FILTER(WHERE attempts>=10),max(updated_at) FROM read_model_jobs GROUP BY model`)
	if err != nil {
		return nil, err
	}
	defer jobRows.Close()
	jobs := map[string]any{}
	for jobRows.Next() {
		var model string
		var pending int64
		var lag float64
		var alerted int64
		var updated sql.NullTime
		if err = jobRows.Scan(&model, &pending, &lag, &alerted, &updated); err != nil {
			return nil, err
		}
		jobs[model] = map[string]any{"pending": pending, "oldest_lag_seconds": int64(lag), "failed_ten_times": alerted, "updated_at": updated.Time.UTC().Format(time.RFC3339Nano)}
	}
	var recognitionPending, recognitionFailures int64
	_ = s.pg.db.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE processed_generation<dirty_generation),count(*) FILTER(WHERE attempts>=10) FROM endpoint_recognition_jobs`).Scan(&recognitionPending, &recognitionFailures)
	routerState := map[string]any{"processed_events": int64(0)}
	var routerCursor, routerSuccess sql.NullTime
	var routerProcessed int64
	var routerError string
	if stateErr := s.pg.db.QueryRowContext(ctx, `SELECT cursor_timestamp,processed_events,last_success_at,last_error FROM router_recognition_state WHERE singleton`).Scan(&routerCursor, &routerProcessed, &routerSuccess, &routerError); stateErr == nil {
		routerState["processed_events"] = routerProcessed
		routerState["last_error"] = routerError
		if routerCursor.Valid {
			routerState["cursor_at"] = routerCursor.Time.UTC().Format(time.RFC3339Nano)
			routerState["lag_seconds"] = max(0, int64(time.Since(routerCursor.Time).Seconds()))
		}
		if routerSuccess.Valid {
			routerState["last_success_at"] = routerSuccess.Time.UTC().Format(time.RFC3339Nano)
		}
	}
	applicationState := map[string]any{}
	if applicationRows, applicationErr := s.pg.db.QueryContext(ctx, `SELECT lane,job,updated_at FROM application_processing_jobs ORDER BY lane`); applicationErr == nil {
		for applicationRows.Next() {
			var lane string
			var job []byte
			var updatedAt time.Time
			if applicationRows.Scan(&lane, &job, &updatedAt) == nil {
				var value map[string]any
				if json.Unmarshal(job, &value) == nil {
					value["updated_at"] = updatedAt.UTC().Format(time.RFC3339Nano)
					applicationState[lane] = value
				}
			}
		}
		applicationRows.Close()
	}
	return map[string]any{
		"states":                    states,
		"jobs":                      jobs,
		"recognition":               map[string]any{"pending": recognitionPending, "failed_ten_times": recognitionFailures},
		"router_recognition":        routerState,
		"application_processing":    applicationState,
		"event_id_index_cutover":    LoadRuntimeFlags().EventIDIndexCutover,
		"event_id_index_v2_cutover": LoadRuntimeFlags().EventIDIndexV2Cutover,
	}, nil
}
