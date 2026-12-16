package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"proxy-sentinel/internal/normalized"
	"sort"
	"strconv"
	"strings"
	"time"
)

// errIdentityWriteBusy reports that another writer holds the identity write lock. The
// caller must leave its queued work in place: the batch was never started, not applied.
var errIdentityWriteBusy = errors.New("identity write in progress")

// Projection is display-only. Policy reconciliation continues to use immutable
// authority facts and complete snapshots, including their coverage boundaries.
func accountSessionScopeKey(session AccountSession) string {
	raw, _ := json.Marshal([]string{session.Source, session.CampusID, session.AccessDomain, stringFromMap(session.RawRef, "sensor_id"), session.SessionID, session.IP})
	return string(raw)
}

func (s *PostgresStore) projectPendingIdentitySnapshots(ctx context.Context, limit int) error {
	for i := 0; i < limit; i++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		var raw []byte
		query := `SELECT f.document FROM identity_snapshot_projection_jobs j JOIN identity_full_snapshots f USING(source,sensor_id,campus_id,access_domain,snapshot_id)
 WHERE NOT EXISTS(SELECT 1 FROM identity_snapshot_projection_cancellations c
 WHERE c.source=j.source AND c.sensor_id=j.sensor_id AND c.campus_id=j.campus_id AND c.access_domain=j.access_domain AND c.snapshot_id=j.snapshot_id)`
		if s.identityDeltaEnabled {
			query += ` AND NOT EXISTS(SELECT 1 FROM identity_delta_settings st WHERE st.mode IN ('shadow','delta') AND st.scope_key::jsonb->>'source'=j.source AND st.scope_key::jsonb->>'sensor_id'=j.sensor_id AND st.scope_key::jsonb->>'campus_id'=j.campus_id AND st.scope_key::jsonb->>'access_domain'=j.access_domain)`
		}
		// 优先投影最新权威快照；旧快照随后命中单调时间戳约束会自动跳过并清理待投影队列，原始快照始终保留。
		query += ` ORDER BY j.observed_at DESC,j.source,j.snapshot_id DESC FOR UPDATE OF j SKIP LOCKED LIMIT 1`
		err = tx.QueryRowContext(ctx, query).Scan(&raw)
		if err == sql.ErrNoRows {
			tx.Rollback()
			return nil
		}
		if err != nil {
			tx.Rollback()
			return err
		}
		var snapshot IdentitySnapshot
		if err = json.Unmarshal(raw, &snapshot); err == nil {
			err = projectIdentitySnapshot(ctx, tx, snapshot)
		}
		if errors.Is(err, errIdentityWriteBusy) {
			// Roll back without deleting the job: an identity writer owns the projection
			// trigger rows right now, so this snapshot is retried on a later cycle rather
			// than holding a job row lock while queueing behind that writer.
			tx.Rollback()
			return nil
		}
		if err == nil {
			_, err = tx.ExecContext(ctx, `DELETE FROM identity_snapshot_projection_jobs WHERE source=$1 AND sensor_id=$2 AND campus_id=$3 AND access_domain=$4 AND snapshot_id=$5`, snapshot.Source, snapshot.SensorID, snapshot.CampusID, snapshot.AccessDomain, snapshot.SnapshotID)
		}
		if err != nil {
			tx.Rollback()
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func projectIdentitySnapshot(ctx context.Context, tx *sql.Tx, snapshot IdentitySnapshot) error {
	scopeRaw, _ := json.Marshal(snapshot.IdentityScope)
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,7136))`, string(scopeRaw)); err != nil {
		return err
	}
	// account_identity_session_projection carries inventory_projection_change, a FOR EACH
	// ROW trigger that upserts endpoint_inventory_projection_jobs once per session. This
	// batch enqueues those rows in snapshot order, while the identity write path
	// (writeIdentityEventsTx, which holds the identity write lock) enqueues the same rows
	// ordered by endpoint_id. Interleaving the two takes the job row locks in opposite
	// order, and the field measured the result as `deadlock detected (SQLSTATE 40P01)` on
	// this batch for three hours straight: every projection rolled back, so device state
	// stopped advancing while no error ever surfaced in the pages. Joining the identity
	// write lock orders the two writers instead of interleaving them; this transaction
	// never blocks on it because a busy writer is reported as errIdentityWriteBusy.
	// 短时间有界非阻塞重试身份写锁（最多 1.5s），避免与实时小批次写锁瞬时碰撞导致快照投影长期空转，同时绝不形成跨事务死锁排队。
	locked := false
	for attempt := 0; attempt < 15; attempt++ {
		var lockErr error
		locked, lockErr = tryIdentityWriteLock(ctx, tx)
		if lockErr != nil {
			return lockErr
		}
		if locked {
			break
		}
		select {
		case <-ctx.Done():
			return errIdentityWriteBusy
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !locked {
		return errIdentityWriteBusy
	}
	// 全量快照投影包含数万条会话 upsert 与批量结束旧会话，按调用方上下文截止时间设置 statement_timeout，
	// 避免被小批次增量写入的 identityWorkBudget 提前取消（SQLSTATE 57014）。
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > 0 {
			if _, err := tx.ExecContext(ctx, `SELECT set_config('statement_timeout',$1,true)`, strconv.FormatInt(max(1, remaining.Milliseconds()), 10)); err != nil {
				return err
			}
		}
	}
	args := []any{snapshot.Source, snapshot.SensorID, snapshot.CampusID, snapshot.AccessDomain, snapshot.ObservedAt}
	var latest bool
	err := tx.QueryRowContext(ctx, `INSERT INTO account_identity_projection_sources VALUES($1,$2,$3,$4,$5) ON CONFLICT(source,sensor_id,campus_id,access_domain) DO UPDATE SET observed_at=EXCLUDED.observed_at WHERE account_identity_projection_sources.observed_at<=EXCLUDED.observed_at RETURNING true`, args...).Scan(&latest)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	// Only snapshots that reached the projection count as confirmations (see identity_snapshot_log).
	if _, err = tx.ExecContext(ctx, snapshotLogProjectedSQL, snapshot.Source, snapshot.SensorID, snapshot.CampusID, snapshot.AccessDomain, snapshot.SnapshotID); err != nil {
		return err
	}
	startedAt := time.Now()
	// Complete snapshots are authoritative membership projections, not a second
	// copy of the realtime accounting/device-fact stream. Keeping them in the
	// dedicated table avoids duplicate device evidence and lock contention with
	// live event materialization while preserving account and router bindings.
	type preparedSession struct {
		session AccountSession
		raw     string
	}
	prepared := make([]preparedSession, 0, len(snapshot.Events))
	for _, event := range snapshot.Events {
		state := BuildIdentityState([]normalized.Event{event})
		if len(state.Sessions) != 1 {
			return fmt.Errorf("snapshot event has no unique account session")
		}
		session := state.Sessions[0]
		if strings.HasPrefix(snapshot.Source, "srun4k:") || snapshot.Source == "ncu-srun4k" {
			generation := stringFromMap(event.Payload, "source_login_generation")
			if seconds, e := strconv.ParseInt(generation, 10, 64); e == nil && seconds > 0 && strconv.FormatInt(seconds, 10) == generation && !time.Unix(seconds, 0).After(snapshot.ObservedAt) {
				session.StartedAt = time.Unix(seconds, 0).UTC().Format(time.RFC3339Nano)
			}
		}
		raw, e := json.Marshal(session)
		if e != nil {
			return e
		}
		prepared = append(prepared, preparedSession{session: session, raw: string(raw)})
	}
	// 按主键尾部 (session_id, ip) 排序后分批写入，显著减少大快照在机械盘 B-Tree 索引上的随机页抖动。
	sort.Slice(prepared, func(i, j int) bool {
		if prepared[i].session.SessionID != prepared[j].session.SessionID {
			return prepared[i].session.SessionID < prepared[j].session.SessionID
		}
		return prepared[i].session.IP < prepared[j].session.IP
	})
	keys := make([]string, 0, len(prepared))
	// 仅收集本次快照实际发生写入（首次上线/属性变更）或被关闭下线的会话身份，
	// 供下游 shared_device_profile_jobs 精确标脏，避免将数万条未变更会话重复入队。
	changedSessions := make([]AccountSession, 0, 256)
	sessionIDs := make([]string, 0, 1000)
	ips := make([]string, 0, 1000)
	accountIDs := make([]string, 0, 1000)
	documents := make([]string, 0, 1000)
	changedIPs := make(map[string]struct{})
	flush := func() error {
		if len(sessionIDs) == 0 {
			return nil
		}
		rows, execErr := tx.QueryContext(ctx, projectionUpsertSQL+` RETURNING ip, COALESCE(document->>'endpoint_id',''), COALESCE(document->>'mac','')`, snapshot.Source, snapshot.SensorID, snapshot.CampusID, snapshot.AccessDomain, snapshot.ObservedAt, sessionIDs, ips, accountIDs, documents)
		if execErr != nil {
			return execErr
		}
		for rows.Next() {
			var ip, endpointID, mac string
			if execErr = rows.Scan(&ip, &endpointID, &mac); execErr != nil {
				break
			}
			changedIPs[ip] = struct{}{}
			if endpointID != "" || mac != "" {
				changedSessions = append(changedSessions, AccountSession{EndpointID: endpointID, MAC: mac})
			}
		}
		if execErr == nil {
			execErr = rows.Err()
		}
		rows.Close()
		sessionIDs = sessionIDs[:0]
		ips = ips[:0]
		accountIDs = accountIDs[:0]
		documents = documents[:0]
		return execErr
	}
	for _, item := range prepared {
		session := item.session
		keys = append(keys, session.SessionID+"\x1f"+session.IP)
		sessionIDs = append(sessionIDs, session.SessionID)
		ips = append(ips, session.IP)
		accountIDs = append(accountIDs, session.AccountID)
		documents = append(documents, item.raw)
		if len(sessionIDs) == cap(sessionIDs) {
			if err = flush(); err != nil {
				return err
			}
		}
	}
	if err = flush(); err != nil {
		return err
	}
	// A snapshot can contain tens of thousands of members. 先在 CTE 内通过覆盖部分索引
	// account_identity_projection_open_reconcile_idx 做纯 Index Only Scan + Hash Anti Join，
	// 只筛出真正已下线的少数主键，再按主键点查回表 UPDATE，避免 PG 将全部上万条活跃行提前回表加锁。
	rows, err := tx.QueryContext(ctx, `WITH to_close AS MATERIALIZED (
 SELECT p.session_id, p.ip
 FROM account_identity_session_projection p
 WHERE p.source=$1 AND p.sensor_id=$2 AND p.campus_id=$3 AND p.access_domain=$4
   AND p.confirmed_at<=$5::timestamptz
   AND COALESCE(p.document->>'ended_at','')=''
   AND NOT EXISTS (SELECT 1 FROM unnest($6::text[]) AS snapshot_member(key) WHERE snapshot_member.key=p.session_id||chr(31)||p.ip)
)
UPDATE account_identity_session_projection p
SET document=jsonb_set(jsonb_set(p.document,'{ended_at}',to_jsonb($7::text)), '{session_status}','"stop"'::jsonb),
    confirmed_at=$5::timestamptz
FROM to_close c
WHERE p.source=$1 AND p.sensor_id=$2 AND p.campus_id=$3 AND p.access_domain=$4
  AND p.session_id=c.session_id AND p.ip=c.ip
  AND COALESCE(p.document->>'ended_at','')=''
RETURNING p.ip, COALESCE(p.document->>'endpoint_id',''), COALESCE(p.document->>'mac','')`, snapshot.Source, snapshot.SensorID, snapshot.CampusID, snapshot.AccessDomain, snapshot.ObservedAt, keys, snapshot.ObservedAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	for rows.Next() {
		var ip, endpointID, mac string
		if err = rows.Scan(&ip, &endpointID, &mac); err != nil {
			break
		}
		changedIPs[ip] = struct{}{}
		if endpointID != "" || mac != "" {
			changedSessions = append(changedSessions, AccountSession{EndpointID: endpointID, MAC: mac})
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	if len(changedIPs) > 0 {
		addresses := make([]string, 0, len(changedIPs))
		for ip := range changedIPs {
			addresses = append(addresses, ip)
		}
		sort.Strings(addresses)
		for start := 0; start < len(addresses); start += 1000 {
			end := start + 1000
			if end > len(addresses) {
				end = len(addresses)
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO shared_observation_wakes(kind,producer_mode,source,sensor_id,campus_id,access_domain,ip)
 SELECT 'snapshot_ip',(SELECT mode FROM shared_observation_wake_mode WHERE singleton),$1,$2,$3,$4,changed_ip.ip::inet FROM unnest($5::text[]) AS changed_ip(ip)
 WHERE (SELECT mode FROM shared_observation_wake_mode WHERE singleton) IN ('shadow','async')`,
				snapshot.Source, snapshot.SensorID, snapshot.CampusID, snapshot.AccessDomain, addresses[start:end]); err != nil {
				return err
			}
		}
	}
	if err = enqueueSharedDeviceProfileJobs(ctx, tx, changedSessions, snapshot.ObservedAt); err != nil {
		return err
	}
	// The scope wake was inserted when the projected flag changed, before bulk
	// membership work. Stamp it at the end of this transaction so latency starts
	// close to the dependency becoming visible after commit.
	_, err = tx.ExecContext(ctx, `UPDATE shared_observation_wakes SET received_at=clock_timestamp()
 WHERE origin_xid=txid_current() AND kind='snapshot_scope' AND source=$1 AND sensor_id=$2
 AND campus_id=$3 AND access_domain=$4 AND producer_mode IN ('shadow','async')`,
		snapshot.Source, snapshot.SensorID, snapshot.CampusID, snapshot.AccessDomain)
	if err == nil {
		log.Printf("identity snapshot projected: snapshot_id=%s observed_at=%s events=%d changed_ips=%d changed_sessions=%d elapsed_ms=%d",
			snapshot.SnapshotID, snapshot.ObservedAt.UTC().Format(time.RFC3339), len(prepared), len(changedIPs), len(changedSessions), time.Since(startedAt).Milliseconds())
	}
	return err
}

func (s *PostgresStore) projectedAccountSessions(ctx context.Context, account string, limit int) ([]AccountSession, error) {
	rows, err := s.db.QueryContext(ctx, projectedAccountSessionsSQL, account, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccountSession{}
	for rows.Next() {
		var raw []byte
		var session AccountSession
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &session); err != nil {
			return nil, err
		}
		out = append(out, session)
	}
	return out, rows.Err()
}

// projectionVolatileKeys are document fields that change with every snapshot without changing the
// membership: the snapshot time, its provenance, the earliest start and the first confirmation, the
// last two merged separately.
const projectionVolatileKeys = ` - 'last_confirmed_at' - 'raw_ref' - 'started_at' - 'first_confirmed_at'`

// projectionUpsertSQL writes only members that are new or whose account or content changed. An
// unchanged member stays as it is: its confirmation comes from the scope's latest projected snapshot
// (projectionConfirmedSQL), so rewriting it only rewrote every confirmed_at index and fired the
// shared-profile trigger for the whole inventory on every snapshot.
const projectionUpsertSQL = `INSERT INTO account_identity_session_projection(source,sensor_id,campus_id,access_domain,session_id,ip,account_id,confirmed_at,document)
SELECT $1,$2,$3,$4,rows.session_id,rows.ip,rows.account_id,$5::timestamptz,rows.document::jsonb||jsonb_build_object('first_confirmed_at',$5::timestamptz)
FROM unnest($6::text[],$7::text[],$8::text[],$9::text[]) AS rows(session_id,ip,account_id,document)
ON CONFLICT(source,sensor_id,campus_id,access_domain,session_id,ip) DO UPDATE SET account_id=EXCLUDED.account_id,confirmed_at=EXCLUDED.confirmed_at,document=jsonb_set(jsonb_set(EXCLUDED.document,'{started_at}',CASE WHEN (account_identity_session_projection.document->>'started_at')::timestamptz <= (EXCLUDED.document->>'started_at')::timestamptz THEN account_identity_session_projection.document->'started_at' ELSE EXCLUDED.document->'started_at' END),'{first_confirmed_at}',CASE WHEN COALESCE(account_identity_session_projection.document->>'ended_at','')<>'' THEN EXCLUDED.document->'first_confirmed_at' ELSE COALESCE(account_identity_session_projection.document->'first_confirmed_at',to_jsonb(account_identity_session_projection.confirmed_at)) END) WHERE account_identity_session_projection.confirmed_at<=EXCLUDED.confirmed_at AND (account_identity_session_projection.account_id IS DISTINCT FROM EXCLUDED.account_id OR (account_identity_session_projection.document` + projectionVolatileKeys + `) IS DISTINCT FROM (EXCLUDED.document` + projectionVolatileKeys + `))`

// projectionConfirmedSQL is a projection row's effective confirmation. An open member is confirmed by
// the latest projected snapshot of its scope; the per-row rewrite used to store exactly that value.
const projectionConfirmedSQL = "CASE WHEN COALESCE(p.document->>'ended_at','')='' THEN GREATEST(p.confirmed_at,COALESCE(src.observed_at,p.confirmed_at)) ELSE p.confirmed_at END"

// projectedAccountSessionsSQL lists an account's projected sessions, newest effective confirmation first.
const projectedAccountSessionsSQL = `SELECT p.document FROM account_identity_session_projection p LEFT JOIN account_identity_projection_sources src USING(source,sensor_id,campus_id,access_domain) WHERE p.account_id=$1 ORDER BY ` + projectionConfirmedSQL + ` DESC,p.source,p.session_id,p.ip LIMIT $2`
