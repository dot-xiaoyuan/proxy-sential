package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/streamlog"
)

// Fresh HTTP identity input bypasses the legacy normalized_events materialized
// view. This independent lane updates the endpoint/session compatibility rows
// from the same bounded durable fragments after the primary facts are applied.
func (s *DBStore) runIdentityFragmentDerived(ctx context.Context) {
	if identityDerivedReadyEnabled() {
		s.runIdentityFragmentDerivedReady(ctx)
		return
	}
	for ctx.Err() == nil {
		if s.deferIdentityDerivedWorkWithQuota(ctx) {
			continue
		}
		work, cancel := context.WithTimeout(ctx, identityWorkBudget)
		err := s.projectIdentityFragmentDerived(work)
		cancel()
		delay := 20 * time.Millisecond
		if errors.Is(err, sql.ErrNoRows) {
			delay = time.Second
		} else if err != nil {
			if ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "identity fragment derived:", err)
			}
			delay = 5 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (s *DBStore) projectIdentityFragmentDerived(ctx context.Context) (err error) {
	return s.projectIdentityFragmentDerivedWithClaim(ctx, s.pg.claimIdentityDerivedFragment)
}

func (s *DBStore) projectIdentityFragmentDerivedWithClaim(ctx context.Context, claim func(context.Context) (identityExportFragment, error)) (err error) {
	fragment, err := claim(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			report, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			_ = s.pg.reportIdentityDerivedFragmentError(report, fragment, err)
		}
	}()
	segment, _, err := identityFragmentSegment(fragment)
	if err != nil {
		return err
	}
	return s.applyIdentityDerivedFragments(ctx, []identityExportFragment{fragment}, segment.Events)
}

func (s *DBStore) applyIdentityDerivedFragments(ctx context.Context, fragments []identityExportFragment, events []normalized.Event) (err error) {
	return s.applyIdentityDerivedFragmentsMeasured(ctx, fragments, events, nil)
}

func (s *DBStore) applyIdentityDerivedFragmentsMeasured(ctx context.Context, fragments []identityExportFragment, events []normalized.Event, phases map[string]int64) (err error) {
	phase, phaseStart := "endpoint", time.Now()
	advance := func(next string) {
		if phases != nil {
			phases[phase] = time.Since(phaseStart).Milliseconds()
		}
		phase = next
		phaseStart = time.Now()
	}
	defer func() { advance("done") }()
	authentication := s.identitySkipHistory && !s.pg.identityDerivedAfter.IsZero() && authenticationEventsOnly(events)

	if s.identitySkipHistory {
		// Endpoint rows commit first so account-session locks cannot block device
		// signals. A retry is safe because these updates are idempotent.
		if authentication {
			err = s.pg.commitAuthenticationEndpoints(ctx, events)
		} else {
			err = s.pg.commitIdentityEndpoints(ctx, events)
		}
		if err != nil {
			return err
		}
	}
	advance("session")
	tx, err := s.pg.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// 仅处理已完成权威入箱的衍生分片投影；崩溃时未落盘分片会在租约到期后由就绪队列幂等重放，
	// 关闭同步刷盘可避免 6 路衍生 worker 与主入箱争抢单机机械盘 WALWrite。
	if _, err = tx.ExecContext(ctx, `SET LOCAL synchronous_commit = off`); err != nil {
		return err
	}
	if authentication {
		err = writeAuthenticationSessionsTx(ctx, tx, events)
	} else if s.identitySkipHistory {
		err = writeIdentityFragmentCompatibilityTx(ctx, tx, events)
	} else {
		_, err = writeIdentityEventsShapedTx(ctx, tx, events, true, true)
	}
	if err != nil {
		return err
	}
	advance("signals")
	signals := make([]DeviceSignal, 0, len(events))
	if !authentication {
		for _, item := range BuildDeviceInventories("latest-run", events, nil) {
			signals = append(signals, item.Signals...)
		}
	}
	if err = upsertDeviceSignalFactsBatch(ctx, tx, s.pg.sensorID, signals); err != nil {
		return err
	}
	advance("complete")
	batchIDs := []string{}
	seen := map[string]bool{}
	for _, fragment := range fragments {
		result, err := tx.ExecContext(ctx, `UPDATE identity_ingest_fragments SET derived_state='completed',derived_error='',derived_lease_until=NULL WHERE batch_id=$1 AND first_ordinal=$2 AND derived_lease_epoch=$3 AND derived_state='attempted'`, fragment.BatchID, fragment.First, fragment.DerivedLeaseEpoch)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrIdentityLeaseExpired
		}
		if !seen[fragment.BatchID] {
			batchIDs = append(batchIDs, fragment.BatchID)
			seen[fragment.BatchID] = true
		}
	}
	if err = reclaimIdentityFragmentPayload(ctx, tx, batchIDs); err != nil {
		return err
	}
	return tx.Commit()
}

// Only durable fragments whose primary offset has committed reach this path.
// Their authority facts already belong to the inbox; endpoint rows committed
// separately above. Session upserts lock rows in session-ID order and do not
// need the global lock used by legacy authority/history writers. Keeping that
// lock here serialized unrelated NCU sessions and prevented bounded workers
// from using the database's available concurrency.
func writeIdentityFragmentCompatibilityTx(ctx context.Context, tx *sql.Tx, events []normalized.Event) error {
	if err := boundIdentityStatements(ctx, tx); err != nil {
		return err
	}
	if err := writeDeviceLeases(ctx, tx, events); err != nil {
		return err
	}
	sessions := fragmentCompatibilitySessions(events)
	if err := upsertAccountSessionsBatchWithSQL(ctx, tx, sessions, fragmentSessionUpsertSQL); err != nil {
		return err
	}
	return enqueueSharedDeviceProfileJobs(ctx, tx, sessions, time.Now())
}

func (s *PostgresStore) claimIdentityDerivedFragment(ctx context.Context) (fragment identityExportFragment, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fragment, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT f.batch_id,b.scope_key,b.source,b.stream_epoch,f.archive_month,f.content_sha256,f.key_scheme,f.first_ordinal,f.record_count,b.accepted_at,f.normalized_events FROM identity_ingest_fragments f JOIN identity_ingest_batches b USING(batch_id) WHERE b.protocol_version=2 AND b.sensor_id=$1 AND b.payload_format='fragments' AND b.processed_offset>=f.first_ordinal+f.record_count AND f.derived_state IN ('pending','attempted') AND (f.derived_lease_until IS NULL OR f.derived_lease_until<now()) ORDER BY b.accepted_at,f.batch_id,f.first_ordinal LIMIT 1 FOR UPDATE OF f SKIP LOCKED`, s.sensorID).Scan(&fragment.BatchID, &fragment.Scope, &fragment.Source, &fragment.Epoch, &fragment.Month, &fragment.Hash, &fragment.KeyScheme, &fragment.First, &fragment.Count, &fragment.Accepted, &fragment.Payload)
	if err != nil {
		return fragment, err
	}
	err = tx.QueryRowContext(ctx, `UPDATE identity_ingest_fragments SET derived_state='attempted',derived_lease_epoch=derived_lease_epoch+1,derived_lease_until=now()+interval '70 seconds' WHERE batch_id=$1 AND first_ordinal=$2 RETURNING derived_lease_epoch`, fragment.BatchID, fragment.First).Scan(&fragment.DerivedLeaseEpoch)
	if err != nil {
		return fragment, err
	}
	return fragment, tx.Commit()
}

func (s *PostgresStore) reportIdentityDerivedFragmentError(ctx context.Context, fragment identityExportFragment, cause error) error {
	code := "derived_storage_error"
	permanent := false
	if errors.Is(cause, streamlog.ErrContentConflict) {
		code, permanent = "derived_content_conflict", true
	} else if errors.Is(cause, ErrInvalidIdentityBatch) {
		code, permanent = "derived_invalid_fragment", true
	}
	state := "attempted"
	if permanent {
		state = "failed"
	}
	// Commit may have succeeded while its response was lost. In that case the
	// fragment can already be completed and its temporary payload released;
	// never put that completed generation back into the retry queue.
	_, err := s.db.ExecContext(ctx, `UPDATE identity_ingest_fragments SET derived_state=$4,derived_error=$5,derived_lease_until=CASE WHEN $4='failed' THEN NULL ELSE derived_lease_until END WHERE batch_id=$1 AND first_ordinal=$2 AND derived_lease_epoch=$3 AND derived_state='attempted'`, fragment.BatchID, fragment.First, fragment.DerivedLeaseEpoch, state, code)
	return err
}
