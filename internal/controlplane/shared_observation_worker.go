package controlplane

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"proxy-sentinel/internal/policy"
	"proxy-sentinel/internal/sharedaccess"
	"proxy-sentinel/internal/store"

	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type sharedObservationDocument struct {
	Window          sharedaccess.Window             `json:"window"`
	Assessment      sharedaccess.BehaviorAssessment `json:"assessment"`
	Result          sharedaccess.Result             `json:"result"`
	EpisodeScopeKey string                          `json:"episode_scope_key,omitempty"`
	EpisodeSessions []sharedEpisodeSessionRef       `json:"episode_sessions,omitempty"`
}

var newSharedObservationLeaseToken = func() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

var sharedObservationEmptyClaims atomic.Int64
var sharedObservationClaimAttempts atomic.Int64

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if ctx == nil {
		time.Sleep(d)
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *Server) startSharedObservationWorker(parentCtx context.Context) error {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	asyncWorkers, err := parseSharedObservationAsyncWorkers(os.Getenv("PROXY_SENTINEL_SHARED_OBSERVATION_ASYNC_WORKERS"))
	if err != nil {
		return err
	}
	asyncOldWorker, err := parseSharedObservationAsyncOldWorker(os.Getenv("PROXY_SENTINEL_SHARED_OBSERVATION_ASYNC_OLD_WORKER"), asyncWorkers)
	if err != nil {
		return err
	}
	if s.operations.db == nil {
		return fmt.Errorf("shared observation requires PostgreSQL")
	}
	if _, ok := s.reader.(store.SharedObservationReader); !ok {
		return fmt.Errorf("shared observation requires ClickHouse reader")
	}
	if len(s.sharedConfig.Sources) == 0 || len(s.sharedConfig.IdentityMappings) == 0 {
		return fmt.Errorf("shared observation requires capture sources and identity mappings")
	}
	if _, err := s.operations.db.ExecContext(parentCtx, `INSERT INTO control_plane_settings(setting_key,setting_value) VALUES($1,to_jsonb(clock_timestamp())) ON CONFLICT DO NOTHING`, "shared_observation_start:"+sharedaccess.BehaviorRuleVersion); err != nil {
		return err
	}
	if err := s.operations.db.QueryRowContext(parentCtx, `SELECT (setting_value#>>'{}')::timestamptz FROM control_plane_settings WHERE setting_key=$1`, "shared_observation_start:"+sharedaccess.BehaviorRuleVersion).Scan(&s.sharedObservationStart); err != nil {
		return err
	}
	if err := s.persistSharedObservationMappings(parentCtx); err != nil {
		return err
	}
	if s.trendBuckets == nil {
		s.trendBuckets = newSharedDecisionTrendBuffer(s.operations.db)
		s.trendBuckets.wg.Add(1)
		go func() {
			defer s.trendBuckets.wg.Done()
			s.trendBuckets.run(parentCtx)
		}()
	}
	if resolver, ok := s.reader.(store.SharedGatewayResolver); ok {
		go func() {
			for parentCtx.Err() == nil {
				ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
				did, err := resolver.ResolveSharedGateway(ctx, s.sharedConfig, time.Now().UTC())
				cancel()
				if err != nil && parentCtx.Err() == nil {
					log.Printf("shared gateway resolution failed: %v", err)
				}
				if !did || err != nil {
					if !sleepWithContext(parentCtx, time.Second) {
						return
					}
				}
			}
		}()
	}
	// 共享上网识别独立产出，不再在启动时强制写入或覆盖内置观察策略。
	if archive, ok := s.reader.(store.SharedObservationArchiver); ok {
		go func() {
			for parentCtx.Err() == nil {
				ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
				did, err := archive.ArchiveSharedObservation(ctx)
				cancel()
				if err != nil && parentCtx.Err() == nil {
					log.Printf("shared observation archive failed: %v", err)
				}
				delay := 100 * time.Millisecond
				if !did || err != nil {
					delay = time.Minute
				}
				if !sleepWithContext(parentCtx, delay) {
					return
				}
			}
		}()
	}
	go func() {
		for parentCtx.Err() == nil {
			ctx, cancel := context.WithTimeout(parentCtx, 15*time.Second)
			did, err := s.processSharedObservationWake(ctx)
			cancel()
			if err != nil && parentCtx.Err() == nil {
				log.Printf("shared observation wake failed: %v", err)
			}
			if !did || err != nil {
				if !sleepWithContext(parentCtx, 200*time.Millisecond) {
					return
				}
			}
		}
	}()
	go func() {
		for parentCtx.Err() == nil {
			ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
			if err := s.maintainSharedObservationWakes(ctx); err != nil && parentCtx.Err() == nil {
				log.Printf("shared wake retention failed: %v", err)
			}
			if err := s.reconcileSharedObservationGaps(ctx); err != nil && parentCtx.Err() == nil {
				log.Printf("shared observation reconciliation failed: %v", err)
			}
			if err := s.logSharedObservationMetrics(ctx); err != nil && parentCtx.Err() == nil {
				log.Printf("shared observation metrics failed: %v", err)
			}
			cancel()
			if !sleepWithContext(parentCtx, time.Minute) {
				return
			}
		}
	}()
	// No action worker, notification queue or controller is reachable from here.
	var wakeMode atomic.Value
	var initialMode string
	if err := s.operations.db.QueryRowContext(parentCtx, `SELECT mode FROM shared_observation_wake_mode WHERE singleton`).Scan(&initialMode); err != nil {
		return err
	}
	wakeMode.Store(initialMode)
	go func() {
		for parentCtx.Err() == nil {
			ctx, cancel := context.WithTimeout(parentCtx, 2*time.Second)
			var mode string
			err := s.operations.db.QueryRowContext(ctx, `SELECT mode FROM shared_observation_wake_mode WHERE singleton`).Scan(&mode)
			cancel()
			if err == nil {
				wakeMode.Store(mode)
			} else if parentCtx.Err() == nil {
				log.Printf("shared wake mode refresh failed: %v", err)
			}
			if !sleepWithContext(parentCtx, 5*time.Second) {
				return
			}
		}
	}()
	chSlots := make(chan struct{}, 4)
	expiryBorrowSlots := make(chan struct{}, 2)
	legacyOldWorker := os.Getenv("PROXY_SENTINEL_SHARED_OBSERVATION_LEGACY_OLD_WORKER") == "true"
	for i := 0; i < 8; i++ {
		workerIndex := i
		go func() {
			for parentCtx.Err() == nil {
				mode := wakeMode.Load().(string)
				if !sharedObservationWorkerEnabled(workerIndex, mode, legacyOldWorker, asyncWorkers) {
					if !sleepWithContext(parentCtx, time.Second) {
						return
					}
					continue
				}
				lane := sharedObservationWorkerLaneForMode(workerIndex, mode, legacyOldWorker, asyncOldWorker)
				ctx, cancel := context.WithTimeout(parentCtx, 30*time.Second)
				did, err := s.processSharedObservationWithLimit(ctx, time.Now().UTC(), chSlots, lane)
				cancel()
				if parentCtx.Err() != nil {
					return
				}
				if shouldBorrowSharedObservationExpiry(lane, wakeMode.Load().(string) == "async", did, err) {
					select {
					case expiryBorrowSlots <- struct{}{}:
						expiryCtx, expiryCancel := context.WithTimeout(parentCtx, 30*time.Second)
						did, err = s.processSharedObservationWithLimit(expiryCtx, time.Now().UTC(), chSlots, "expiry_borrowed")
						expiryCancel()
						<-expiryBorrowSlots
					default:
					}
				}
				if parentCtx.Err() != nil {
					return
				}
				if shouldBorrowSharedObservationOld(lane, wakeMode.Load().(string), did, err) {
					oldCtx, oldCancel := context.WithTimeout(parentCtx, 30*time.Second)
					did, err = s.processSharedObservationWithLimit(oldCtx, time.Now().UTC(), chSlots, "realtime_old")
					oldCancel()
				}
				if err != nil && parentCtx.Err() == nil {
					log.Printf("shared observation task failed: %v", err)
				}
				if !did || err != nil {
					if !sleepWithContext(parentCtx, time.Second) {
						return
					}
				}
			}
		}()
	}
	return nil
}

func sharedObservationWorkerLane(index int) string {
	if index == 1 {
		return "expiry"
	}
	return "realtime_new"
}

func parseSharedObservationAsyncWorkers(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 8, nil
	}
	workers, err := strconv.Atoi(raw)
	if err != nil || workers < 2 || workers > 8 {
		return 0, fmt.Errorf("PROXY_SENTINEL_SHARED_OBSERVATION_ASYNC_WORKERS must be an integer from 2 to 8")
	}
	return workers, nil
}

func parseSharedObservationAsyncOldWorker(raw string, workers int) (bool, error) {
	switch strings.TrimSpace(raw) {
	case "", "false":
		return false, nil
	case "true":
		if workers >= 5 {
			return true, nil
		}
		return false, fmt.Errorf("PROXY_SENTINEL_SHARED_OBSERVATION_ASYNC_OLD_WORKER requires at least 5 async workers")
	default:
		return false, fmt.Errorf("PROXY_SENTINEL_SHARED_OBSERVATION_ASYNC_OLD_WORKER must be true or false")
	}
}

func sharedObservationWorkerEnabled(index int, mode string, legacyOldWorker bool, asyncWorkers int) bool {
	return index < 2 || (mode == "async" && index < asyncWorkers) || (mode == "legacy" && legacyOldWorker && index == 2)
}

func sharedObservationWorkerLaneForMode(index int, mode string, legacyOldWorker, asyncOldWorker bool) string {
	if index == 2 && mode == "legacy" && legacyOldWorker {
		return "realtime_old"
	}
	if index == 4 && mode == "async" && asyncOldWorker {
		return "realtime_old"
	}
	return sharedObservationWorkerLane(index)
}

func shouldBorrowSharedObservationExpiry(lane string, asyncMode, did bool, err error) bool {
	return lane == "realtime_new" && asyncMode && !did && err == nil
}

func shouldBorrowSharedObservationOld(lane, mode string, did bool, err error) bool {
	return lane == "expiry" && (mode == "legacy" || mode == "shadow") && !did && err == nil
}

func sharedObservationExpiryLane(lane string) bool {
	return lane == "expiry" || lane == "expiry_borrowed"
}

func (s *Server) processSharedObservation(ctx context.Context, now time.Time) (bool, error) {
	return s.processSharedObservationWithLimit(ctx, now, nil, "realtime_new")
}

func (s *Server) processSharedObservationWithLimit(ctx context.Context, now time.Time, chSlots chan struct{}, lane string) (bool, error) {
	started := time.Now()
	var id, generation string
	var scope store.SharedObservationScope
	var revision int64
	var previous []byte
	var dependencyAt time.Time
	var newDependency bool
	token, err := newSharedObservationLeaseToken()
	if err != nil {
		return false, err
	}
	claimStarted := time.Now()
	var readDuration, identityDuration time.Duration
	scopeJSON, _ := json.Marshal(s.sharedConfig.Sources)
	claimSQL, claimArgs := sharedObservationClaimQuery(lane, scopeJSON, s.sharedConfig.FreshnessSeconds, token)
	// Only a transient, random-token lease is changed here. Losing an unflushed
	// claim on a database crash leaves the durable job pending; a replacement
	// claim has a different token, so the old worker cannot publish or ACK it.
	// No external actions occur between claim and the durable result transaction.
	claimTx, err := s.operations.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	if _, err = claimTx.ExecContext(ctx, `SET LOCAL synchronous_commit = off`); err == nil {
		err = claimTx.QueryRowContext(ctx, claimSQL, claimArgs...).Scan(&id, &scope.SensorID, &scope.CampusID, &scope.AccessDomain, &scope.IP, &revision, &previous, &dependencyAt, &newDependency, &generation)
	}
	if err == nil {
		err = claimTx.Commit()
	} else {
		_ = claimTx.Rollback()
	}
	claimDuration := time.Since(claimStarted)
	sharedObservationClaimAttempts.Add(1)
	if errors.Is(err, sql.ErrNoRows) {
		sharedObservationEmptyClaims.Add(1)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// A new event increments the revision while the worker reads external evidence.
	failure := func(cause error) (bool, error) {
		sharedObservationFailures.Add(1)
		report, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		code := "processing_failed"
		if errors.Is(cause, store.ErrSharedStreamBinding) {
			code = "shared_source_binding_mismatch"
		}
		_, e := s.operations.db.ExecContext(report, `UPDATE shared_observation_jobs SET attempts=attempts+1,last_error=$4,next_attempt_at=now()+interval '5 seconds',lease_token='',lease_until=NULL WHERE job_id=$1 AND lease_token=$2 AND revision=$3`, id, token, revision, code)
		if e != nil {
			return true, fmt.Errorf("%w; report: %v", cause, e)
		}
		return true, cause
	}
	reader := s.reader.(store.SharedObservationReader)
	var doc sharedObservationDocument
	var w sharedaccess.Window
	var item sharedaccess.BehaviorAssessment
	if sharedObservationExpiryLane(lane) && len(previous) > 0 {
		if err = json.Unmarshal(previous, &doc); err != nil {
			return failure(err)
		}
		w, item = doc.Window, doc.Assessment
		// A legacy non-matched result can still have a five-second retry due
		// when the wake mode changes to async. Do not retire its current
		// observation until the stored evidence has actually expired.
		expiresAt := w.ObservationExpiresAt(s.sharedConfig)
		if !w.LastObservedAt.IsZero() && now.Before(expiresAt) {
			_, err = s.operations.db.ExecContext(ctx, `UPDATE shared_observation_jobs SET next_attempt_at=GREATEST($5,now()+interval '1 second'),lease_token='',lease_until=NULL
 WHERE job_id=$1 AND lease_token=$2 AND revision=$3 AND completed_revision=$3 AND generation_id=$4 AND canceled_epoch='' AND NOT expired`, id, token, revision, generation, expiresAt)
			if err != nil {
				return failure(err)
			}
			return true, nil
		}
		item.Current = false
	} else {
		readStarted := time.Now()
		if chSlots != nil {
			select {
			case chSlots <- struct{}{}:
			case <-ctx.Done():
				return failure(ctx.Err())
			}
		}
		w, item, err = reader.ReadSharedObservation(ctx, scope, s.sharedConfig, now)
		readDuration = time.Since(readStarted)
		if chSlots != nil {
			<-chSlots
		}
		if err != nil {
			return failure(err)
		}
	}
	if !item.Current && len(previous) > 0 && (sharedObservationExpiryLane(lane) || !store.SharedStreamRequired()) {
		if err = json.Unmarshal(previous, &doc); err != nil {
			return failure(err)
		}
		w, item = doc.Window, doc.Assessment
		item.Current = false
	}
	if item.Current && len(previous) > 0 && w.StrongAnchor == "" && !store.SharedStreamRequired() {
		var prev sharedObservationDocument
		if json.Unmarshal(previous, &prev) == nil && prev.Window.StrongAnchor != "" {
			w.StrongAnchor = prev.Window.StrongAnchor
			w.AssociatedClients = prev.Window.AssociatedClients
			if prev.Window.DeviceLowerBound > w.DeviceLowerBound {
				w.DeviceLowerBound = prev.Window.DeviceLowerBound
			}
		}
	}
	if !s.sharedObservationStart.IsZero() {
		if w.LastObservedAt.Before(s.sharedObservationStart) {
			item.Current = false
		}
		if w.From.Before(s.sharedObservationStart) {
			w.StrongAnchor = ""
			w.DeviceLowerBound = 0
		}
		if w.Activity != nil && w.Activity.At.Before(s.sharedObservationStart) {
			w.RouterProof = nil
			w.PersistentProof = nil
		}
	}
	var identityEvidence []policy.Session
	result := sharedaccess.EvaluateObservation(w, s.sharedConfig, nil, now)
	if !item.Current && len(previous) > 0 {
		result = doc.Result
		result.State = "insufficient"
		result.Reasons = []string{"shared_evidence_expired"}
	}
	anchorSatisfied := w.StrongAnchor != "" && w.DeviceLowerBound >= s.sharedConfig.DeviceBound()
	policyEligible := item.Current && (w.HasRouterProof() || w.HasPersistentNATProof() || anchorSatisfied && w.Complete && w.CoverageVerified)
	if policyEligible {
		identityStarted := time.Now()
		mapping, mapErr := s.sharedConfig.Mapping(w)
		if mapErr == nil {
			authority, e := newIdentityAuthorityResolver(s).resolve(ctx, store.IdentityScope{Source: mapping.Source, SensorID: mapping.IdentitySensorID, CampusID: mapping.IdentityCampusID, AccessDomain: mapping.IdentityAccessDomain})
			if e != nil {
				return failure(e)
			}
			if authority.registered {
				from, to := w.From, now
				if w.HasRouterProof() || w.HasPersistentNATProof() {
					from, to = w.Activity.At, w.Activity.At
				}
				sessions, e := reader.SharedIdentitySessions(ctx, mapping, w.IP, from, to, authority.interval)
				if e != nil {
					return failure(e)
				}
				identityEvidence = sessions
			} else {
				result.Reasons = []string{"identity_source_unregistered"}
			}
		}
		identityDuration = time.Since(identityStarted)
	}
	evaluatedAt := now.Add(time.Since(started))
	if item.Current && identityEvidence != nil {
		result = sharedaccess.EvaluateObservation(w, s.sharedConfig, identityEvidence, evaluatedAt)
		for _, session := range identityEvidence {
			if session.IdentityIssue != "" {
				result.Reasons = append(result.Reasons, session.IdentityIssue)
				break
			}
		}
	}
	decision := sharedaccess.NewObservationDecision(w, result, s.sharedConfig, evaluatedAt)

	if decision.Result == "expired" {
		item.Current = false
	}
	// The assessment and any case snapshot must retain the source generation
	// that won the job lease. A later source cutover cannot relabel this proof.
	item.GenerationID = generation
	decision.IdentityEvidence = identityEvidence
	persistStarted := time.Now()
	tx, err := s.operations.db.BeginTx(ctx, nil)
	if err != nil {
		return failure(err)
	}
	defer tx.Rollback()
	// 有效命中与豁免等审计决策保持同步刷盘；紧凑模式下不写策略审计记录的未命中/过期派生状态更新改为异步提交，
	// 避免单机机械盘上高频过期/不足判定引发 WALWrite 队列阻塞。
	syncCommitSQL := `SET LOCAL synchronous_commit = on`
	if sharedObservationAsyncCommitEligible(decision.Result) {
		syncCommitSQL = `SET LOCAL synchronous_commit = off`
	}
	if _, err = tx.ExecContext(ctx, syncCommitSQL); err != nil {
		_ = tx.Rollback()
		return failure(err)
	}
	if decision.Result == "matched" {
		if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, "policy-whitelist-write"); err != nil {
			_ = tx.Rollback()
			return failure(err)
		}
		manager := s.whitelist
		if manager == nil {
			manager = newWhitelistManager(s.operations.db, "")
		}
		list, e := manager.read(ctx, tx)
		if e != nil {
			_ = tx.Rollback()
			return failure(fmt.Errorf("shared_whitelist_read_failed: %w", e))
		}
		applySharedOutcome(&decision, &item, list.Entries, identityEvidence)
		if e := decision.Exemption; e != nil {
			// Keep separately auditable outcomes when a whitelist revision changes
			// while the same packet evidence remains current.
			original := w.ID
			w.ID = policy.StableID(original, e.ID, strconv.Itoa(e.Revision))
			item.ObservationID, decision.ObservationID, result.ID = w.ID, w.ID, w.ID
			for i, id := range result.EvidenceIDs {
				if id == original {
					result.EvidenceIDs[i] = w.ID
				}
			}
			decision.Evidence, decision.Attribution = w, result
		}
	} else if item.Current && (w.HasRouterProof() || w.HasPersistentNATProof()) && len(result.Reasons) > 0 {
		item.ReviewReason = strings.Join(result.Reasons, ", ")
	}
	if item.Status == "confirmed" && decision.Result != "matched" {
		item.Status = "candidate"
	}
	var previousDoc sharedObservationDocument
	if len(previous) > 0 {
		_ = json.Unmarshal(previous, &previousDoc)
	}
	closeEpisode := previousDoc.EpisodeScopeKey != "" && sharedObservationEpisodeSessionsEnded(previousDoc.EpisodeSessions, identityEvidence, evaluatedAt)
	doc = sharedObservationDocument{Window: w, Assessment: item, Result: result,
		EpisodeScopeKey: previousDoc.EpisodeScopeKey, EpisodeSessions: previousDoc.EpisodeSessions}
	if decision.Result == "matched" {
		doc.EpisodeScopeKey = sharedObservationEpisodeScope(decision)
		doc.EpisodeSessions = sharedObservationEpisodeSessions(identityEvidence, w.To)
	} else if decision.Result == "expired" || decision.Result == "whitelist_suppressed" || closeEpisode {
		doc.EpisodeScopeKey = ""
		doc.EpisodeSessions = nil
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return failure(err)
	}
	if store.SharedStreamRequired() && !sharedObservationExpiryLane(lane) {
		if err := store.LockSharedStreamEpochs(ctx, tx, scope.SensorID, generation, w.SourceEpochs); err != nil {
			_ = tx.Rollback()
			return failure(err)
		}
	}
	observationChanged, err := store.PersistSharedObservationTx(ctx, tx, item)
	if err != nil {
		_ = tx.Rollback()
		return failure(err)
	}
	if observationChanged {
		if err = store.EnqueueSharedDeviceProfileJobsForObservations(ctx, tx, []store.SharedObservationProfileKey{
			{SensorID: item.SensorID, CampusID: item.CampusID, EndpointID: item.EndpointID, IP: item.IP, ObservedAt: item.LastSeen},
		}); err != nil {
			_ = tx.Rollback()
			return failure(err)
		}
	}
	if closeEpisode || ((decision.Result == "expired" || decision.Result == "whitelist_suppressed") && previousDoc.EpisodeScopeKey != "") {
		if err = closeSharedObservationEpisode(ctx, tx, previousDoc.EpisodeScopeKey, evaluatedAt); err != nil {
			_ = tx.Rollback()
			return failure(err)
		}
	}
	if err = persistSharedObservationDecisionWithBuffer(ctx, tx, &decision, s.trendBuckets); err != nil {
		_ = tx.Rollback()
		return failure(err)
	}
	matchedActionID, err := s.persistRecordOnlySharedStageDecisions(ctx, tx, item, decision, identityEvidence)
	if err != nil {
		_ = tx.Rollback()
		return failure(err)
	}
	if err = recordSharedFinding(ctx, tx, item, decision, matchedActionID); err != nil {
		_ = tx.Rollback()
		return failure(err)
	}
	next := decision.EvidenceExpiresAt
	var wakeMode string
	// Take the job lock only after the potentially slow evidence and audit writes.
	// A concurrent enqueue may advance the revision meanwhile; rolling this
	// transaction back then removes every stale observation and decision write.
	var currentRevision int64
	var currentToken, currentGeneration, canceledEpoch string
	if err = tx.QueryRowContext(ctx, `SELECT j.revision,j.lease_token,j.generation_id,j.canceled_epoch,m.mode
 FROM shared_observation_jobs j CROSS JOIN shared_observation_wake_mode m
 WHERE j.job_id=$1 AND m.singleton FOR UPDATE OF j`, id).Scan(&currentRevision, &currentToken, &currentGeneration, &canceledEpoch, &wakeMode); err != nil {
		_ = tx.Rollback()
		return failure(err)
	}
	if currentRevision != revision || currentToken != token || currentGeneration != generation || canceledEpoch != "" {
		sharedObservationVersionConflicts.Add(1)
		_ = tx.Rollback()
		if currentToken == token && currentGeneration == generation && canceledEpoch == "" {
			report, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err = s.operations.db.ExecContext(report, `UPDATE shared_observation_jobs SET lease_token='',lease_until=NULL,next_attempt_at=now() WHERE job_id=$1 AND lease_token=$2`, id, token); err != nil {
				return true, err
			}
		}
		return true, nil
	}
	if wakeMode != "async" && decision.Result != "matched" {
		next = evaluatedAt.Add(5 * time.Second)
	}
	if !next.After(evaluatedAt) {
		next = evaluatedAt.Add(time.Minute)
	}
	attributionState := "insufficient"
	if item.AccountID != "" || result.AccountID != "" {
		attributionState = "resolved"
	}
	newTask := sharedObservationNewDependency(lane, newDependency)
	// 任务进入 expired=true 后清空 last_document，防止已过期作业长期滞留大 JSON 引发 TOAST 10 倍膨胀。
	var persistedDocument any = raw
	if decision.Result == "expired" {
		persistedDocument = nil
	}
	_, err = tx.ExecContext(ctx, `UPDATE shared_observation_jobs SET completed_revision=$2,completed_at=clock_timestamp(),next_attempt_at=$3,last_error='',attempts=0,expired=$4,last_document=$5,last_result=$6,coverage_state=$7,attribution_state=$8,lease_token='',lease_until=NULL,last_decision_latency_ms=CASE WHEN $10 THEN GREATEST(0,round(extract(epoch FROM clock_timestamp()-$9::timestamptz)*1000)) ELSE last_decision_latency_ms END WHERE job_id=$1`, id, revision, next, decision.Result == "expired", persistedDocument, decision.Result, item.CoverageState, attributionState, dependencyAt, newTask)
	if err != nil {
		_ = tx.Rollback()
		return failure(err)
	}
	commitStarted := time.Now()
	if err = tx.Commit(); err != nil {
		sharedObservationFailures.Add(1)
		return true, err
	}
	if item.Current && item.EndpointID != "" {
		store.TouchSharedEndpointEntity(ctx, s.operations.db, item.EndpointID, item.LastSeen)
	}
	if s.trendBuckets != nil {
		s.trendBuckets.add(&decision)
	}
	if wakeMode == "async" {
		latency := time.Since(dependencyAt)
		if latency < 0 {
			latency = 0
		}
		if newTask {
			sharedDecisionLatencies.record(time.Now(), latency)
		}
		activityAt, expiryReason := sharedObservationExpiryTiming(decision, s.sharedConfig.Freshness(), dependencyAt, newTask)
		activityTime := ""
		if !activityAt.IsZero() {
			activityTime = activityAt.UTC().Format(time.RFC3339Nano)
		}
		log.Printf("shared_observation_decision job_id=%s revision=%d lane=%s result=%s new_dependency=%t dependency_at=%s evidence_activity_at=%s processing_started_at=%s evaluated_at=%s expiry_reason=%s latency_ms=%d claim_ms=%d read_ms=%d identity_ms=%d persist_ms=%d persist_before_commit_ms=%d commit_ms=%d", id, revision, lane, decision.Result, newTask, dependencyAt.UTC().Format(time.RFC3339Nano), activityTime, now.UTC().Format(time.RFC3339Nano), decision.EvaluatedAt.UTC().Format(time.RFC3339Nano), expiryReason, latency.Milliseconds(), claimDuration.Milliseconds(), readDuration.Milliseconds(), identityDuration.Milliseconds(), time.Since(persistStarted).Milliseconds(), commitStarted.Sub(persistStarted).Milliseconds(), time.Since(commitStarted).Milliseconds())
	}
	return true, nil
}

// Use the deadline selected by the decision itself. Router activity and the
// latest observation in the surrounding window can have different times.
func sharedObservationExpiryTiming(d sharedaccess.ObservationDecision, freshness time.Duration, dependencyAt time.Time, newDependency bool) (time.Time, string) {
	activity := d.EvidenceExpiresAt.Add(-freshness)
	if d.Result != "expired" {
		return activity, ""
	}
	if !newDependency {
		return activity, "scheduled_recheck"
	}
	if activity.IsZero() || d.Evidence.LastObservedAt.IsZero() {
		return time.Time{}, "missing_activity"
	}
	if dependencyAt.Before(d.EvidenceExpiresAt) {
		return activity, "expired_after_enqueue"
	}
	return activity, "expired_at_enqueue"
}

func sharedObservationClaimOrder(lane string) (string, string) {
	switch lane {
	case "realtime_old":
		// next_attempt_at is already an eligibility bound. A new observation can
		// advance it to now for an overdue job; sorting on it would repeatedly
		// push a hot, never-completed job behind the whole older queue.
		return "realtime_old", "dirty_since,job_id"
	case "expiry", "expiry_borrowed":
		return "expiry", "next_attempt_at,dirty_since,job_id"
	default:
		// 优先消费仍在新鲜度窗口内（预留 10 秒读取与提交余量）的实时任务，按最早新鲜依赖优先，
		// 避免积压越过 freshness_seconds 后持续消费已过期任务导致新鲜任务队头饥饿。
		return "realtime", "CASE WHEN last_dependency_at>=now()-(GREATEST(10,$2::integer-10)*interval '1 second') THEN 0 ELSE 1 END,last_dependency_at,job_id"
	}
}

func sharedObservationClaimPredicate(lane string) string {
	if lane == "realtime_old" {
		// Keep this condition outside an OR so the pending-visibility partial
		// index can serve dirty_since ordering without sorting the whole queue.
		return "$3='realtime_old' AND j.revision>j.completed_revision"
	}
	return `($4='realtime' AND (j.revision>j.completed_revision OR (m.mode<>'async' AND j.last_event_at+($2::integer*interval '1 second')>now())))
   OR ($4='expiry' AND j.revision=j.completed_revision AND (m.mode='async' OR j.last_event_at+($2::integer*interval '1 second')<=now()))`
}

func sharedObservationClaimQuery(lane string, scopeJSON []byte, freshness int, token string) (string, []any) {
	group, order := sharedObservationClaimOrder(lane)
	predicate := sharedObservationClaimPredicate(lane)
	leaseToken := "$3"
	args := []any{scopeJSON, freshness, token, group}
	if lane == "realtime_old" {
		// This lane has no freshness condition. Bind exactly the three parameters
		// that PostgreSQL sees; pgx rejects a gap or an unused fourth argument.
		leaseToken = "$2"
		args = []any{scopeJSON, token, group}
	}
	query := fmt.Sprintf(`WITH candidate AS (
 SELECT j.job_id FROM shared_observation_jobs j CROSS JOIN shared_observation_wake_mode m WHERE m.singleton
 AND NOT j.expired AND j.canceled_epoch='' AND j.next_attempt_at<=now()
 AND j.generation_id=COALESCE((SELECT min(cancel_id) FROM stream_shared_source_cutovers c WHERE c.sensor_id=j.sensor_id AND c.state='active'),'')
 AND (j.lease_token='' OR j.lease_until<now())
 AND (%s)
 AND (j.sensor_id,j.campus_id,j.access_domain) IN (SELECT sensor_id,campus_id,access_domain FROM jsonb_to_recordset($1::jsonb) r(sensor_id text,campus_id text,access_domain text))
 -- The mode row is shared by all claimers. Locking it here makes the other
 -- seven workers skip the entire candidate even while jobs are pending.
 ORDER BY %s LIMIT 1 FOR UPDATE OF j SKIP LOCKED)
 UPDATE shared_observation_jobs j SET lease_token=%s,lease_until=now()+interval '45 seconds'
 FROM candidate WHERE j.job_id=candidate.job_id
 RETURNING j.job_id,j.sensor_id,j.campus_id,j.access_domain,host(j.ip),j.revision,j.last_document,j.last_dependency_at,j.dirty_since<=j.last_dependency_at,j.generation_id`, predicate, order, leaseToken)
	return query, args
}

func sharedObservationNewDependency(lane string, marked bool) bool {
	return !sharedObservationExpiryLane(lane) && marked
}

// compactPolicyDecisionsEnabled 控制是否跳过将高频未命中（insufficient/expired）大文档写入 policy_decision_records，
// 开启后仅落库有效命中/豁免等业务决策，同时所有判定计数仍精确累加到 shared_decision_trend_buckets 供趋势报表使用。
func compactPolicyDecisionsEnabled() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("PROXY_SENTINEL_COMPACT_POLICY_DECISIONS")), "true")
}

// sharedObservationAsyncCommitEligible 判断当前判定结果是否允许使用事务内异步提交：
// 仅在紧凑模式且结果为不落审计表的 insufficient/expired 时放开，命中/豁免始终保持同步落盘。
func sharedObservationAsyncCommitEligible(result string) bool {
	return compactPolicyDecisionsEnabled() && (result == "insufficient" || result == "expired")
}

func recordSharedDecisionTrendBucket(ctx context.Context, tx *sql.Tx, d *sharedaccess.ObservationDecision) error {
	var matched, insufficient, expired int64
	switch d.Result {
	case "matched":
		matched = 1
	case "insufficient":
		insufficient = 1
	case "expired":
		expired = 1
	default:
		return nil
	}
	bucketStart := d.EvaluatedAt.UTC().Truncate(5 * time.Minute)
	_, err := tx.ExecContext(ctx, `INSERT INTO shared_decision_trend_buckets(bucket_start,matched_count,insufficient_count,expired_count,updated_at)
 VALUES($1,$2,$3,$4,now())
 ON CONFLICT(bucket_start) DO UPDATE SET
  matched_count=shared_decision_trend_buckets.matched_count+EXCLUDED.matched_count,
  insufficient_count=shared_decision_trend_buckets.insufficient_count+EXCLUDED.insufficient_count,
  expired_count=shared_decision_trend_buckets.expired_count+EXCLUDED.expired_count,
  updated_at=now()`, bucketStart, matched, insufficient, expired)
	return err
}

type sharedDecisionTrendDelta struct {
	matched      int64
	insufficient int64
	expired      int64
}

// sharedDecisionTrendBuffer 聚合高并发 worker 产生的 5 分钟趋势桶增量，
// 由单一后台协程按秒批量 UPSERT，消除多事务同时竞争同一桶行的 PG transactionid 行锁风暴。
type sharedDecisionTrendBuffer struct {
	db     *sql.DB
	mu     sync.Mutex
	buckets map[time.Time]sharedDecisionTrendDelta
	notify chan struct{}
	stop   chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
}

func newSharedDecisionTrendBuffer(db *sql.DB) *sharedDecisionTrendBuffer {
	return &sharedDecisionTrendBuffer{
		db:      db,
		buckets: make(map[time.Time]sharedDecisionTrendDelta),
		notify:  make(chan struct{}, 1),
		stop:    make(chan struct{}),
	}
}

func (b *sharedDecisionTrendBuffer) close() {
	if b == nil {
		return
	}
	b.once.Do(func() {
		close(b.stop)
	})
	b.wg.Wait()
	flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = b.flush(flushCtx)
	cancel()
}

func (b *sharedDecisionTrendBuffer) add(d *sharedaccess.ObservationDecision) {
	if b == nil || d == nil {
		return
	}
	var delta sharedDecisionTrendDelta
	switch d.Result {
	case "matched":
		delta.matched = 1
	case "insufficient":
		delta.insufficient = 1
	case "expired":
		delta.expired = 1
	default:
		return
	}
	bucketStart := d.EvaluatedAt.UTC().Truncate(5 * time.Minute)
	b.mu.Lock()
	cur := b.buckets[bucketStart]
	cur.matched += delta.matched
	cur.insufficient += delta.insufficient
	cur.expired += delta.expired
	b.buckets[bucketStart] = cur
	total := cur.matched + cur.insufficient + cur.expired
	b.mu.Unlock()
	if total >= 1000 {
		select {
		case b.notify <- struct{}{}:
		default:
		}
	}
}

func (b *sharedDecisionTrendBuffer) flush(ctx context.Context) error {
	if b == nil || b.db == nil {
		return nil
	}
	b.mu.Lock()
	if len(b.buckets) == 0 {
		b.mu.Unlock()
		return nil
	}
	snapshot := b.buckets
	b.buckets = make(map[time.Time]sharedDecisionTrendDelta)
	b.mu.Unlock()

	type row struct {
		BucketStart  time.Time `json:"bucket_start"`
		Matched      int64     `json:"matched_count"`
		Insufficient int64     `json:"insufficient_count"`
		Expired      int64     `json:"expired_count"`
	}
	rows := make([]row, 0, len(snapshot))
	for ts, d := range snapshot {
		rows = append(rows, row{BucketStart: ts, Matched: d.matched, Insufficient: d.insufficient, Expired: d.expired})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].BucketStart.Before(rows[j].BucketStart) })
	payload, err := json.Marshal(rows)
	if err != nil {
		b.requeue(snapshot)
		return err
	}
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		b.requeue(snapshot)
		return err
	}
	defer tx.Rollback()
	// 5 分钟趋势桶属于展示层派生统计，关闭本事务同步刷盘以消除单行热桶的 WALWrite 阻塞。
	if _, err = tx.ExecContext(ctx, `SET LOCAL synchronous_commit = off`); err != nil {
		b.requeue(snapshot)
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO shared_decision_trend_buckets(bucket_start,matched_count,insufficient_count,expired_count,updated_at)
 SELECT bucket_start,matched_count,insufficient_count,expired_count,now()
 FROM jsonb_to_recordset($1::jsonb) r(bucket_start timestamptz,matched_count bigint,insufficient_count bigint,expired_count bigint)
 ORDER BY bucket_start
 ON CONFLICT(bucket_start) DO UPDATE SET
  matched_count=shared_decision_trend_buckets.matched_count+EXCLUDED.matched_count,
  insufficient_count=shared_decision_trend_buckets.insufficient_count+EXCLUDED.insufficient_count,
  expired_count=shared_decision_trend_buckets.expired_count+EXCLUDED.expired_count,
  updated_at=now()`, payload)
	if err != nil {
		b.requeue(snapshot)
		return err
	}
	if err = tx.Commit(); err != nil {
		b.requeue(snapshot)
		return err
	}
	return nil
}

func (b *sharedDecisionTrendBuffer) requeue(snapshot map[time.Time]sharedDecisionTrendDelta) {
	b.mu.Lock()
	for ts, d := range snapshot {
		cur := b.buckets[ts]
		cur.matched += d.matched
		cur.insufficient += d.insufficient
		cur.expired += d.expired
		b.buckets[ts] = cur
	}
	b.mu.Unlock()
}

func (b *sharedDecisionTrendBuffer) run(ctx context.Context) {
	// 趋势图按 5 分钟分桶且前端每 15–30 秒刷新，5 秒合批一次可将单行热桶写入频次降低 5 倍。
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = b.flush(flushCtx)
			cancel()
			return
		case <-b.stop:
			flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = b.flush(flushCtx)
			cancel()
			return
		case <-ticker.C:
		case <-b.notify:
		}
		flushCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := b.flush(flushCtx); err != nil && ctx.Err() == nil {
			log.Printf("shared decision trend bucket flush failed: %v", err)
		}
		cancel()
	}
}

func persistSharedObservationDecision(ctx context.Context, tx *sql.Tx, d *sharedaccess.ObservationDecision) error {
	return persistSharedObservationDecisionWithBuffer(ctx, tx, d, nil)
}

func persistSharedObservationDecisionWithBuffer(ctx context.Context, tx *sql.Tx, d *sharedaccess.ObservationDecision, trendBuf *sharedDecisionTrendBuffer) error {
	if _, err := ensureSharedObservationEpisode(ctx, tx, d); err != nil {
		return err
	}
	if trendBuf == nil {
		if err := recordSharedDecisionTrendBucket(ctx, tx, d); err != nil {
			return err
		}
	}
	if d.Result == "expired" {
		if _, err := tx.ExecContext(ctx, `UPDATE shared_observation_executions e SET state='expired',document=jsonb_set(e.document,'{state}','"expired"')
 WHERE e.evidence_version=$1 AND e.state<>'expired' AND NOT EXISTS
 (SELECT 1 FROM shared_observation_episode_index i WHERE i.execution_id=e.execution_id)`, d.EvidenceVersion); err != nil {
			return err
		}
	}
	// 共享识别与趋势统计独立产出，不再硬编码写入 builtin:shared-access-observe 的策略判定或处置流水；
	// 策略命中、仅记录处置与上报流水统一由用户实际启用的防代理策略触发。
	return nil
}

type recordOnlyStageDecisionDoc struct {
	sharedaccess.ObservationDecision
	DeferObservationDays    int                     `json:"defer_observation_days"`
	ObservedDays            []string                `json:"observed_days,omitempty"`
	ObservedDayCount        int                     `json:"observed_day_count"`
	RequiredObservationDays int                     `json:"required_observation_days"`
	DeferSatisfied          bool                    `json:"defer_satisfied"`
	ExecutionWindow         *policy.ExecutionWindow `json:"execution_window,omitempty"`
	ExecutionWindowLabel    string                  `json:"execution_window_label,omitempty"`
	InExecutionWindow       bool                    `json:"in_execution_window"`
	EstimatedExecuteAt      *time.Time              `json:"estimated_execute_at,omitempty"`
	RecordStatus            string                  `json:"record_status"`
}

func resolveSharedObservedDays(ctx context.Context, tx *sql.Tx, p policy.Definition, accountID string, evalAt time.Time) ([]string, time.Time, error) {
	if p.DeferObservationDays <= 0 {
		return []string{policy.LocalDateKey(evalAt)}, evalAt, nil
	}
	retentionDays := p.DeferObservationDays + 4
	lookback := evalAt.AddDate(0, 0, -retentionDays)
	rows, err := tx.QueryContext(ctx, `SELECT to_char(evaluated_at AT TIME ZONE 'Asia/Shanghai', 'YYYY-MM-DD'), min(evaluated_at)
 FROM policy_decision_records
 WHERE account_id=$1 AND policy_id=$2 AND trigger_type='shared_access' AND result='matched' AND evaluated_at>=$3
 GROUP BY 1 ORDER BY 1`, accountID, p.ID, lookback)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	var days []string
	var firstAt time.Time
	for rows.Next() {
		var dayKey string
		var earliest time.Time
		if err = rows.Scan(&dayKey, &earliest); err != nil {
			return nil, time.Time{}, err
		}
		days = append(days, dayKey)
		if firstAt.IsZero() || earliest.Before(firstAt) {
			firstAt = earliest
		}
	}
	if err = rows.Err(); err != nil {
		return nil, time.Time{}, err
	}
	days, firstAt = policy.RecordObservedDay(days, firstAt, evalAt, retentionDays)
	return days, firstAt, nil
}

func (s *Server) persistRecordOnlySharedStageDecisions(ctx context.Context, tx *sql.Tx, item sharedaccess.BehaviorAssessment, d sharedaccess.ObservationDecision, sessions []policy.Session) (string, error) {
	if s == nil || s.operations == nil || d.Result != "matched" || !violationObservationOnly() || d.AccountID == "" {
		return "", nil
	}
	s.operations.mu.Lock()
	defs := make([]policy.Definition, 0)
	for _, p := range s.operations.doc.Policies {
		if p.ID == sharedaccess.ObservationPolicyID || !p.Enabled || p.Trigger != "shared_access" || !p.RecordOnly {
			continue
		}
		defs = append(defs, p)
	}
	s.operations.mu.Unlock()
	if len(defs) == 0 {
		return "", nil
	}
	evalSessions := sessions
	if len(evalSessions) == 0 {
		started := item.FirstSeen
		if started.IsZero() {
			started = d.EvaluatedAt
		}
		evalSessions = []policy.Session{{
			AccountID:        d.AccountID,
			IP:               d.IP,
			CampusID:         d.CampusID,
			Source:           "shared_observation",
			StartedAt:        started,
			ConfirmedAt:      d.EvaluatedAt,
			HeartbeatSeconds: 300,
		}}
	}
	selected, _ := policy.Select(defs, d.AccountID, evalSessions, d.EvaluatedAt)
	if len(selected) == 0 {
		return "", nil
	}
	startAt := item.FirstSeen
	if startAt.IsZero() {
		startAt = item.WindowStart
	}
	if startAt.IsZero() {
		startAt = d.Evidence.From
	}
	endAt := item.LastSeen
	if endAt.IsZero() {
		endAt = d.EvaluatedAt
	}
	if startAt.IsZero() {
		startAt = endAt
	}
	sustained := endAt.Sub(startAt)
	if sustained < 0 {
		sustained = 0
	}
	lastActionID := ""
	for _, p := range selected {
		if p.SustainSeconds > 0 && sustained < time.Duration(p.SustainSeconds)*time.Second {
			continue
		}
		observedDays, firstObservedAt, err := resolveSharedObservedDays(ctx, tx, p, d.AccountID, d.EvaluatedAt)
		if err != nil {
			return "", err
		}
		stages := p.Stages
		if len(stages) == 0 {
			stages = []policy.Stage{{Action: "record"}}
		}
		policyReported := false
		for idx, st := range stages {
			after := time.Duration(max(0, st.AfterSeconds)) * time.Second
			if sustained < after {
				continue
			}
			stageAt := startAt.Add(after)
			if stageAt.After(d.EvaluatedAt) {
				stageAt = d.EvaluatedAt
			}
			deferStatus := policy.EvaluateDeferWindow(p, observedDays, firstObservedAt, stageAt)
			if deferStatus.EstimatedExecuteAt == nil {
				est := stageAt
				deferStatus.EstimatedExecuteAt = &est
			}
			deferStatus.RecordStatus = "仅记录、未执行"
			stageDecisionID := policy.StableID("shared-stage", p.ID, strconv.Itoa(p.Revision), d.ExecutionID, strconv.Itoa(idx), st.Action)
			stageDecision := d
			stageDecision.DecisionID = stageDecisionID
			stageDecision.PolicyID = p.ID
			stageDecision.PolicyRevision = p.Revision
			stageDecision.Mode = p.Mode
			stageDecision.PlannedAction = st.Action
			stageDecision.DeliveryStatus = "record_only"
			stageDecision.EvaluatedAt = stageAt
			raw, err := json.Marshal(recordOnlyStageDecisionDoc{
				ObservationDecision:     stageDecision,
				DeferObservationDays:    deferStatus.DeferObservationDays,
				ObservedDays:            deferStatus.ObservedDays,
				ObservedDayCount:        deferStatus.ObservedDayCount,
				RequiredObservationDays: deferStatus.RequiredObservationDays,
				DeferSatisfied:          deferStatus.DeferSatisfied,
				ExecutionWindow:         deferStatus.ExecutionWindow,
				ExecutionWindowLabel:    deferStatus.ExecutionWindowLabel,
				InExecutionWindow:       deferStatus.InExecutionWindow,
				EstimatedExecuteAt:      deferStatus.EstimatedExecuteAt,
				RecordStatus:            deferStatus.RecordStatus,
			})
			if err != nil {
				return "", err
			}
			inserted, err := tx.ExecContext(ctx, `INSERT INTO policy_decision_records(decision_id,execution_id,policy_id,policy_revision,account_id,known,violated,evaluated_at,document,trigger_type,subject_ip,result,observation_id,evidence_version)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'shared_access',$10::inet,$11,$12,$13) ON CONFLICT(decision_id) DO NOTHING`,
				stageDecision.DecisionID, stageDecision.ExecutionID, stageDecision.PolicyID, stageDecision.PolicyRevision,
				stageDecision.AccountID, stageDecision.Known, stageDecision.Violated, stageDecision.EvaluatedAt,
				raw, stageDecision.IP, stageDecision.Result, stageDecision.ObservationID, stageDecision.EvidenceVersion)
			if err != nil {
				return "", err
			}
			actionID := "shared-stage-record:" + stageDecisionID
			lastActionID = actionID
			n, err := inserted.RowsAffected()
			if err != nil || n == 0 {
				continue
			}
			// Always persist as terminal recorded/record_only so delivery workers never claim or send it.
			actionAt := stageAt.Add(2 * time.Second)
			if actionAt.After(d.EvaluatedAt) {
				actionAt = d.EvaluatedAt
			}
			paramsJSON, err := json.Marshal(map[string]any{
				"execution_id":              stageDecision.ExecutionID,
				"episode_id":                stageDecision.ExecutionID,
				"policy_id":                 stageDecision.PolicyID,
				"decision_id":               stageDecision.DecisionID,
				"policy_revision":           stageDecision.PolicyRevision,
				"evidence_version":          stageDecision.EvidenceVersion,
				"observation_id":            stageDecision.ObservationID,
				"stage_index":               idx,
				"after_seconds":             st.AfterSeconds,
				"rate_kbps":                 st.RateKbps,
				"duration_seconds":          st.DurationSeconds,
				"template":                  st.Template,
				"sync_notify":               st.SyncNotify,
				"defer_observation_days":    deferStatus.DeferObservationDays,
				"observed_days":             deferStatus.ObservedDays,
				"observed_day_count":        deferStatus.ObservedDayCount,
				"required_observation_days": deferStatus.RequiredObservationDays,
				"defer_satisfied":           deferStatus.DeferSatisfied,
				"execution_window":          deferStatus.ExecutionWindow,
				"execution_window_label":    deferStatus.ExecutionWindowLabel,
				"in_execution_window":       deferStatus.InExecutionWindow,
				"estimated_execute_at":      deferStatus.EstimatedExecuteAt,
				"record_status":             deferStatus.RecordStatus,
			})
			if err != nil {
				return "", err
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO enforcement_actions(action_id,idempotency_key,action_type,subject_type,subject_id,account_id,ip,campus_id,status,mode,evidence_ids,ruleset_version,policy_parameters,created_by,created_at)
 VALUES($1,$1,$2,'account',$3,$3,$4::inet,NULLIF($5,''),'recorded','record_only',jsonb_build_array($6::text),$7,$8::jsonb,'shared_observation_policy',$9) ON CONFLICT(idempotency_key) DO NOTHING`,
				actionID, st.Action, stageDecision.AccountID, stageDecision.IP, stageDecision.CampusID,
				stageDecision.ObservationID, stageDecision.EvidenceVersion, string(paramsJSON), actionAt); err != nil {
				return "", err
			}
			if !policyReported {
				policyReported = true
				if _, err = tx.ExecContext(ctx, `INSERT INTO behavior_report_outbox(report_id,idempotency_key,channel_id,event_type,subject_type,subject_id,account_id,ip,occurred_at,payload,status)
		SELECT 'shared-match:'||$1||':'||channel_id,'shared-match:'||$1||':'||channel_id,channel_id,'proxy_behavior','account',$2,$2,$3,$4,
		jsonb_build_object('policy_decision_id',$1::text,'episode_id',$11::text,'policy_id',$5::text,'policy_revision',$6::bigint,'observation_id',$7::text,
		'evidence_version',$8::text,'campus_id',$9::text,'access_domain',$10::text,'execution_mode','record_only','external_request_sent',false),
		'recorded' FROM behavior_report_channels WHERE enabled=true
		ON CONFLICT(idempotency_key) DO NOTHING`, stageDecision.DecisionID, stageDecision.AccountID, stageDecision.IP, stageDecision.EvaluatedAt, stageDecision.PolicyID, stageDecision.PolicyRevision, stageDecision.ObservationID, stageDecision.EvidenceVersion, stageDecision.CampusID, stageDecision.AccessDomain, stageDecision.ExecutionID); err != nil {
					return "", err
				}
			}
			// 若阶梯动作勾选了“同时发送消息提醒”，在仅记录模式下同步生成一条终态 recorded/record_only 的提醒动作记录。
			if st.SyncNotify && st.Action != "notify" {
				syncNotifyActionID := actionID + ":sync-notify"
				syncParamsJSON, err := json.Marshal(map[string]any{
					"execution_id":              stageDecision.ExecutionID,
					"episode_id":                stageDecision.ExecutionID,
					"policy_id":                 stageDecision.PolicyID,
					"decision_id":               stageDecision.DecisionID,
					"policy_revision":           stageDecision.PolicyRevision,
					"evidence_version":          stageDecision.EvidenceVersion,
					"observation_id":            stageDecision.ObservationID,
					"stage_index":               idx,
					"after_seconds":             st.AfterSeconds,
					"template":                  st.Template,
					"sync_notify":               true,
					"parent_action_id":          actionID,
					"triggered_by_type":         st.Action,
					"defer_observation_days":    deferStatus.DeferObservationDays,
					"observed_days":             deferStatus.ObservedDays,
					"observed_day_count":        deferStatus.ObservedDayCount,
					"required_observation_days": deferStatus.RequiredObservationDays,
					"defer_satisfied":           deferStatus.DeferSatisfied,
					"execution_window":          deferStatus.ExecutionWindow,
					"execution_window_label":    deferStatus.ExecutionWindowLabel,
					"in_execution_window":       deferStatus.InExecutionWindow,
					"estimated_execute_at":      deferStatus.EstimatedExecuteAt,
					"record_status":             deferStatus.RecordStatus,
				})
				if err != nil {
					return "", err
				}
				if _, err = tx.ExecContext(ctx, `INSERT INTO enforcement_actions(action_id,idempotency_key,action_type,subject_type,subject_id,account_id,ip,campus_id,status,mode,evidence_ids,ruleset_version,policy_parameters,created_by,created_at)
 VALUES($1,$1,'notify','account',$2,$2,$3::inet,NULLIF($4,''),'recorded','record_only',jsonb_build_array($5::text),$6,$7::jsonb,'shared_observation_policy',$8) ON CONFLICT(idempotency_key) DO NOTHING`,
					syncNotifyActionID, stageDecision.AccountID, stageDecision.IP, stageDecision.CampusID,
					stageDecision.ObservationID, stageDecision.EvidenceVersion, string(syncParamsJSON), actionAt); err != nil {
					return "", err
				}
			}
		}
	}
	return lastActionID, nil
}

func applySharedOutcome(decision *sharedaccess.ObservationDecision, item *sharedaccess.BehaviorAssessment, entries []policy.WhitelistEntry, sessions []policy.Session) {
	at := decision.Evidence.To
	basis := decision.Attribution.ConfirmationBasis
	if basis == sharedaccess.AuthenticatedRouter || sharedaccess.IsPersistentNATBasis(basis) {
		at = decision.Evidence.Activity.At
	} else {
		basis = "ieee1905_association"
	}
	item.AccountID = decision.AccountID
	item.SessionGeneration = decision.SessionGeneration
	var match *policy.WhitelistEntry
	for _, t := range []time.Time{at, decision.EvaluatedAt} {
		match = policy.MatchAccountWhitelist(entries, decision.AccountID, sessions, t)
		if match != nil {
			break
		}
	}
	if match != nil {
		decision.Result = "whitelist_suppressed"
		decision.ExecutionID = ""
		decision.Known, decision.Violated = true, false
		decision.Exemption = match
		decision.Reasons = []string{"whitelist_suppressed"}
		decision.DecisionID = policy.StableID(decision.DecisionID, match.ID, strconv.Itoa(match.Revision))
		item.Status = "candidate"
		item.Exemption = match
		item.ReviewReason = "白名单豁免"
	} else {
		item.Status = "confirmed"
		item.Confidence = int(decision.Attribution.Confidence * 100)
		item.StrongAnchor = basis
		item.ReviewReason = ""
		switch basis {
		case sharedaccess.AuthenticatedRouter:
			item.Reasons = []string{"认证出口的镜像活动与明确路由器角色证据一致"}
		case sharedaccess.PersistentRouterOUINAT:
			item.Reasons = []string{"纯路由厂商出口在同一认证会话下跨时段持续共现多终端协议特征"}
		case sharedaccess.PersistentCrossTTLNAT:
			item.Reasons = []string{"同一认证会话下跨多日持续共现双初始 TTL 簇与多 TLS 协议特征"}
		default:
			item.Reasons = []string{"认证出口关联多个不同终端"}
		}
	}
	item.ConfirmationBasis = basis
	item.DecisionID = decision.DecisionID
}
