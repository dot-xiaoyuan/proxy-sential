package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"proxy-sentinel/internal/discovery"
	"proxy-sentinel/internal/eventbus"
	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/store"
	"proxy-sentinel/internal/streamlog"
)

type passiveStreamOptions struct {
	Interface  string
	Spool      string
	JournalDir string
	ScopeFile  string
	Node       string
	Site       string
	Domain     string
	AllowCIDRs string
	Collection discovery.CollectionConfig
	DrainOnly  bool
	Buffer     passiveBufferConfig
}

func passiveStreamProcessor(journal streamlog.ProcessorJournal, writer streamlog.Writer) streamlog.Processor {
	// Start each RPC budget after local decode and durable attempt fsync. A
	// shared-disk stall must not strand an unsent request as an ambiguous write.
	// The projection transaction also holds per-device advisory locks and loads
	// prior fact versions; on a slow disk it can exceed the default 30s budget,
	// and every timeout forces a full retry. Allow the site to widen only this
	// budget without rebuilding the worker.
	sinkTimeout := 30 * time.Second
	if raw := os.Getenv("PROXY_SENTINEL_PASSIVE_SINK_TIMEOUT"); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed >= 10*time.Second && parsed <= 5*time.Minute {
			sinkTimeout = parsed
		} else {
			log.Printf("invalid PROXY_SENTINEL_PASSIVE_SINK_TIMEOUT %q; using %s", raw, sinkTimeout)
		}
	}
	return streamlog.Processor{Journal: journal, Writer: writer, SinkTimeout: sinkTimeout, ProjectionRetryTimeout: 120 * time.Second, FinalizeTimeout: 30 * time.Second}
}

// Capture and projection consume the same runtime-only switch. Recovery with
// the switch off still dual-writes any unfinished stream2 segment for r35.
func newPassiveStreamLaneWriter(db *sql.DB, ch *store.ClickHouseStore, config discovery.CollectionConfig) (discovery.StreamDiscoveryProjector, store.StreamLaneWriter) {
	projector := discovery.StreamDiscoveryProjector{DB: db, CompactOnly: config.CompactPassiveEventKeys, SegmentArchiveReceipts: config.SegmentArchiveReceipts, ReceiptManifestShadow: config.ReceiptManifestShadow, ReceiptManifestWrites: config.ReceiptManifestWrites}
	return projector, store.StreamLaneWriter{ClickHouse: ch, Projector: projector, RiskQueue: projector}
}

func verifyCompactPassiveEventKeySchema(ctx context.Context, db *sql.DB, config discovery.CollectionConfig) error {
	if config.PassiveSegmentMaxEvents == streamlog.MaxPassiveSegmentEvents && !config.ReceiptManifestWrites && !config.Stream3PassiveEventKeys {
		return errors.New("2000-event segments require manifest receipts")
	}
	if config.Stream3PassiveEventKeys {
		var ready bool
		if err := db.QueryRowContext(ctx, `SELECT
 to_regprocedure('sentinel_stream3_locator(text,text)') IS NOT NULL
 AND to_regprocedure('sentinel_stream_source_segment_id(text,text,text,text,bigint,bigint,bigint)') IS NOT NULL
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('stream_projection_segments')
  AND attname='passive_key_scheme' AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('stream_projection_segments')
  AND attname='source_generation' AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('stream_projection_segments')
  AND conname='stream_projection_passive_key_scheme')
 AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('stream_projection_segments')
  AND conname='stream_projection_source_generation_nonnegative')
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('stream_discovery_segment_receipt_manifests')
  AND attname='key_scheme' AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('stream_discovery_segment_receipt_manifests')
  AND attname='scope_id' AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('stream_discovery_segment_receipt_manifests')
  AND attname='content_hashes' AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('stream_discovery_segment_receipt_manifests')
  AND attname='recognition_summary' AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('stream_discovery_segment_receipt_manifests')
  AND conname='stream_discovery_manifest_key_scheme')
 AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('stream_projection_segments')
  AND conname='stream_projection_archive_receipt_mode' AND pg_get_constraintdef(oid) LIKE '%manifest%')
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass('stream_projection_segments')
  AND tgname='protect_stream3_segment_metadata' AND tgenabled IN ('O','A'))
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass('stream_discovery_segment_receipt_manifests')
  AND tgname='protect_stream3_manifest_metadata' AND tgenabled IN ('O','A'))
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass('stream_projection_segments')
  AND tgname='protect_stream3_segment_truncate' AND tgenabled IN ('O','A'))
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass('stream_discovery_segment_receipt_manifests')
  AND tgname='protect_stream3_manifest_truncate' AND tgenabled IN ('O','A'))`).Scan(&ready); err != nil {
			return fmt.Errorf("stream3 segment-key schema preflight: %w", err)
		}
		if !ready {
			return errors.New("stream3 segment-key schema PG225 is not installed")
		}
		if config.PassiveSegmentMaxEvents == streamlog.MaxPassiveSegmentEvents {
			if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint
 WHERE conrelid=to_regclass('stream_discovery_segment_receipt_manifests')
  AND conname='stream_discovery_segment_receipt_manifests_results_check'
  AND pg_get_constraintdef(oid) LIKE '%2000%')`).Scan(&ready); err != nil {
				return fmt.Errorf("stream3 2000-event manifest bounds preflight: %w", err)
			}
			if !ready {
				return errors.New("stream3 2000-event manifest bounds are not installed")
			}
		}
	}
	if !config.CompactPassiveEventKeys {
		return nil
	}
	var ready bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('stream_discovery_event_keys_compact') IS NOT NULL
 AND to_regprocedure('sentinel_stream_discovery_key_hash(text,text,text)') IS NOT NULL`).Scan(&ready); err != nil {
		return fmt.Errorf("compact event-key schema preflight: %w", err)
	}
	if !ready {
		return errors.New("compact event-key schema is not installed")
	}
	if config.ReceiptManifestShadow || config.ReceiptManifestWrites {
		if err := db.QueryRowContext(ctx, `SELECT to_regclass('stream_discovery_segment_receipt_manifests') IS NOT NULL
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('stream_discovery_event_keys_compact')
  AND attname='receipt_segment_id' AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('stream_discovery_event_keys_compact')
  AND attname='receipt_ordinal' AND NOT attisdropped)`).Scan(&ready); err != nil {
			return fmt.Errorf("receipt manifest shadow schema preflight: %w", err)
		}
		if !ready {
			return errors.New("receipt manifest shadow schema is not installed")
		}
	}
	if config.ReceiptManifestWrites {
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute
 WHERE attrelid=to_regclass('stream_discovery_segment_receipt_manifests')
  AND attname='recognition_summary' AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_constraint
 WHERE conrelid=to_regclass('stream_projection_segments')
  AND conname='stream_projection_archive_receipt_mode'
  AND pg_get_constraintdef(oid) LIKE '%manifest%')`).Scan(&ready); err != nil {
			return fmt.Errorf("manifest receipt write schema preflight: %w", err)
		}
		if !ready {
			return errors.New("manifest receipt write schema is not installed")
		}
	}
	if config.PassiveSegmentMaxEvents == streamlog.MaxPassiveSegmentEvents {
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint
 WHERE conrelid=to_regclass('stream_discovery_event_keys_compact')
  AND conname='stream_discovery_compact_receipt_locator'
  AND pg_get_constraintdef(oid) LIKE '%1999%')
 AND EXISTS(SELECT 1 FROM pg_constraint
 WHERE conrelid=to_regclass('stream_discovery_segment_receipt_manifests')
  AND conname='stream_discovery_segment_receipt_manifests_results_check'
  AND pg_get_constraintdef(oid) LIKE '%2000%')`).Scan(&ready); err != nil {
			return fmt.Errorf("2000-event receipt bounds preflight: %w", err)
		}
		if !ready {
			return errors.New("2000-event receipt bounds are not installed")
		}
	}
	return nil
}

func verifyPassiveStreamCutover(ctx context.Context, db *sql.DB, cursor streamlog.SourceCursor, sensor string) error {
	if cursor.Source != "passive-discovery" || cursor.Epoch == "" || cursor.Path == "" || cursor.ParserVersion != discovery.PassiveStreamParserVersion || cursor.Offset < 0 {
		return errors.New("invalid passive stream cursor")
	}
	var registeredSensor, fileID, parser, manifest string
	var start int64
	err := db.QueryRowContext(ctx, `SELECT sensor_id,file_id,start_offset,parser_version,cancel_manifest_sha256
 FROM stream_source_cutovers WHERE epoch=$1 AND source_kind=$2 AND source_path=$3 AND state='active'`, cursor.Epoch, cursor.Source, cursor.Path).Scan(&registeredSensor, &fileID, &start, &parser, &manifest)
	if err != nil {
		return fmt.Errorf("active fresh source cutover missing: %w", err)
	}
	if registeredSensor != sensor || parser != cursor.ParserVersion || start != cursor.DiscardedBeforeOffset || manifest == "" ||
		(cursor.LastSegmentID == "" && fileID != cursor.FileID) {
		return errors.New("passive stream cursor does not match audited cutover")
	}
	return nil
}

func runPassiveStreamWorker(opts passiveStreamOptions) (result error) {
	if opts.Interface == "" || opts.Node == "" || opts.Site == "" || opts.Domain == "" || opts.JournalDir == "" || opts.ScopeFile == "" {
		return errors.New("stream discovery requires interface, node, site, domain, journal and controlled scope")
	}
	scope, err := normalized.LoadCaptureScope(opts.ScopeFile)
	if err != nil {
		return err
	}
	if scope == nil {
		return errors.New("stream discovery capture scope is required")
	}
	if scope.SensorID != opts.Node || scope.CampusID != opts.Site || scope.AccessDomain != opts.Domain || scope.InterfaceName != opts.Interface {
		return errors.New("stream discovery scope and source disagree")
	}
	if time.Now().Before(scope.ValidFrom) || !time.Now().Before(scope.ValidUntil) {
		return errors.New("stream discovery capture scope is outside its validity interval")
	}
	allow, err := discovery.ParseCaptureCIDRs(opts.AllowCIDRs)
	if err != nil {
		return err
	}
	db, err := sql.Open("pgx", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(store.PostgresPoolLimit(2))
	db.SetMaxIdleConns(store.PostgresPoolLimit(2))
	preflight, cancelPreflight := context.WithTimeout(context.Background(), 5*time.Second)
	err = verifyCompactPassiveEventKeySchema(preflight, db, opts.Collection)
	cancelPreflight()
	if err != nil {
		return err
	}
	runtimeDB, err := sql.Open("pgx", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"))
	if err != nil {
		return err
	}
	defer runtimeDB.Close()
	runtimeDB.SetMaxOpenConns(2)
	runtimeDB.SetMaxIdleConns(2)
	ch, err := store.NewClickHouseStore(store.ClickHouseOptions{DSN: os.Getenv("PROXY_SENTINEL_CLICKHOUSE_DSN")})
	if err != nil {
		return err
	}
	legacyJournal, err := streamlog.Open(opts.JournalDir)
	if err != nil {
		return err
	}
	source := discovery.Source{ID: "passive-" + opts.Node, Node: opts.Node, Site: opts.Site, Domain: opts.Domain, Address: opts.Interface, ConfigVersion: 1}
	path := discovery.PassiveStreamSourcePath(source)
	signalCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancelCause := context.WithCancelCause(signalCtx)
	stop := func() { cancelCause(context.Canceled) }
	defer stop()
	metrics := newPassiveStreamMetrics()
	// Compatibility comes before activation. This binary can drain WAL-backed
	// segments, but live WAL writes remain unavailable until rotation/checkpoint
	// and rollback have been validated. Existing v1 capture keeps its protocol.
	journal, err := streamlog.OpenPassiveWALJournal(legacyJournal, path, streamlog.PassiveWALOptions{
		QuarantineDir: filepath.Join(opts.Spool, "discovery-quarantine"),
		PhaseObserver: metrics.observeJournal,
		BeforeRecovery: func(cursor streamlog.SourceCursor) error {
			return verifyPassiveStreamCutover(ctx, db, cursor, opts.Node)
		},
	})
	if err != nil {
		return err
	}
	defer func() { stop(); result = errors.Join(result, journal.Close()) }()
	cursor, err := journal.LoadSource("passive-discovery", path)
	if err != nil {
		return fmt.Errorf("fresh stream source was not initialized: %w", err)
	}
	if err := verifyPassiveStreamCutover(ctx, db, cursor, opts.Node); err != nil {
		return err
	}
	recovered, err := journal.RecoverSource("passive-discovery", path)
	if err != nil {
		return err
	}
	recoveredNeedsBus := make(map[string]bool, len(recovered))
	for _, id := range recovered {
		quarantinePath := filepath.Join(opts.Spool, "discovery-quarantine", id+".json")
		if _, err := os.Stat(quarantinePath); err == nil {
			log.Printf("passive stream paused for quarantined, unprocessed segment=%s manifest=%s", id, quarantinePath)
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		pending, err := journal.PendingLanes(id)
		if err != nil {
			return err
		}
		for _, lane := range pending {
			if lane == streamlog.EventBus {
				recoveredNeedsBus[id] = true
			}
		}
	}
	statsDir := filepath.Join(opts.Spool, "stream-capture-stats")
	busConfig, busConfigErr := eventbus.ConfigFromEnv(opts.Node, statsDir)
	reliableRequested := strings.TrimSpace(os.Getenv("PROXY_SENTINEL_EVENT_BUS_RELIABLE_SOURCE")) != ""
	if reliableRequested && busConfigErr != nil {
		return fmt.Errorf("reliable event bus configuration: %w", busConfigErr)
	}
	for _, needed := range recoveredNeedsBus {
		if needed && (busConfigErr != nil || busConfig.ReliableSource != "passive-discovery") {
			return errors.New("pending reliable event bus segments require the passive-discovery producer configuration")
		}
	}
	var reliableBus *eventbus.ReliablePublisher
	if busConfigErr == nil && busConfig.ReliableSource == "passive-discovery" {
		producer, err := eventbus.NewKafkaProducer(busConfig)
		if err != nil {
			return fmt.Errorf("reliable event bus producer: %w", err)
		}
		topicCtx, cancelTopic := context.WithTimeout(ctx, 10*time.Second)
		topicStatus, topicErr := producer.PreflightReliableTopic(topicCtx, busConfig.DiscoveryTopic)
		cancelTopic()
		if topicErr != nil {
			producer.Close()
			return fmt.Errorf("reliable event bus topic preflight: %w", topicErr)
		}
		log.Printf("reliable event bus canary topic=%s partitions=%d replicas=%d retention=%s single_replica=%t; normalized-only consumer is required for the initial canary", busConfig.DiscoveryTopic, topicStatus.Partitions, topicStatus.Replicas, topicStatus.Retention, topicStatus.SingleReplica)
		if topicStatus.SingleReplica {
			log.Printf("reliable event bus canary topic=%s has one replica; a broker or node loss can remove the only retained message copy", busConfig.DiscoveryTopic)
		}
		reliableBus = eventbus.NewReliablePublisher(busConfig, producer, discovery.StreamPartitionKey)
		defer func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			result = errors.Join(result, reliableBus.Close(closeCtx))
		}()
	}
	projector, writer := newPassiveStreamLaneWriter(db, ch, opts.Collection)
	projector.ObserveWrite = metrics.observeProjectionWrite
	writer.Projector = projector
	writer.RiskQueue = projector
	laneWriter := passiveEventBusLaneWriter{StreamLaneWriter: writer, bus: reliableBus}
	if opts.DrainOnly {
		processor := streamlog.Processor{Journal: journal, Writer: laneWriter, AckObserver: metrics.observeAck}
		for _, id := range recovered {
			for attempt := 0; attempt < 3; attempt++ {
				// This is stopped-source recovery, outside the live 5-second
				// acceptance window. Old state files can spend seconds in
				// fsync on the shared HDD; do not cut off a DB request with
				// the realtime worker's total three-second budget.
				attemptCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				err := processor.Drain(attemptCtx, id)
				cancel()
				if err == nil {
					break
				}
				if errors.Is(err, streamlog.ErrContentConflict) || errors.Is(err, streamlog.ErrQuarantined) || errors.Is(err, streamlog.ErrPassiveWALStopped) || errors.Is(err, discovery.ErrUnsupportedStreamProjection) || isPermanentPassivePgError(err) {
					return err
				}
				if errors.Is(err, discovery.ErrStreamFactScopeMismatch) {
					manifest, quarantineErr := quarantinePassiveSegment(journal, opts.JournalDir, opts.Spool, id, err)
					if quarantineErr != nil {
						return fmt.Errorf("quarantine passive segment %s: %w", id, quarantineErr)
					}
					return fmt.Errorf("passive segment %s quarantined at %s: %w", id, manifest, err)
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if attempt == 2 {
					return fmt.Errorf("passive stream recovery segment %s remains unconfirmed after three bounded checks: %w", id, err)
				}
				log.Printf("passive stream recovery segment %s remains unconfirmed: %v", id, err)
				timer := time.NewTimer(time.Second)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
		}
		return nil
	}
	buffer, err := newPassiveDurableBuffer(ctx, opts.Buffer, opts.JournalDir, recovered, func() { cancelCause(errPassiveBacklogPaused) }, nil)
	if err != nil {
		return err
	}
	if reliableBus != nil && buffer == nil {
		return errors.New("reliable event bus requires a configured passive durable buffer for disk and backlog limits")
	}
	metrics.buffer = buffer
	runtimeRepo := discovery.Repository{DB: runtimeDB}
	if _, err := runtimeDB.ExecContext(ctx, `UPDATE discovery_protocol_runtime SET received=0,parsed=0,rejected=0,admitted=0,last_seen=NULL,last_success=NULL,error='' WHERE sensor_id=$1 AND owner='discovery-worker'`, opts.Node); err != nil {
		return fmt.Errorf("reset stream protocol runtime: %w", err)
	}
	if err := runtimeRepo.ConfigureProtocolRuntime(ctx, opts.Node, opts.Collection); err != nil {
		return fmt.Errorf("configure stream protocol runtime: %w", err)
	}
	var bgWG sync.WaitGroup
	defer func() {
		stop()
		bgWG.Wait()
	}()
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := runtimeRepo.UpdateCaptureRuntime(ctx, statsDir, opts.Node); err != nil && ctx.Err() == nil {
					log.Printf("stream capture runtime: %v", err)
				}
				if _, err := runtimeDB.ExecContext(ctx, `UPDATE discovery_protocol_runtime SET admitted=parsed,last_success=CASE WHEN parsed>0 THEN now() ELSE last_success END WHERE sensor_id=$1 AND owner='discovery-worker'`, opts.Node); err != nil && ctx.Err() == nil {
					log.Printf("stream admitted runtime: %v", err)
				}
			}
		}
	}()
	var shadow *eventbus.Shadow
	if reliableBus == nil {
		shadow, err = eventbus.NewShadowFromEnv(ctx, opts.Node, statsDir, discovery.StreamPartitionKey)
		if err != nil {
			log.Printf("event-bus shadow disabled: %v", err)
			eventbus.WriteDisabledStats(statsDir, err)
		}
	}
	if shadow != nil {
		defer func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := shadow.Close(closeCtx); err != nil {
				log.Printf("event-bus shadow close: %v", err)
			}
		}()
	}
	processor := passiveStreamProcessor(journal, laneWriter)
	processor.Observer = metrics.observe
	processor.AckObserver = metrics.observeAck
	laneCapacity := 64
	if buffer != nil {
		laneCapacity = buffer.hard
	}
	archiveQueue := make(chan string, laneCapacity)
	searchQueue := make(chan string, laneCapacity)
	projectionQueue := make(chan string, laneCapacity)
	eventBusQueue := make(chan string, laneCapacity)
	finalizeQueue := make(chan passiveFinalizerSignal, 256)
	metricsDone := make(chan struct{})
	sampleQueues := func() {
		metrics.queue("archive", len(archiveQueue), cap(archiveQueue))
		metrics.queue("search", len(searchQueue), cap(searchQueue))
		metrics.queue("projection", len(projectionQueue), cap(projectionQueue))
		metrics.queue("eventbus", len(eventBusQueue), cap(eventBusQueue))
		metrics.queue("finalizer", len(finalizeQueue), cap(finalizeQueue))
	}
	go func() {
		defer close(metricsDone)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sampleQueues()
				metrics.report("periodic")
			}
		}
	}()
	defer func() {
		stop()
		<-metricsDone
		sampleQueues()
		metrics.report("shutdown")
	}()

	laneResults := make(chan error, 5)
	maintenanceResult := make(chan error, 1)
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				maintenanceResult <- nil
				return
			case <-ticker.C:
				if _, err := projector.ExpireStreamDiscoveryStates(ctx, 100); err != nil {
					if ctx.Err() == nil {
						maintenanceResult <- fmt.Errorf("stream discovery expiry: %w", err)
						stop()
						return
					}
					maintenanceResult <- nil
					return
				}
			}
		}
	}()
	runLane := func(lane streamlog.Lane, queue <-chan string) {
		var lastReport time.Time
		for {
			select {
			case <-ctx.Done():
				laneResults <- nil
				return
			case id := <-queue:
				metrics.queue(string(lane), len(queue), cap(queue))
				for attempt := 0; ; attempt++ {
					err := processor.DrainLane(ctx, id, lane)
					if err == nil {
						break
					}
					if ctx.Err() != nil {
						laneResults <- nil
						return
					}
					if errors.Is(err, streamlog.ErrContentConflict) || errors.Is(err, streamlog.ErrQuarantined) || errors.Is(err, streamlog.ErrPassiveWALStopped) || errors.Is(err, discovery.ErrUnsupportedStreamProjection) || isPermanentPassivePgError(err) {
						laneResults <- err
						stop()
						return
					}
					if errors.Is(err, discovery.ErrStreamFactScopeMismatch) {
						manifest, quarantineErr := quarantinePassiveSegment(journal, opts.JournalDir, opts.Spool, id, err)
						if quarantineErr != nil {
							laneResults <- fmt.Errorf("quarantine passive segment %s: %w", id, quarantineErr)
						} else {
							laneResults <- fmt.Errorf("passive segment %s quarantined at %s: %w", id, manifest, err)
						}
						stop()
						return
					}
					if time.Since(lastReport) >= 30*time.Second {
						log.Printf("passive stream %s lane segment %s remains unconfirmed: %v", lane, id, err)
						lastReport = time.Now()
					}
					delay := min(200*time.Millisecond*time.Duration(1<<min(attempt, 6)), 10*time.Second)
					timer := time.NewTimer(delay)
					select {
					case <-ctx.Done():
						timer.Stop()
						laneResults <- nil
						return
					case <-timer.C:
					}
				}
				if lane == streamlog.EventBus {
					// The finalizer retries after three normal lane signals while
					// this independent broker lane is still unconfirmed.
					continue
				}
				started := time.Now()
				select {
				case finalizeQueue <- passiveFinalizerSignal{id: id, lane: lane}:
					metrics.observe("", "enqueue", time.Since(started), nil)
					metrics.queue("finalizer", len(finalizeQueue), cap(finalizeQueue))
				case <-ctx.Done():
					metrics.observe("", "enqueue", time.Since(started), ctx.Err())
					laneResults <- nil
					return
				}
			}
		}
	}
	go runLane(streamlog.Archive, archiveQueue)
	go runLane(streamlog.Search, searchQueue)
	go runLane(streamlog.Projection, projectionQueue)
	go runLane(streamlog.EventBus, eventBusQueue)
	go func() {
		finalize := processor.FinalizeAfterLanes
		if buffer != nil {
			finalize = func(ctx context.Context, id string) error {
				err := processor.FinalizeAfterLanes(ctx, id)
				if err == nil {
					buffer.release(id)
				}
				return err
			}
		}
		err := runPassiveFinalizer(ctx, finalizeQueue, finalize, time.Second, 256)
		if err != nil {
			stop()
		}
		laneResults <- err
	}()
	enqueue := func(id string, needsBus bool) error {
		for i, queue := range []chan string{archiveQueue, searchQueue, projectionQueue} {
			lane := []streamlog.Lane{streamlog.Archive, streamlog.Search, streamlog.Projection}[i]
			if err := enqueuePassiveLane(ctx, queue, id, lane, metrics); err != nil {
				return err
			}
		}
		if needsBus {
			if err := enqueuePassiveLane(ctx, eventBusQueue, id, streamlog.EventBus, metrics); err != nil {
				return err
			}
		}
		return nil
	}
	for _, id := range recovered {
		if err := enqueue(id, recoveredNeedsBus[id]); err != nil {
			stop()
			// Join lanes before the deferred final metrics snapshot, including failures
			// while recovering the durable backlog before capture starts.
			for range 5 {
				<-laneResults
			}
			<-maintenanceResult
			return err
		}
	}
	var captureErr error
	if buffer != nil {
		captureErr = buffer.waitForCapture(ctx)
	}
	if captureErr == nil {
		captureJournal := discovery.PassiveStreamJournal(journal)
		if buffer != nil {
			captureJournal = passiveBufferedCaptureJournal{journal: journal, buffer: buffer}
		}
		if reliableBus != nil {
			captureJournal = passiveReliableCaptureJournal{PassiveStreamJournal: captureJournal}
		}
		captureErr = discovery.CaptureStreamConfigured(ctx, opts.Interface, statsDir, source, allow, opts.Collection, captureJournal, scope, func(captured discovery.CapturedSegment) error {
			metrics.observe("capture", "append_commit", captured.AppendCommitDuration, nil)
			metrics.observeCapture(captured.Segment)
			if shadow != nil {
				shadow.Publish(captured.ID, captured.Segment)
			}
			return enqueue(captured.ID, reliableBus != nil)
		})
	}
	stop()
	var consumerErr error
	for range 5 {
		if err := <-laneResults; err != nil && consumerErr == nil {
			consumerErr = err
		}
	}
	maintenanceErr := <-maintenanceResult
	if consumerErr != nil {
		return consumerErr
	}
	if maintenanceErr != nil {
		return maintenanceErr
	}
	return passiveCaptureResultError(ctx, buffer, captureErr)
}

func passiveCaptureResultError(ctx context.Context, buffer *passiveDurableBuffer, captureErr error) error {
	if buffer != nil && errors.Is(context.Cause(ctx), errPassiveBacklogPaused) {
		pauseErr := fmt.Errorf("%w: %+v", errPassiveBacklogPaused, buffer.snapshot())
		if captureErr != nil && !passiveCancellationOnly(captureErr) {
			return errors.Join(pauseErr, captureErr)
		}
		return pauseErr
	}
	// Capture normalizes a clean cancellation to this sentinel. A joined error
	// can also contain a real persistence failure and must not be hidden.
	if captureErr != nil && captureErr != context.Canceled {
		return captureErr
	}
	return nil
}

func isPermanentPassivePgError(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	switch pgErr.Code {
	case "23514", "23502", "22P02", "22001", "22003", "42703", "42P01":
		return true
	default:
		return false
	}
}
