package realtime

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"proxy-sentinel/internal/store"
	"proxy-sentinel/internal/streamlog"
)

type StreamRunOptions struct {
	Capture            Options
	MaxPendingSegments int
	ArchiveWorkers     int
	SearchWorkers      int
	DrainOnly          bool
	OnSourceError      func(Source, error)
	ProgressSources    map[string]string
	OnSourceProgress   func(context.Context, Source, StreamSourceProgress) error
}

// Up to this many independent archive or search workers may run per source.
// Segments are ordered only per source, so extra workers raise throughput
// without reordering a segment's own stages; finalization stays serial.
const maxStreamLaneWorkers = 8

// RunStream keeps source capture and segment consumption independent. Every
// source must already have an audited fresh cursor; this function never picks
// a cutoff or silently skips legacy input. A bounded in-memory channel is only
// backpressure: the immutable journal remains the recovery authority.
func RunStream(ctx context.Context, journal *streamlog.Journal, writer streamlog.Writer, opts StreamRunOptions) error {
	if journal == nil || writer == nil || opts.Capture.SensorID == "" || len(opts.Capture.Sources) == 0 {
		return errors.New("stream run requires journal, writer, sensor and sources")
	}
	if opts.Capture.PollInterval <= 0 {
		opts.Capture.PollInterval = 500 * time.Millisecond
	}
	if opts.Capture.StoreTimeout <= 0 {
		opts.Capture.StoreTimeout = 15 * time.Second
	}
	if opts.MaxPendingSegments <= 0 || opts.MaxPendingSegments > 64 {
		opts.MaxPendingSegments = 16
	}
	if opts.ArchiveWorkers < 1 || opts.ArchiveWorkers > maxStreamLaneWorkers {
		opts.ArchiveWorkers = 1
	}
	if opts.SearchWorkers < 1 || opts.SearchWorkers > maxStreamLaneWorkers {
		opts.SearchWorkers = 1
	}
	if opts.OnSourceError == nil {
		opts.OnSourceError = func(source Source, err error) {
			log.Printf("stream source error: kind=%q path=%q error=%v", source.Kind, source.Path, err)
		}
	}
	var rawMu sync.Mutex
	rawMissingSince := map[string]time.Time{}
	journal.SetRawResolver(func(segment streamlog.Segment) ([]byte, error) {
		raw, err := resolveZeekSourceRaw(segment)
		key := segment.SourcePath + "\x00" + segment.FileID + "\x00" + segment.RawSHA256
		rawMu.Lock()
		defer rawMu.Unlock()
		if err == nil {
			delete(rawMissingSince, key)
			return raw, nil
		}
		if errors.Is(err, ErrStreamArchivePending) {
			since := rawMissingSince[key]
			if since.IsZero() {
				rawMissingSince[key] = time.Now()
			} else if time.Since(since) >= 60*time.Second {
				return nil, ErrStreamSourceGap
			}
		}
		return nil, err
	})
	type sourceReady struct {
		source  Source
		ids     []string
		release func()
	}
	ready := make([]sourceReady, 0, len(opts.Capture.Sources))
	var startupFailures []error
	defer func() {
		for i := len(ready) - 1; i >= 0; i-- {
			ready[i].release()
		}
	}()
	seen := map[string]bool{}
	for _, source := range opts.Capture.Sources {
		if source.Kind == "" || source.Path == "" {
			return errors.New("stream source requires kind and path")
		}
		key := source.Kind + "\x00" + source.Path
		if seen[key] {
			return fmt.Errorf("duplicate stream source %s at %s", source.Kind, source.Path)
		}
		seen[key] = true
		release, err := journal.AcquireSourceLease(source.Kind, source.Path)
		if err != nil {
			return err
		}
		ready = append(ready, sourceReady{source: source, release: release})
		ids, err := journal.RecoverSource(source.Kind, source.Path)
		if err != nil {
			if streamPermanentError(err) {
				tracker, trackerErr := newStreamSourceTracker(journal, opts, source, nil)
				if trackerErr == nil {
					err = tracker.block(journal, source, "", "recover", err)
					tracker.report(ctx, opts, source)
				} else {
					err = errors.Join(err, trackerErr)
				}
				wrapped := fmt.Errorf("recover stream source %s at %s: %w", source.Kind, source.Path, err)
				opts.OnSourceError(source, wrapped)
				startupFailures = append(startupFailures, wrapped)
				release()
				ready = ready[:len(ready)-1]
				continue
			}
			return fmt.Errorf("recover stream source %s at %s: %w", source.Kind, source.Path, err)
		}
		ready[len(ready)-1].ids = ids
	}
	if len(ready) == 0 {
		return errors.Join(startupFailures...)
	}
	results := make(chan error, len(ready))
	var workers sync.WaitGroup
	for _, item := range ready {
		workers.Add(1)
		go func(item sourceReady) {
			defer workers.Done()
			err := runStreamSource(ctx, journal, writer, opts, item.source, item.ids)
			if err != nil && ctx.Err() == nil {
				opts.OnSourceError(item.source, err)
			}
			results <- err
		}(item)
	}
	remaining := len(ready)
	var failures []error
	for remaining > 0 {
		select {
		case <-ctx.Done():
			workers.Wait()
			return nil
		case err := <-results:
			remaining--
			if err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

func runStreamSource(ctx context.Context, journal *streamlog.Journal, writer streamlog.Writer, opts StreamRunOptions, source Source, recovered []string) error {
	sourceCtx, cancel := context.WithCancel(ctx)
	var drainWorker sync.WaitGroup
	tracker, err := newStreamSourceTracker(journal, opts, source, recovered)
	if err != nil {
		cancel()
		return err
	}
	limit := opts.MaxPendingSegments
	parkFailingSegments := tracker != nil && !opts.DrainOnly
	if tracker != nil {
		// Each descriptor is independently limited to 4 MiB on disk.
		limit = min(limit, 24)
		drainWorker.Add(1)
		go func() {
			defer drainWorker.Done()
			tracker.reportUntilCanceled(sourceCtx, opts, source)
		}()
	}
	defer func() {
		cancel()
		drainWorker.Wait()
		tracker.report(context.Background(), opts, source)
	}()
	var reportMu sync.Mutex
	var lastReport time.Time
	reportTransient := func(err error) {
		reportMu.Lock()
		defer reportMu.Unlock()
		if time.Since(lastReport) < 30*time.Second {
			return
		}
		lastReport = time.Now()
		opts.OnSourceError(source, err)
	}
	// Projection preserves source order. Independent archive and search workers
	// may complete later segments first, while each search still waits for its
	// own archived body. Ready segments can finalize out of order.
	// A permit is returned only after finalization, bounding durable in-flight
	// segments as well as memory. Recovery uses the same bound.
	queues := map[streamlog.Lane]chan string{
		streamlog.Archive: make(chan string, limit), streamlog.Search: make(chan string, limit),
		streamlog.Projection: make(chan string, limit),
	}
	finalize := make(chan string, limit)
	permits := make(chan struct{}, limit)
	workerErrors := make(chan error, opts.ArchiveWorkers+opts.SearchWorkers+2)
	projectionTimeout := recoveryProjectionTimeout(source)
	processor := streamlog.Processor{Journal: journal, Writer: writer, SinkTimeout: opts.Capture.StoreTimeout,
		ProjectionWriteTimeout: projectionTimeout, ProjectionRetryTimeout: projectionTimeout,
		FinalizeTimeout: recoveryFinalizationTimeout(source)}
	if tracker != nil {
		processor.AckObserver = func(lane streamlog.Lane, segment streamlog.Segment) {
			if lane == streamlog.Archive {
				tracker.archive(streamlog.SourceSegmentID(segment), segment.AcceptedAt)
			}
		}
	}
	var parkedMu sync.Mutex
	parkedSegments := make(map[string]struct{})
	markParked := func(id string) int {
		parkedMu.Lock()
		parkedSegments[id] = struct{}{}
		count := len(parkedSegments)
		parkedMu.Unlock()
		return count
	}
	isParked := func(id string) bool {
		parkedMu.Lock()
		_, ok := parkedSegments[id]
		parkedMu.Unlock()
		return ok
	}
	startWorker := func(queue <-chan string, name string, run func(context.Context, string) error, release bool) {
		drainWorker.Add(1)
		go func() {
			defer drainWorker.Done()
			for {
				var id string
				select {
				case <-sourceCtx.Done():
					return
				case id = <-queue:
				}
				for attempt := 0; ; attempt++ {
					if name != string(streamlog.Projection) && isParked(id) {
						// Another lane (e.g. archive) already parked this segment;
						// release this worker instead of spinning forever on ErrUnconfirmed.
						break
					}
					// The processor starts the unchanged storage budget at the
					// actual database call. Journal fsync and source rehydration
					// are outside that budget; the site no-progress guard still
					// stops a stalled source without stealing RPC time.
					err := run(sourceCtx, id)
					if err == nil {
						if release {
							<-permits
						}
						break
					}
					if sourceCtx.Err() != nil {
						return
					}
					if streamPermanentError(err) {
						failure := fmt.Errorf("stream %s segment %s: %w", name, id, tracker.block(journal, source, id, name, err))
						if !parkFailingSegments || name == string(streamlog.Projection) {
							// Projection preserves source order: a permanent failure blocks all
							// subsequent segments and must fail closed instead of silently stalling.
							workerErrors <- failure
							return
						}
						parkedCount := markParked(id)
						opts.OnSourceError(source, failure)
						if parkedCount >= limit {
							// Parked segments retain their permits; fail closed once all permits
							// are exhausted instead of silently deadlocking on acquire().
							workerErrors <- fmt.Errorf("stream parked segments exhausted permits (%d/%d): %w", parkedCount, limit, failure)
							return
						}
						break // Other segments can still archive or search.
					}
					if !errors.Is(err, streamlog.ErrUnconfirmed) || errors.Is(err, store.ErrStreamConfirmationMissing) {
						reportTransient(fmt.Errorf("retry stream %s segment %s: %w", name, id, err))
					}
					if !waitStreamPoll(sourceCtx, streamRetryDelay(opts.Capture.PollInterval, attempt, err)) {
						return
					}
				}
			}
		}()
	}
	for lane, queue := range queues {
		count := 1
		switch lane {
		case streamlog.Archive:
			count = opts.ArchiveWorkers
		case streamlog.Search:
			count = opts.SearchWorkers
		}
		for range count {
			lane := lane
			startWorker(queue, string(lane), func(ctx context.Context, id string) error {
				return processor.DrainLane(ctx, id, lane)
			}, false)
		}
	}
	drainWorker.Add(1)
	go func() {
		defer drainWorker.Done()
		if err := runStreamFinalizer(sourceCtx, finalize, opts.Capture.PollInterval,
			func(ctx context.Context, id string) error {
				if isParked(id) {
					return errStreamFinalizationParked
				}
				err := processor.FinalizeAfterLanes(ctx, id)
				if streamPermanentError(err) {
					failure := tracker.block(journal, source, id, "finalize", err)
					if parkFailingSegments {
						parkedCount := markParked(id)
						opts.OnSourceError(source, failure)
						if parkedCount >= limit {
							return fmt.Errorf("stream parked segments exhausted permits (%d/%d): %w", parkedCount, limit, failure)
						}
						return errStreamFinalizationParked
					}
					return failure
				}
				return err
			}, func(id string) {
				tracker.finished(journal, source, id, reportTransient)
				<-permits
			}, reportTransient); err != nil {
			workerErrors <- fmt.Errorf("stream finalize: %w", err)
		}
	}()
	enqueueLanes := func(id string) error {
		lanes, err := journal.PendingLanes(id)
		if err != nil {
			return fmt.Errorf("inspect stream segment %s lanes: %w", id, err)
		}
		for _, lane := range lanes {
			queue := queues[lane]
			select {
			case queue <- id:
			case err := <-workerErrors:
				return err
			case <-sourceCtx.Done():
				return sourceCtx.Err()
			}
		}
		return nil
	}
	enqueueFinalizer := func(id string) error {
		select {
		case finalize <- id:
			return nil
		case err := <-workerErrors:
			return err
		case <-sourceCtx.Done():
			return sourceCtx.Err()
		}
	}
	enqueue := func(id string) error {
		if err := enqueueLanes(id); err != nil {
			return err
		}
		return enqueueFinalizer(id)
	}
	acquire := func() error {
		select {
		case permits <- struct{}{}:
			return nil
		case err := <-workerErrors:
			return err
		case <-sourceCtx.Done():
			return sourceCtx.Err()
		}
	}
	for _, id := range recovered {
		if err := acquire(); err != nil {
			return err
		}
		if err := enqueue(id); err != nil {
			return err
		}
	}
	if opts.DrainOnly {
		for len(permits) != 0 {
			select {
			case err := <-workerErrors:
				return err
			case <-sourceCtx.Done():
				return sourceCtx.Err()
			case <-time.After(opts.Capture.PollInterval):
			}
		}
		return nil
	}
	var archivePendingSince time.Time
	var archivePendingAttempts int
	var sourceGapSince time.Time
	var smallZeekBatchSince time.Time
	for {
		select {
		case err := <-workerErrors:
			return err
		default:
		}
		if err := acquire(); err != nil {
			return err
		}
		if source.Kind == "zeek-dhcp-binding" {
			cursor, cursorErr := journal.LoadSource(source.Kind, source.Path)
			current, statErr := os.Stat(source.Path)
			if cursorErr == nil && statErr == nil && fileIdentity(source.Path, current) == cursor.FileID {
				lag := current.Size() - cursor.Offset
				if holdSmallZeekBindingBatch(lag, &smallZeekBatchSince, time.Now()) {
					<-permits
					if !waitStreamPoll(sourceCtx, opts.Capture.PollInterval) {
						return nil
					}
					continue
				}
			} else {
				// A rotated file must be resolved immediately so its old inode and
				// compressed archive remain part of the continuous source proof.
				smallZeekBatchSince = time.Time{}
			}
		}
		stagingStarted, staged := false, false
		var onReady func(string) error
		if streamSourceOffersEarlyLanes(source.Kind) {
			onReady = func(id string) error {
				stagingStarted = true
				if err := enqueueLanes(id); err != nil {
					return err
				}
				staged = true
				return nil
			}
		}
		id, captured, err := captureStreamOnceWithReady(sourceCtx, journal, opts.Capture, source, onReady)
		if err != nil {
			if stagingStarted && !staged {
				// Some lanes may already hold the segment. Stop without requeueing it;
				// startup recovery will finish the durable predecessor.
				return fmt.Errorf("enqueue staged stream source %s: %w", source.Kind, err)
			}
			if staged {
				// The lanes were queued once. Retry only the idempotent cursor
				// commit; recapturing would enqueue the same segment twice.
				for attempt := 0; err != nil && sourceCtx.Err() == nil; attempt++ {
					if streamPermanentError(err) {
						return tracker.block(journal, source, id, "commit_cursor", err)
					}
					reportTransient(fmt.Errorf("retry staged source cursor %s: %w", id, err))
					if !waitStreamPoll(sourceCtx, streamRetryDelay(opts.Capture.PollInterval, attempt, err)) {
						return nil
					}
					err = journal.CommitSource(source.Kind, source.Path, id)
				}
				if sourceCtx.Err() != nil {
					return nil
				}
				tracker.recordAccepted(journal, id, reportTransient)
				if err := enqueueFinalizer(id); err != nil {
					return err
				}
				continue
			}
			<-permits
			if sourceCtx.Err() != nil {
				return nil
			}
			retryDelay := opts.Capture.PollInterval
			if errors.Is(err, ErrStreamArchivePending) {
				if archivePendingSince.IsZero() {
					archivePendingSince = time.Now()
					archivePendingAttempts = 0
				}
				if time.Since(archivePendingSince) >= 60*time.Second {
					return fmt.Errorf("Zeek archive not verifiable after 60 seconds: %w", ErrStreamSourceGap)
				}
				retryDelay = streamRetryDelay(opts.Capture.PollInterval, archivePendingAttempts, err)
				archivePendingAttempts++
			} else {
				archivePendingSince = time.Time{}
				archivePendingAttempts = 0
			}
			if errors.Is(err, ErrStreamSourceGap) {
				// A logrotate rename can briefly expose the replacement before
				// the old file is visible under its archive name. Keep the
				// durable cursor fixed while rechecking that exact predecessor.
				// A persistent or altered source still fails closed.
				if sourceGapSince.IsZero() {
					sourceGapSince = time.Now()
				}
				if time.Since(sourceGapSince) >= 60*time.Second {
					return tracker.block(journal, source, id, "capture", err)
				}
			} else {
				sourceGapSince = time.Time{}
			}
			if !errors.Is(err, ErrStreamSourceGap) && streamPermanentError(err) {
				return tracker.block(journal, source, id, "capture", err)
			}
			reportTransient(fmt.Errorf("retry stream capture: %w", err))
			if !waitStreamPoll(sourceCtx, retryDelay) {
				return nil
			}
			continue
		}
		archivePendingSince = time.Time{}
		archivePendingAttempts = 0
		sourceGapSince = time.Time{}
		tracker.finished(journal, source, "", reportTransient)
		if captured {
			tracker.recordAccepted(journal, id, reportTransient)
			smallZeekBatchSince = time.Time{}
			if staged {
				err = enqueueFinalizer(id)
			} else {
				err = enqueue(id)
			}
			if err != nil {
				return err
			}
			continue
		}
		<-permits
		if !waitStreamPoll(sourceCtx, opts.Capture.PollInterval) {
			return nil
		}
	}
}

func recoveryProjectionTimeout(source Source) time.Duration {
	// Each DHCP message segment can contain 100 projected events and receipts.
	// Under I/O contention a 30-second deadline repeatedly cancels an otherwise
	// valid PostgreSQL transaction. Keep the source journal and pending permit
	// bounded, but let that single transaction finish before reconciliation.
	if source.Kind == "zeek-dhcp-binding" {
		return 120 * time.Second
	}
	// A protected device-signal archive can contain older 1,000-event segments.
	// Give only that recoverable projection more time when PostgreSQL I/O is
	// contended; journal permits and source order still bound in-flight work.
	// 184 field: write_facts regularly needs ~119s under WALWrite pressure, so
	// a 120s budget retries forever and freezes the ordered projection lane.
	if source.Kind == "device-signals" && os.Getenv(deviceSignalRecoveryDirEnv) != "" {
		return 5 * time.Minute
	}
	return 30 * time.Second
}

func recoveryFinalizationTimeout(source Source) time.Duration {
	// A DHCP segment may confirm 100 durable archive receipts before writing
	// its final position witness. A canceled confirmation is retried from the
	// journal, but repeatedly timing out creates avoidable PostgreSQL writes.
	if source.Kind == "zeek-dhcp-binding" {
		return 120 * time.Second
	}
	return 30 * time.Second
}

func streamSourceOffersEarlyLanes(kind string) bool {
	return kind == "device-signals" || kind == "shared-device-signals" || kind == "zeek-dhcp-binding"
}

// Coalescing a small, still-growing Zeek file for at most two seconds avoids
// one full set of mechanical-disk fsyncs per handful of DHCP bindings. The
// retained source file remains the recovery authority; a full backlog or
// rotation is never held. This changes admission timing, not sink budgets.
func holdSmallZeekBindingBatch(lag int64, first *time.Time, now time.Time) bool {
	const targetBytes = 16 << 10
	const maxHold = 2 * time.Second
	if lag <= 0 || lag >= targetBytes {
		*first = time.Time{}
		return false
	}
	if first.IsZero() {
		*first = now
	}
	return now.Sub(*first) < maxHold
}

func streamPermanentError(err error) bool {
	return streamFailureReason(err) != ""
}

func streamFailureReason(err error) string {
	switch {
	case errors.Is(err, ErrStreamSourceGap):
		return "source_position_gap"
	case errors.Is(err, streamlog.ErrQuarantined):
		return "source_segment_quarantined"
	case errors.Is(err, streamlog.ErrContentConflict):
		return "source_content_conflict"
	case errors.Is(err, store.ErrSharedStreamBinding):
		return "shared_source_binding_mismatch"
	case errors.Is(err, store.ErrStreamProjectorUnavailable):
		return "stream_projector_unavailable"
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23514" {
		return "storage_constraint_violation"
	}
	return ""
}

func streamRetryDelay(poll time.Duration, attempt int, err error) time.Duration {
	const immediateConfirmationChecks = 3
	if errors.Is(err, store.ErrStreamConfirmationMissing) && attempt >= immediateConfirmationChecks {
		// An async insert can appear in the first few polls. Persistently
		// missing confirmations must back off instead of hot-looping ClickHouse.
		attempt -= immediateConfirmationChecks
	} else if errors.Is(err, streamlog.ErrUnconfirmed) {
		return poll
	}
	return min(max(poll, time.Second)*time.Duration(1<<min(attempt, 5)), 30*time.Second)
}

func waitStreamPoll(ctx context.Context, interval time.Duration) bool {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
