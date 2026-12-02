package discovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"sort"
	"strings"
	"time"

	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/recognitiondiag"
	"proxy-sentinel/internal/streamlog"
)

var ErrUnsupportedStreamProjection = errors.New("selected stream event has no discovery projector")

// StreamDiscoveryProjector writes only selected discovery facts. The source
// body is never copied into PostgreSQL; all receipts and device changes carry
// an immutable ClickHouse body locator.
type StreamProjectionWriteStats struct {
	Source      string
	Epoch       string
	Events      int
	FreshEvents int
	FactRows    int64
	StateRows   int64
}

type StreamDiscoveryProjector struct {
	DB *sql.DB
	// Called only after the projection transaction commits. It must not block
	// the journal lane or persist event-level metrics.
	ObserveWrite func(StreamProjectionWriteStats)
	// Compatibility releases keep this false and dual-write stream2 keys so
	// their previous release can still process them. Only a later release with
	// that compatibility version as rollback may enable compact-only writes.
	CompactOnly bool
	// Only new passive stream2 segments can use the segment witness. The
	// persisted marker mode controls recovery and finalization after cutover.
	SegmentArchiveReceipts bool
	ReceiptManifestShadow  bool
	ReceiptManifestWrites  bool
	// Enabled only after the compatible reader and case trigger are deployed.
	// The legacy stream- event ID and content hash stay unchanged.
	DeviceSignalManifestWrites bool
}

// Expiry is a separate bounded maintenance lane. It never scans event bodies
// and serializes with normal projection using the same device locks.
func (p StreamDiscoveryProjector) ExpireStreamDiscoveryStates(ctx context.Context, limit int) (int, error) {
	if p.DB == nil {
		return 0, errors.New("stream discovery expiry needs DB")
	}
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT epoch,device_key FROM stream_discovery_device_state WHERE expires_at<=now() ORDER BY expires_at,epoch,device_key LIMIT $1`, limit)
	if err != nil {
		return 0, err
	}
	groups := map[string][]string{}
	keys := []string{}
	seen := map[string]bool{}
	count := 0
	for rows.Next() {
		var epoch, key string
		if err = rows.Scan(&epoch, &key); err != nil {
			break
		}
		groups[epoch] = append(groups[epoch], key)
		if !seen[key] {
			keys = append(keys, key)
			seen[key] = true
		}
		count++
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return 0, err
	}
	if count == 0 {
		return 0, tx.Commit()
	}
	sort.Strings(keys)
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(device_key,9184)) FROM (SELECT unnest($1::text[]) AS device_key ORDER BY device_key) ordered`, keys); err != nil {
		return 0, err
	}
	epochs := make([]string, 0, len(groups))
	for epoch := range groups {
		epochs = append(epochs, epoch)
	}
	sort.Strings(epochs)
	dirty := newStreamRecognitionDirty()
	for _, epoch := range epochs {
		macRows, queryErr := tx.QueryContext(ctx, `SELECT mac,ip,sensor_id,site,domain,vlan,vrf,interface_name,protocol,address_binding,recognition_fields<>'{}'::jsonb
	 FROM stream_discovery_facts WHERE epoch=$1 AND device_key=ANY($2::text[])
	 AND (recognition_fields<>'{}'::jsonb OR protocol IN ('dhcp','dhcpv6','arp','ndp')) LIMIT 25601`, epoch, groups[epoch])
		if queryErr != nil {
			return 0, queryErr
		}
		factCount := 0
		for macRows.Next() {
			var f streamDiscoveryFact
			var hasFields bool
			if err := macRows.Scan(&f.MAC, &f.IP, &f.Sensor, &f.Site, &f.Domain, &f.VLAN, &f.VRF, &f.Interface, &f.Protocol, &f.AddressBinding, &hasFields); err != nil {
				macRows.Close()
				return 0, err
			}
			factCount++
			if factCount > 25600 {
				macRows.Close()
				return 0, errors.New("stream recognition expiry fact budget exceeded; repair required")
			}
			if hasFields {
				// Dirty tracking needs presence only; never transfer all product
				// values for up to 25,600 compact expiry facts.
				f.RecognitionFields = map[string]string{"present": ""}
			}
			dirty.add(nil, f)
		}
		if err := macRows.Err(); err != nil {
			macRows.Close()
			return 0, err
		}
		macRows.Close()
		if err := publishStreamDiscoveryStates(ctx, tx, epoch, groups[epoch], nil); err != nil {
			return 0, err
		}
	}
	if err := dirty.mark(ctx, tx); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

// streamRecognitionRepeatCoalesceWindow bounds how long a repeat observation
// may wait before it wakes recognition. The wake is delayed, never dropped:
// observed_at/valid_until decide whether a binding is live when the job runs.
const streamRecognitionRepeatCoalesceWindow = time.Minute

// Expiry already publishes state before waking recognition. Projection must
// use the same lock order: publish may acquire the global result-version lock,
// while recognition updates endpoint_recognition_jobs rows. Reversing the two
// lets concurrent expiry and projection transactions deadlock.
func publishStreamStateAndRecognition(ctx context.Context, tx *sql.Tx, epoch string, keys []string, newFactCounts map[string]int, dirty, deferred *streamRecognitionDirty) error {
	return publishStreamStateAndRecognitionCount(ctx, tx, epoch, keys, newFactCounts, dirty, deferred, nil)
}

func publishStreamStateAndRecognitionCount(ctx context.Context, tx *sql.Tx, epoch string, keys []string, newFactCounts map[string]int, dirty, deferred *streamRecognitionDirty, stateRows *int64) error {
	return publishStreamStateAndRecognitionCountWithRepeats(ctx, tx, epoch, keys, newFactCounts, nil, dirty, deferred, stateRows)
}

func publishStreamStateAndRecognitionCountWithRepeats(ctx context.Context, tx *sql.Tx, epoch string, keys []string, newFactCounts map[string]int, repeatCandidates map[string]streamRepeatStateSkip, dirty, deferred *streamRecognitionDirty, stateRows *int64) error {
	if err := publishStreamDiscoveryStatesCountWithRepeats(ctx, tx, epoch, keys, newFactCounts, repeatCandidates, stateRows); err != nil {
		return err
	}
	immediate, err := dirty.resolve(ctx, tx)
	if err != nil {
		return err
	}
	scheduled, err := deferred.resolve(ctx, tx)
	if err != nil {
		return err
	}
	// A visible change wins over a repeat observation of the same endpoint in
	// this batch; never let the deferred statement delay it.
	dropImmediateOverlap(immediate, scheduled)
	if err := markStreamRecognitionDirtyNow(ctx, tx, immediate); err != nil {
		return err
	}
	return markStreamRecognitionDirtyDeferred(ctx, tx, scheduled, streamRecognitionRepeatCoalesceWindow)
}

// One bounded request confirms the whole segment. The key ledger locates the
// original partition even across month boundaries. A missing or conflicting
// receipt makes the matched count incomplete and rolls back every update.
const confirmStreamArchiveReceiptsSQL = `WITH input AS MATERIALIZED (
 SELECT v.ordinal,v.scope_id,v.event_key,v.content_sha256
 FROM jsonb_to_recordset($2::jsonb) AS v(ordinal integer,scope_id text,event_key text,content_sha256 text)
 ORDER BY v.ordinal
), receipt AS MATERIALIZED (
 SELECT r.accepted_month,r.epoch,r.scope_id,r.event_key,r.content_sha256
 FROM input i
 JOIN LATERAL (SELECT accepted_month,epoch,scope_id,event_key,content_sha256
  FROM stream_discovery_receipts r WHERE r.accepted_month=(SELECT k.accepted_month FROM stream_discovery_event_keys k
   WHERE k.epoch=$1 AND k.scope_id=i.scope_id AND k.event_key=i.event_key
   AND k.content_sha256=i.content_sha256)
  AND r.epoch=$1 AND r.scope_id=i.scope_id AND r.event_key=i.event_key
  AND r.content_sha256=i.content_sha256 FOR UPDATE) r ON true
 ORDER BY i.ordinal
), confirmed AS (
 UPDATE stream_discovery_receipts r
 SET archive_state=CASE WHEN r.archive_state='verified' THEN 'verified' ELSE 'confirmed' END,
 archive_confirmed_at=coalesce(r.archive_confirmed_at,now())
 FROM receipt m WHERE r.accepted_month=m.accepted_month
 AND r.epoch=m.epoch AND r.scope_id=m.scope_id AND r.event_key=m.event_key AND r.content_sha256=m.content_sha256
 AND (r.archive_state NOT IN ('confirmed','verified') OR r.archive_confirmed_at IS NULL)
 RETURNING 1
)
SELECT count(*) FROM receipt`

const confirmStreamArchiveCompactReceiptsSQL = `WITH input AS MATERIALIZED (
 SELECT v.ordinal,v.scope_id,v.event_key,v.content_sha256
 FROM jsonb_to_recordset($2::jsonb) AS v(ordinal integer,scope_id text,event_key text,content_sha256 text)
 ORDER BY v.ordinal
), receipt AS MATERIALIZED (
 SELECT r.accepted_month,r.epoch,r.scope_id,r.event_key,r.content_sha256
 FROM input i
 JOIN LATERAL (SELECT accepted_month,epoch,scope_id,event_key,content_sha256
  FROM stream_discovery_receipts r WHERE r.accepted_month=(SELECT k.accepted_month FROM stream_discovery_event_keys_compact k
   WHERE k.key_hash=sentinel_stream_discovery_key_hash($1,i.scope_id,i.event_key)
   AND k.epoch=$1 AND k.scope_id=i.scope_id AND k.event_key=i.event_key
   AND k.content_sha256=i.content_sha256)
  AND r.epoch=$1 AND r.scope_id=i.scope_id AND r.event_key=i.event_key
  AND r.content_sha256=i.content_sha256 FOR UPDATE) r ON true
 ORDER BY i.ordinal
), confirmed AS (
 UPDATE stream_discovery_receipts r
 SET archive_state=CASE WHEN r.archive_state='verified' THEN 'verified' ELSE 'confirmed' END,
 archive_confirmed_at=coalesce(r.archive_confirmed_at,now())
 FROM receipt m WHERE r.accepted_month=m.accepted_month
 AND r.epoch=m.epoch AND r.scope_id=m.scope_id AND r.event_key=m.event_key AND r.content_sha256=m.content_sha256
 AND (r.archive_state NOT IN ('confirmed','verified') OR r.archive_confirmed_at IS NULL)
 RETURNING 1
)
SELECT count(*) FROM receipt`

// Called only after archive, search and projection acknowledgements are all
// durable. Confirmation is distinct from case-time archive hash verification.
func (p StreamDiscoveryProjector) MarkStreamArchiveConfirmed(ctx context.Context, id string, segment streamlog.Segment) error {
	if p.DB == nil {
		return errors.New("stream discovery archive confirmation needs DB")
	}
	if err := validateStreamProjectionPolicy(segment); err != nil {
		return err
	}
	if hasSegmentKeyedPassiveEvent(segment) && !isSegmentKeyedPassiveSegment(segment) {
		return streamlog.ErrContentConflict
	}
	if isSegmentKeyedPassiveSegment(segment) {
		return p.confirmStream3Archive(ctx, id, segment)
	}
	if hasSegmentKeyedDeviceEvent(segment) && !isSegmentKeyedDeviceSegment(segment) {
		return streamlog.ErrContentConflict
	}
	if isSegmentKeyedDeviceSegment(segment) {
		return p.confirmStream4Archive(ctx, id, segment)
	}
	if isCompactPassiveSegment(segment) || segment.Source == "device-signals" {
		var mode, epoch, source, path, hash string
		var file sql.NullString
		var start, end sql.NullInt64
		var count int
		err := p.DB.QueryRowContext(ctx, `SELECT archive_receipt_mode,epoch,source_kind,source_path,content_sha256,
 source_file_id,source_start_offset,source_end_offset,event_count
 FROM stream_projection_segments WHERE segment_id=$1`, id).
			Scan(&mode, &epoch, &source, &path, &hash, &file, &start, &end, &count)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("stream archive projection marker missing: %w", streamlog.ErrUnconfirmed)
		}
		if err != nil {
			return err
		}
		if mode == "segment" || mode == "manifest" {
			prepared, err := prepareStreamDiscovery(segment)
			if err != nil {
				return err
			}
			if len(prepared) == 0 {
				return ErrUnsupportedStreamProjection
			}
			if epoch != segment.Epoch || source != segment.Source || path != segment.SourcePath ||
				hash != streamProjectionSegmentHash(segment, prepared) || count != len(prepared) ||
				!file.Valid || file.String != segment.FileID || !start.Valid || start.Int64 != segment.StartOffset ||
				!end.Valid || end.Int64 != segment.EndOffset {
				return streamlog.ErrContentConflict
			}
			if mode == "manifest" {
				if err := p.verifyStreamManifestArchive(ctx, id, segment, prepared); err != nil {
					return err
				}
			}
			// Projection inserted the event receipts or the manifest and key
			// locators in the same transaction as the marker. The final witness
			// follows all durable lanes.
			return nil
		}
		if mode != "event" {
			return streamlog.ErrContentConflict
		}
	}
	items, err := prepareStreamArchiveReceipts(segment)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return ErrUnsupportedStreamProjection
	}
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Stable lock order also makes overlapping recovery segments safe. All
	// receipts commit together; a missing/conflicting one keeps the journal.
	sort.Slice(items, func(i, j int) bool {
		if items[i].Scope != items[j].Scope {
			return items[i].Scope < items[j].Scope
		}
		return items[i].Key < items[j].Key
	})
	type receiptKey struct {
		Ordinal int    `json:"ordinal"`
		Scope   string `json:"scope_id"`
		Key     string `json:"event_key"`
		Hash    string `json:"content_sha256"`
	}
	keys := make([]receiptKey, 0, len(items))
	for ordinal, r := range items {
		keys = append(keys, receiptKey{ordinal, r.Scope, r.Key, r.Hash})
	}
	raw, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	var matched int
	query := confirmStreamArchiveReceiptsSQL
	if isCompactPassiveSegment(segment) {
		query = confirmStreamArchiveCompactReceiptsSQL
	}
	if err := tx.QueryRowContext(ctx, query, segment.Epoch, raw).Scan(&matched); err != nil {
		return err
	}
	if matched != len(items) {
		return fmt.Errorf("stream archive confirmation missing receipt: %w", streamlog.ErrUnconfirmed)
	}
	return tx.Commit()
}

// Kept in the compatible reader release so an unfinished manifest segment
// can still be finalized after rolling back the writer release.
func (p StreamDiscoveryProjector) verifyStreamManifestArchive(ctx context.Context, id string, segment streamlog.Segment, prepared []streamPreparedDiscovery) error {
	if segment.ArchiveMonth != segment.AcceptedAt.UTC().Format("200601") {
		return streamlog.ErrContentConflict
	}
	type locator struct {
		Scope   string `json:"scope_id"`
		Key     string `json:"event_key"`
		Hash    string `json:"content_sha256"`
		Ordinal int    `json:"ordinal"`
	}
	keys := make([]locator, len(prepared))
	for ordinal, item := range prepared {
		keys[ordinal] = locator{item.Receipt.Scope, item.Receipt.Key, item.Receipt.Hash, ordinal}
	}
	raw, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	var month, layout string
	var results, matched int
	ledger := "stream_discovery_event_keys_compact"
	keyHashPredicate := " AND k.key_hash=sentinel_stream_discovery_key_hash($2,v.scope_id,v.event_key)"
	priorSource := "passive-discovery"
	manifestScheme := "stream2"
	extraWitness := ""
	args := []any{id, segment.Epoch, raw, streamAcceptedMonth(segment.AcceptedAt)}
	if segment.Source == "device-signals" {
		if streamlog.SourceSegmentID(segment) != id || segment.FileID == "" || segment.SourcePath == "" ||
			segment.StartOffset < 0 || segment.EndOffset <= segment.StartOffset || !segment.RawIsStandardEvents {
			return streamlog.ErrContentConflict
		}
		ledger = "stream_discovery_event_keys"
		keyHashPredicate = ""
		priorSource = "device-signals"
		manifestScheme = "device-signals"
		extraWitness = ` AND EXISTS(SELECT 1 FROM stream_projection_segments current
  WHERE current.segment_id=m.segment_id AND current.source_generation=$5)`
		args = append(args, int64(segment.SourceGeneration))
	}
	err = p.DB.QueryRowContext(ctx, `SELECT m.archive_month,m.body_layout,jsonb_array_length(m.results),
 (SELECT count(*) FROM jsonb_to_recordset($3::jsonb)
  AS v(scope_id text,event_key text,content_sha256 text,ordinal integer)
  JOIN `+ledger+` k
   ON true `+keyHashPredicate+`
   AND k.epoch=$2 AND k.scope_id=v.scope_id AND k.event_key=v.event_key
   AND k.content_sha256=v.content_sha256
  WHERE (k.accepted_month=$4 AND k.receipt_segment_id=m.segment_id AND k.receipt_ordinal=v.ordinal
    AND jsonb_typeof(m.results->v.ordinal)='string' AND m.results->>v.ordinal<>'')
   OR (m.results->v.ordinal='null'::jsonb AND k.receipt_segment_id IS DISTINCT FROM m.segment_id
    AND (EXISTS(SELECT 1 FROM stream_discovery_receipts r
      LEFT JOIN stream_projection_segments sr ON sr.segment_id=r.archive_segment_id
       AND sr.epoch=r.epoch AND sr.archive_receipt_mode IN ('segment','manifest')
      WHERE r.accepted_month=k.accepted_month AND r.epoch=k.epoch
       AND r.scope_id=k.scope_id AND r.event_key=k.event_key
       AND r.content_sha256=k.content_sha256
       AND (r.archive_state='verified'
        OR (r.archive_segment_id IS NULL AND r.archive_state='confirmed')
        OR (r.archive_segment_id IS NOT NULL AND r.archive_state<>'failed'
         AND sr.lanes_finalized_at IS NOT NULL)))
     OR EXISTS(SELECT 1 FROM stream_projection_segments previous
      JOIN stream_discovery_segment_receipt_manifests prior ON prior.segment_id=previous.segment_id
      WHERE previous.segment_id=k.receipt_segment_id AND previous.epoch=k.epoch
       AND previous.source_kind='`+priorSource+`' AND previous.archive_receipt_mode='manifest'
       AND previous.source_file_id IS NOT NULL AND previous.source_file_id<>''
       AND previous.source_start_offset IS NOT NULL
       AND previous.source_end_offset>previous.source_start_offset
       AND previous.lanes_finalized_at IS NOT NULL
       AND prior.archive_month=to_char(k.accepted_month,'YYYYMM')
       AND jsonb_array_length(prior.results)=previous.event_count
       AND k.receipt_ordinal BETWEEN 0 AND previous.event_count-1
       AND jsonb_typeof(prior.results->k.receipt_ordinal)='string'
       AND prior.results->>k.receipt_ordinal<>''))))
 FROM stream_discovery_segment_receipt_manifests m
 WHERE m.segment_id=$1 AND m.key_scheme='`+manifestScheme+`'`+extraWitness, args...).Scan(&month, &layout, &results, &matched)
	if errors.Is(err, sql.ErrNoRows) {
		return streamlog.ErrUnconfirmed
	}
	if err != nil {
		return err
	}
	if month != segment.ArchiveMonth || layout != segment.BodyLayout || results != len(prepared) || matched != len(prepared) {
		return streamlog.ErrContentConflict
	}
	return nil
}

type streamRiskDirtySubject struct {
	Sensor   string    `json:"sensor_id"`
	Type     string    `json:"subject_type"`
	ID       string    `json:"subject_id"`
	Observed time.Time `json:"observed_at"`
	// A mixed source or a fresh packet observation must still wake this key.
	PacketOnly bool `json:"packet_only"`
}

func streamRiskDirtySubjects(events []normalized.Event) (map[string]streamRiskDirtySubject, error) {
	subjects := map[string]streamRiskDirtySubject{}
	for _, event := range events {
		if !evidence.StreamRiskFeatureEligible(event) {
			continue
		}
		sensor := str(event.Observer, "sensor_id")
		observed, err := time.Parse(time.RFC3339Nano, event.Timestamp)
		if sensor == "" || err != nil {
			return nil, errors.New("risk feature subject lacks sensor or observation time")
		}
		for _, subject := range []streamRiskDirtySubject{{Sensor: sensor, Type: "ip", ID: str(event.Subject, "ip"), Observed: observed.UTC(), PacketOnly: event.Source == "packet-sidecar"}, {Sensor: sensor, Type: "account", ID: str(event.Subject, "account_id"), Observed: observed.UTC(), PacketOnly: event.Source == "packet-sidecar"}} {
			if subject.ID == "" {
				continue
			}
			key := subject.Sensor + "\x00" + subject.Type + "\x00" + subject.ID
			if prior, found := subjects[key]; found {
				subject.PacketOnly = subject.PacketOnly && prior.PacketOnly
				if prior.Observed.After(subject.Observed) {
					subject.Observed = prior.Observed
				}
			}
			subjects[key] = subject
		}
	}
	return subjects, nil
}

// A confirmed stream segment wakes only the subjects it touched. Repeating a
// segment after a crash does not create another dirty generation.
func (p StreamDiscoveryProjector) MarkStreamRiskSubjectsDirty(ctx context.Context, id string, segment streamlog.Segment) error {
	subjects, err := streamRiskDirtySubjects(segment.Events)
	if err != nil {
		return err
	}
	if len(subjects) == 0 {
		return nil
	}
	if id == "" || segment.Epoch == "" || segment.AcceptedAt.IsZero() {
		return errors.New("risk feature receipt lacks fixed segment identity")
	}
	body, err := json.Marshal(segment.Events)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	rows := make([]streamRiskDirtySubject, 0, len(subjects))
	for _, subject := range subjects {
		rows = append(rows, subject)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Sensor != rows[j].Sensor {
			return rows[i].Sensor < rows[j].Sensor
		}
		if rows[i].Type != rows[j].Type {
			return rows[i].Type < rows[j].Type
		}
		return rows[i].ID < rows[j].ID
	})
	raw, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	lastSensor := ""
	for _, subject := range rows {
		if subject.Sensor == lastSensor {
			continue
		}
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('stream-risk-fresh-cutover'),hashtext($1))`, subject.Sensor); err != nil {
			return err
		}
		lastSensor = subject.Sensor
	}
	var inserted string
	err = tx.QueryRowContext(ctx, `INSERT INTO risk_feature_segment_receipts(segment_id,segment_sha256,source_epoch,accepted_at)
 VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING segment_id`, id, digest, segment.Epoch, segment.AcceptedAt).Scan(&inserted)
	if errors.Is(err, sql.ErrNoRows) {
		var existing string
		if err := tx.QueryRowContext(ctx, `SELECT segment_sha256 FROM risk_feature_segment_receipts WHERE segment_id=$1`, id).Scan(&existing); err != nil {
			return err
		}
		if existing != digest {
			return streamlog.ErrContentConflict
		}
		return tx.Commit()
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `WITH candidates AS MATERIALIZED (
 SELECT r.sensor_id,r.subject_type,r.subject_id,r.observed_at,
        (r.packet_only AND p.sensor_id IS NOT NULL
         AND (c.accepted_after IS NULL OR $2::timestamptz>=c.accepted_after)
         AND r.observed_at<statement_timestamp()-make_interval(secs=>p.safe_skip_seconds)
         AND current_state.subject_id IS NULL) AS skip_old,
        p.safe_skip_seconds
 FROM jsonb_to_recordset($1::jsonb) AS r(sensor_id text,subject_type text,subject_id text,observed_at timestamptz,packet_only boolean)
 LEFT JOIN stream_risk_window_policies p
   ON p.sensor_id=r.sensor_id AND p.lease_until>statement_timestamp()
 -- Fresh cutovers are immutable generations, so a sensor may have many rows.
 -- Joining all of them duplicates an UPSERT key within this one statement.
 LEFT JOIN LATERAL (
   SELECT max(accepted_after) AS accepted_after
   FROM stream_risk_fresh_cutovers WHERE sensor_id=r.sensor_id
 ) c ON true
 LEFT JOIN stream_risk_current current_state
   ON current_state.sensor_id=r.sensor_id AND current_state.subject_type=r.subject_type
  AND current_state.subject_id=r.subject_id
), queued AS (
 INSERT INTO risk_feature_dirty_subjects(sensor_id,subject_type,subject_id,generation,last_observed_at)
 SELECT r.sensor_id,r.subject_type,r.subject_id,nextval('risk_feature_dirty_generation'),r.observed_at
 FROM candidates r
 WHERE NOT r.skip_old
   AND NOT EXISTS (SELECT 1 FROM stream_risk_fresh_cutovers c
                   WHERE c.sensor_id=r.sensor_id AND $2::timestamptz<c.accepted_after)
 ORDER BY r.sensor_id,r.subject_type,r.subject_id
 ON CONFLICT(sensor_id,subject_type,subject_id) DO UPDATE
 SET generation=CASE WHEN risk_feature_dirty_subjects.claimed_generation IS NOT NULL
                     THEN nextval('risk_feature_dirty_generation')
                     ELSE risk_feature_dirty_subjects.generation END,
     last_dirty_at=now(),
     last_observed_at=GREATEST(risk_feature_dirty_subjects.last_observed_at,EXCLUDED.last_observed_at)
 -- A pending generation already covers duplicate or late observations. Its
 -- first claim order and latest observed instant do not change; avoid a WAL
 -- and index rewrite. Once claimed, every new segment must mint a generation
 -- even when its observed instant is unchanged (correction or withdrawal).
 WHERE risk_feature_dirty_subjects.claimed_generation IS NOT NULL
    OR EXCLUDED.last_observed_at>risk_feature_dirty_subjects.last_observed_at
 RETURNING subject_id
)
UPDATE risk_feature_segment_receipts
 SET skipped_old_subjects=(SELECT count(*) FROM candidates WHERE skip_old),
     skipped_old_max_window_seconds=(SELECT max(safe_skip_seconds) FROM candidates WHERE skip_old)
 WHERE segment_id=$3 AND EXISTS (SELECT 1 FROM candidates WHERE skip_old)`, raw, segment.AcceptedAt.UTC(), id)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (p StreamDiscoveryProjector) ReconcileStreamProjection(ctx context.Context, id string, segment streamlog.Segment) error {
	if p.DB == nil || id == "" || segment.ArchiveMonth == "" {
		return errors.New("stream discovery projector needs DB, segment ID and archive month")
	}
	if err := validateStreamProjectionPolicy(segment); err != nil {
		return err
	}
	for _, event := range segment.Events {
		if event.Type == "identity" || event.Type == "risk" || event.Type == "router" {
			return fmt.Errorf("%s: %w", event.Type, ErrUnsupportedStreamProjection)
		}
	}
	prepared, err := prepareStreamDiscovery(segment)
	if err != nil {
		return err
	}
	if len(prepared) == 0 {
		return ErrUnsupportedStreamProjection
	}
	if hasSegmentKeyedPassiveEvent(segment) && !isSegmentKeyedPassiveSegment(segment) {
		return streamlog.ErrContentConflict
	}
	if isSegmentKeyedPassiveSegment(segment) {
		return p.projectPreparedStreamSegment(ctx, id, segment, prepared)
	}
	if hasSegmentKeyedDeviceEvent(segment) && !isSegmentKeyedDeviceSegment(segment) {
		return streamlog.ErrContentConflict
	}
	if isSegmentKeyedDeviceSegment(segment) {
		return p.projectPreparedStreamSegment(ctx, id, segment, prepared)
	}
	// This marker is inserted in the same transaction as the projection. A
	// visible matching row proves that transaction committed, including the
	// receipts; a missing row may still race an in-flight transaction, so the
	// ordinary idempotent insertion remains the authority for that case.
	var prior string
	err = p.DB.QueryRowContext(ctx, `SELECT content_sha256 FROM stream_projection_segments WHERE segment_id=$1`, id).Scan(&prior)
	if err == nil {
		if prior != streamProjectionSegmentHash(segment, prepared) {
			return streamlog.ErrContentConflict
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return p.projectPreparedStreamSegment(ctx, id, segment, prepared)
}

func (p StreamDiscoveryProjector) ProjectStreamSegment(ctx context.Context, id string, segment streamlog.Segment) error {
	validationStarted := time.Now()
	if p.DB == nil || id == "" || segment.ArchiveMonth == "" {
		return errors.New("stream discovery projector needs DB, segment ID and archive month")
	}
	if err := validateStreamProjectionPolicy(segment); err != nil {
		return err
	}
	for _, event := range segment.Events {
		if event.Type == "identity" || event.Type == "risk" || event.Type == "router" {
			return fmt.Errorf("%s: %w", event.Type, ErrUnsupportedStreamProjection)
		}
	}
	prepared, err := prepareStreamDiscovery(segment)
	if err != nil {
		return err
	}
	if len(prepared) == 0 {
		return ErrUnsupportedStreamProjection
	}
	if elapsed := time.Since(validationStarted); elapsed >= 100*time.Millisecond {
		log.Printf("stream projection stage segment=%s events=%d stage=validate seconds=%.3f", id, len(segment.Events), elapsed.Seconds())
	}
	return p.projectPreparedStreamSegment(ctx, id, segment, prepared)
}

// prepared was validated by ProjectStreamSegment or ReconcileStreamProjection.
// A missing committed marker reuses it instead of adapting all events again.
func (p StreamDiscoveryProjector) projectPreparedStreamSegment(ctx context.Context, id string, segment streamlog.Segment, prepared []streamPreparedDiscovery) error {
	stage, stageStarted := "begin_tx", time.Now()
	mark := func(next string) {
		if elapsed := time.Since(stageStarted); elapsed >= 100*time.Millisecond {
			log.Printf("stream projection stage segment=%s events=%d stage=%s seconds=%.3f", id, len(segment.Events), stage, elapsed.Seconds())
		}
		stage, stageStarted = next, time.Now()
	}
	defer mark("done")

	passiveSegmentKeyed := isSegmentKeyedPassiveSegment(segment)
	deviceSegmentKeyed := isSegmentKeyedDeviceSegment(segment)
	segmentKeyed := passiveSegmentKeyed || deviceSegmentKeyed
	if hasSegmentKeyedPassiveEvent(segment) && !passiveSegmentKeyed || hasSegmentKeyedDeviceEvent(segment) && !deviceSegmentKeyed {
		return streamlog.ErrContentConflict
	}
	if passiveSegmentKeyed {
		if err := verifyStream3PreparedSegment(id, segment, prepared); err != nil {
			return err
		}
	}
	if deviceSegmentKeyed {
		if err := verifyStream4PreparedSegment(id, segment, prepared); err != nil {
			return err
		}
	}
	segmentHash := streamProjectionSegmentHash(segment, prepared)
	month := streamAcceptedMonth(segment.AcceptedAt)
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	mark("insert_segment")
	// A journal-backed segment has a fixed source position. Older direct
	// projections without one remain readable but cannot gain a finalization
	// witness or later qualify for a retention proof.
	var sourceFile, sourceStart, sourceEnd any
	if segment.FileID != "" && segment.StartOffset >= 0 && segment.EndOffset > segment.StartOffset {
		sourceFile, sourceStart, sourceEnd = segment.FileID, segment.StartOffset, segment.EndOffset
	}
	compactPassive := isCompactPassiveSegment(segment)
	mode := "event"
	if p.SegmentArchiveReceipts && compactPassive && sourceFile != nil {
		mode = "segment"
	}
	if p.ReceiptManifestWrites && mode == "segment" && p.CompactOnly &&
		segment.ArchiveMonth == segment.AcceptedAt.UTC().Format("200601") {
		mode = "manifest"
	}
	deviceManifest := false
	deviceManifestReason := "writer_disabled"
	legacyDeviceKeys := true
	for _, item := range prepared {
		if !strings.HasPrefix(item.Receipt.Key, segment.Epoch+":stream-") {
			legacyDeviceKeys = false
			break
		}
	}
	if p.DeviceSignalManifestWrites && segment.Source == "device-signals" {
		switch {
		case !segment.RawIsStandardEvents:
			deviceManifestReason = "raw_not_standard_events"
		case !legacyDeviceKeys:
			deviceManifestReason = "event_key_scheme_mismatch"
		case sourceFile == nil:
			deviceManifestReason = "source_span_missing"
		case len(prepared) > streamlog.MaxPassiveSegmentEvents:
			deviceManifestReason = "segment_event_budget_exceeded"
		case segment.SourceGeneration > math.MaxInt64:
			deviceManifestReason = "source_generation_out_of_range"
		case segment.ArchiveMonth != segment.AcceptedAt.UTC().Format("200601"):
			deviceManifestReason = "archive_month_mismatch"
		case streamlog.SourceSegmentID(segment) != id:
			deviceManifestReason = "source_segment_id_mismatch"
		default:
			deviceManifest = true
			deviceManifestReason = "eligible"
		}
	}
	if deviceManifest {
		mode = "manifest"
	}
	if segmentKeyed {
		mode = "manifest"
	}
	if segment.Source == "device-signals" {
		log.Printf("stream projection receipt segment=%s source=%s mode=%s reason=%s events=%d projected=%d",
			id, segment.Source, mode, deviceManifestReason, len(segment.Events), len(prepared))
	}
	shadowID := ""
	if (p.ReceiptManifestShadow && compactPassive && sourceFile != nil) || mode == "manifest" {
		shadowID = id
	}
	insertSQL := `INSERT INTO stream_projection_segments(segment_id,epoch,source_kind,source_path,content_sha256,accepted_at,event_count,source_file_id,source_start_offset,source_end_offset,archive_receipt_mode)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING`
	insertArgs := []any{id, segment.Epoch, segment.Source, segment.SourcePath, segmentHash, segment.AcceptedAt, len(prepared), sourceFile, sourceStart, sourceEnd, mode}
	if segmentKeyed {
		scheme := "stream3"
		if deviceSegmentKeyed {
			scheme = "stream4"
		}
		insertSQL = `INSERT INTO stream_projection_segments(segment_id,epoch,source_kind,source_path,content_sha256,accepted_at,event_count,source_file_id,source_start_offset,source_end_offset,archive_receipt_mode,passive_key_scheme,source_generation)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'` + scheme + `',$12) ON CONFLICT DO NOTHING`
		insertArgs = append(insertArgs, int64(segment.SourceGeneration))
	} else if deviceManifest {
		insertSQL = `INSERT INTO stream_projection_segments(segment_id,epoch,source_kind,source_path,content_sha256,accepted_at,event_count,source_file_id,source_start_offset,source_end_offset,archive_receipt_mode,passive_key_scheme,source_generation)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'legacy',$12) ON CONFLICT DO NOTHING`
		insertArgs = append(insertArgs, int64(segment.SourceGeneration))
	}
	result, err := tx.ExecContext(ctx, insertSQL, insertArgs...)
	if err != nil {
		return err
	}
	mark("reserve_keys")
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 0 {
		var prior string
		if segmentKeyed {
			var scheme string
			var generation int64
			if err := tx.QueryRowContext(ctx, `SELECT content_sha256,passive_key_scheme,source_generation FROM stream_projection_segments WHERE segment_id=$1 FOR UPDATE`, id).
				Scan(&prior, &scheme, &generation); err != nil {
				return err
			}
			want := "stream3"
			if deviceSegmentKeyed {
				want = "stream4"
			}
			if scheme != want || generation != int64(segment.SourceGeneration) {
				return streamlog.ErrContentConflict
			}
		} else if segment.Source == "device-signals" && p.DeviceSignalManifestWrites {
			var persistedMode string
			if err := tx.QueryRowContext(ctx, `SELECT content_sha256,archive_receipt_mode FROM stream_projection_segments WHERE segment_id=$1 FOR UPDATE`, id).
				Scan(&prior, &persistedMode); err != nil {
				return err
			}
			log.Printf("stream projection receipt existing segment=%s source=%s persisted_mode=%s candidate_mode=%s",
				id, segment.Source, persistedMode, mode)
		} else {
			if err := tx.QueryRowContext(ctx, `SELECT content_sha256 FROM stream_projection_segments WHERE segment_id=$1 FOR UPDATE`, id).Scan(&prior); err != nil {
				return err
			}
		}
		if prior != segmentHash {
			return streamlog.ErrContentConflict
		}
		return tx.Commit()
	}
	var freshKeys map[string]bool
	if segmentKeyed {
		freshKeys = make(map[string]bool, len(prepared))
		for _, item := range prepared {
			freshKeys[item.Receipt.Scope+"\x00"+item.Receipt.Key] = true
		}
	} else if compactPassive {
		freshKeys, err = reserveStreamDiscoveryCompactKeys(ctx, tx, segment.Epoch, month, prepared, !p.CompactOnly, shadowID)
	} else {
		if deviceManifest {
			freshKeys, err = reserveStreamDiscoveryKeys(ctx, tx, segment.Epoch, month, prepared, id)
		} else {
			freshKeys, err = reserveStreamDiscoveryKeys(ctx, tx, segment.Epoch, month, prepared)
		}
	}
	if err != nil {
		return err
	}
	mark("lock_devices")
	fresh := make([]streamPreparedDiscovery, 0, len(prepared))
	for _, item := range prepared {
		key := item.Receipt.Scope + "\x00" + item.Receipt.Key
		if !freshKeys[key] {
			continue
		}
		fresh = append(fresh, item)
	}
	if mode == "segment" && len(fresh) != len(prepared) {
		// Replayed keys can belong to an older segment. Their receipts cannot
		// be covered by this segment's witness, so use event confirmation.
		mode = "event"
		if _, err := tx.ExecContext(ctx, `UPDATE stream_projection_segments SET archive_receipt_mode='event' WHERE segment_id=$1`, id); err != nil {
			return err
		}
	}
	if len(fresh) == 0 {
		if shadowID != "" {
			mark("write_manifest")
			var omitted []streamPreparedDiscovery
			if mode == "manifest" {
				omitted = []streamPreparedDiscovery{}
			}
			if err := writeStreamReceiptManifest(ctx, tx, shadowID, segment, prepared, fresh, omitted); err != nil {
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		if p.ObserveWrite != nil {
			p.ObserveWrite(StreamProjectionWriteStats{Source: segment.Source, Epoch: segment.Epoch, Events: len(segment.Events)})
		}
		return nil
	}
	for index := range fresh {
		if packetNeighborFactArchiveOnly(fresh[index].Fact) {
			fresh[index].HasFact = false
		}
	}
	keys := make([]string, 0)
	seenDevices := map[string]bool{}
	for _, item := range fresh {
		if item.HasFact && !seenDevices[item.Fact.Device] {
			seenDevices[item.Fact.Device] = true
			keys = append(keys, item.Fact.Device)
		}
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(device_key,9184))
 FROM (SELECT unnest($1::text[]) AS device_key ORDER BY device_key) ordered`, keys); err != nil {
			return err
		}
	}
	mark("load_fact_versions")
	versions, err := loadStreamFactVersions(ctx, tx, segment.Epoch, fresh)
	if err != nil {
		return err
	}
	mark("merge_facts")
	factWrites := map[string]streamDiscoveryFact{}
	repeatCandidates := map[string]streamRepeatStateSkip{}
	repeatBlocked := map[string]bool{}
	dirty := newStreamRecognitionDirty()
	deferredDirty := newStreamRecognitionDirty()
	newFactCounts := map[string]int{}
	changedDevices := map[string]bool{}
	changes := make([]streamDiscoveryChange, 0)
	for index := range fresh {
		item := &fresh[index]
		if !item.HasFact {
			continue
		}
		identity := item.Fact.Device + "\x00" + item.Fact.Key
		prior, hasPrior := versions[identity]
		var priorPtr *streamDiscoveryFact
		if hasPrior {
			priorPtr = &prior
		}
		decision := mergeStreamDiscoveryFact(priorPtr, item.Fact)
		item.Receipt.Result = decision.Result
		item.Fact.EvidenceEvent = decision.EvidenceEvent
		if !decision.WriteFact {
			continue
		}
		material := streamFactRowMaterial(priorPtr, item.Fact)
		if hasPrior && prior.FirstObserved.Before(item.Fact.FirstObserved) {
			item.Fact.FirstObserved = prior.FirstObserved
		}
		// Same-hash address heartbeats keep their receipt. The fact row is
		// rewritten only for a semantic change, a shorter lease, or a lease
		// extended by at least five minutes. Device current state stays on
		// the last material summary and is rebuilt when that lease comes due.
		ordinaryRepeat := decision.Result == "repeat_observation" && passiveStreamNetworkType(item.Fact) == "" && (priorPtr == nil || passiveStreamNetworkType(*priorPtr) == "")
		if !material {
			continue
		}
		// The fact key predates capture-scope partitioning. When the same key
		// moves to a new scope, it is a new member of that scope's summary.
		if !hasPrior || prior.Scope != item.Fact.Scope {
			newFactCounts[item.Fact.Device]++
		}
		if candidate, ok := streamRepeatStateCandidate(priorPtr, item.Fact, decision); ok && !ordinaryRepeat && !repeatBlocked[item.Fact.Device] {
			if accumulated, exists := repeatCandidates[item.Fact.Device]; exists {
				if accumulated.Scope != candidate.Scope || accumulated.IP != candidate.IP {
					repeatBlocked[item.Fact.Device] = true
					delete(repeatCandidates, item.Fact.Device)
				} else {
					if candidate.FirstObserved.Before(accumulated.FirstObserved) {
						accumulated.FirstObserved = candidate.FirstObserved
					}
					if candidate.LastObserved.After(accumulated.LastObserved) {
						accumulated.LastObserved = candidate.LastObserved
					}
					if candidate.ValidUntil.After(accumulated.ValidUntil) {
						accumulated.ValidUntil = candidate.ValidUntil
					}
					repeatCandidates[item.Fact.Device] = accumulated
				}
			} else {
				repeatCandidates[item.Fact.Device] = candidate
			}
		} else {
			repeatBlocked[item.Fact.Device] = true
			delete(repeatCandidates, item.Fact.Device)
		}
		versions[identity] = item.Fact
		factWrites[identity] = item.Fact
		routeRecognitionWake(dirty, deferredDirty, priorPtr, item.Fact, decision)
		if !ordinaryRepeat {
			changedDevices[item.Fact.Device] = true
		}
		if decision.VisibleChanged {
			before := ""
			if hasPrior {
				before = prior.SemanticHash
			}
			changes = append(changes, streamDiscoveryChange{Epoch: segment.Epoch, Device: item.Fact.Device, Event: item.Fact.Event, Accepted: segment.AcceptedAt, Observed: item.Fact.Observed, Kind: decision.Result, BeforeHash: before, AfterHash: item.Fact.SemanticHash, BodyRef: streamDiscoveryBodyRef(segment, item.Receipt)})
		}
	}
	mark("write_facts")
	var factRows int64
	if err := writeStreamDiscoveryFactsCount(ctx, tx, factWrites, &factRows); err != nil {
		return err
	}
	mark("write_changes")
	if err := writeStreamDiscoveryChanges(ctx, tx, changes); err != nil {
		return err
	}
	omitted := []streamPreparedDiscovery(nil)
	receipts := fresh
	if mode == "manifest" {
		if deviceManifest || deviceSegmentKeyed {
			receipts = nil
			omitted = fresh
		} else {
			freshDiagnostics, err := streamManifestFreshDiagnostics(ctx, tx, segment.AcceptedAt)
			if err != nil {
				return err
			}
			receipts, omitted = splitStreamManifestReceipts(fresh, freshDiagnostics)
		}
	}
	if len(receipts) != 0 {
		mark("write_receipts")
		if err := writeStreamDiscoveryReceipts(ctx, tx, month, segment, id, mode, receipts); err != nil {
			return err
		}
	}
	if shadowID != "" {
		mark("write_manifest")
		if err := writeStreamReceiptManifest(ctx, tx, shadowID, segment, prepared, fresh, omitted); err != nil {
			return err
		}
	}
	// The result-version lock lasts until commit. Persist evidence before
	// acquiring it so history/index/receipt I/O cannot serialize unrelated
	// device publishers. A later publication failure still rolls back all
	// evidence in this transaction. Keep publication before recognition jobs
	// to preserve the lock order used by already running expiry workers.
	mark("publish_state")
	stateKeys := make([]string, 0, len(changedDevices))
	for key := range changedDevices {
		stateKeys = append(stateKeys, key)
	}
	sort.Strings(stateKeys)
	var stateRows int64
	if err := publishStreamStateAndRecognitionCountWithRepeats(ctx, tx, segment.Epoch, stateKeys, newFactCounts, repeatCandidates, dirty, deferredDirty, &stateRows); err != nil {
		return err
	}
	mark("commit")
	if err := tx.Commit(); err != nil {
		return err
	}
	if p.ObserveWrite != nil {
		p.ObserveWrite(StreamProjectionWriteStats{Source: segment.Source, Epoch: segment.Epoch, Events: len(segment.Events), FreshEvents: len(fresh), FactRows: factRows, StateRows: stateRows})
	}
	return nil
}

func packetNeighborFactArchiveOnly(fact streamDiscoveryFact) bool {
	switch fact.Protocol {
	case "arp", "ndp", "ttl", "hop_limit":
	default:
		return false
	}
	return strings.HasPrefix(fact.Source, "packet-sidecar")
}

func streamAcceptedMonth(at time.Time) time.Time {
	at = at.UTC()
	return time.Date(at.Year(), at.Month(), 1, 0, 0, 0, 0, time.UTC)
}

func streamReceiptList(items []streamPreparedDiscovery) []streamDiscoveryReceipt {
	out := make([]streamDiscoveryReceipt, 0, len(items))
	for _, item := range items {
		out = append(out, item.Receipt)
	}
	return out
}

func streamProjectionSegmentHash(segment streamlog.Segment, prepared []streamPreparedDiscovery) string {
	return contentHash(struct {
		Epoch, Source, Path, File, RawSHA string
		BodyLayout                        string `json:"body_layout,omitempty"`
		ProjectionPolicy                  string `json:"projection_responsibility,omitempty"`
		Start, End                        int64
		Events                            []streamDiscoveryReceipt
	}{segment.Epoch, segment.Source, segment.SourcePath, segment.FileID, segment.RawSHA256, segment.BodyLayout, segment.ProjectionPolicy, segment.StartOffset, segment.EndOffset, streamReceiptList(prepared)})
}

func validateStreamProjectionPolicy(segment streamlog.Segment) error {
	switch segment.ProjectionPolicy {
	case "", streamlog.ProjectionPolicyFull:
		return nil
	case streamlog.ProjectionPolicySharedOnly:
		// The compatible reader understands the immutable marker, but does not
		// claim state or downstream work has been projected for this mode.
		return ErrUnsupportedStreamProjection
	default:
		return streamlog.ErrContentConflict
	}
}

func streamDiscoveryBodyRef(segment streamlog.Segment, receipt streamDiscoveryReceipt) json.RawMessage {
	fields := map[string]string{"epoch": segment.Epoch, "class": "evidence", "month": segment.ArchiveMonth, "scope": receipt.Scope, "key": receipt.Key, "sha256": receipt.Hash}
	if segment.BodyLayout != "" {
		fields["body_layout"] = segment.BodyLayout
	}
	ref, _ := json.Marshal(fields)
	return ref
}

type streamDiscoveryLookupKey struct {
	Scope string `json:"scope_id"`
	Key   string `json:"event_key"`
}

func loadStreamDiscoveryReceipts(ctx context.Context, tx *sql.Tx, epoch string, items []streamPreparedDiscovery) (map[string]string, error) {
	input := make([]streamDiscoveryLookupKey, 0, len(items))
	for _, item := range items {
		input = append(input, streamDiscoveryLookupKey{Scope: item.Receipt.Scope, Key: item.Receipt.Key})
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT r.scope_id,r.event_key,r.content_sha256
 FROM stream_discovery_event_keys r
 JOIN jsonb_to_recordset($2::jsonb) AS v(scope_id text,event_key text) USING(scope_id,event_key)
 WHERE r.epoch=$1`, epoch, raw)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]string, len(items))
	for rows.Next() {
		var scope, key, hash string
		if err := rows.Scan(&scope, &key, &hash); err != nil {
			return nil, err
		}
		result[scope+"\x00"+key] = hash
	}
	return result, rows.Err()
}

func isCompactPassiveSegment(segment streamlog.Segment) bool {
	if segment.Source != "passive-discovery" || len(segment.Events) == 0 {
		return false
	}
	count := 0
	for _, event := range segment.Events {
		if !normalized.IsDiscoveryProjectionEvent(event) {
			continue
		}
		count++
		if !strings.HasPrefix(event.EventID, "stream2-") {
			return false
		}
	}
	return count > 0
}

// The compact ledger has one 32-byte primary index entry per key. Its row
// retains the complete identity so a digest collision fails closed rather
// than accepting a different event. The compatibility version also writes
// the old ledger in the same transaction for its rollback release.
func reserveStreamDiscoveryCompactKeys(ctx context.Context, tx *sql.Tx, epoch string, month time.Time, items []streamPreparedDiscovery, dualWrite bool, receiptSegmentID string) (map[string]bool, error) {
	query := `INSERT INTO stream_discovery_event_keys_compact(key_hash,epoch,scope_id,event_key,content_sha256,accepted_month,first_accepted_at)
	 SELECT sentinel_stream_discovery_key_hash($1,v.scope_id,v.event_key) AS key_hash,$1,v.scope_id,v.event_key,v.content_sha256,$2,v.accepted_at
	 FROM jsonb_to_recordset($3::jsonb) AS v(scope_id text,event_key text,content_sha256 text,accepted_at timestamptz)
	 ORDER BY key_hash,v.scope_id,v.event_key
	 ON CONFLICT DO NOTHING RETURNING scope_id,event_key,content_sha256`
	var raw []byte
	var err error
	args := []any{epoch, month}
	if receiptSegmentID == "" {
		raw, err = json.Marshal(streamReceiptList(items))
		args = append(args, raw)
	} else {
		type keyInput struct {
			Scope    string    `json:"scope_id"`
			Key      string    `json:"event_key"`
			Hash     string    `json:"content_sha256"`
			Accepted time.Time `json:"accepted_at"`
			Ordinal  int       `json:"ordinal"`
		}
		keys := make([]keyInput, 0, len(items))
		for ordinal, item := range items {
			r := item.Receipt
			keys = append(keys, keyInput{r.Scope, r.Key, r.Hash, r.Accepted, ordinal})
		}
		raw, err = json.Marshal(keys)
		args = append(args, raw, receiptSegmentID)
		query = `INSERT INTO stream_discovery_event_keys_compact(key_hash,epoch,scope_id,event_key,content_sha256,accepted_month,first_accepted_at,receipt_segment_id,receipt_ordinal)
	 SELECT sentinel_stream_discovery_key_hash($1,v.scope_id,v.event_key) AS key_hash,$1,v.scope_id,v.event_key,v.content_sha256,$2,v.accepted_at,$4,v.ordinal
	 FROM jsonb_to_recordset($3::jsonb) AS v(scope_id text,event_key text,content_sha256 text,accepted_at timestamptz,ordinal integer)
	 ORDER BY key_hash,v.ordinal
	 ON CONFLICT DO NOTHING RETURNING scope_id,event_key,content_sha256`
	}
	if err != nil {
		return nil, err
	}
	// Sort bounded inserts by the compact primary key. The source ordinal
	// remains attached to every manifest locator.
	insertStarted := time.Now()
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	fresh := make(map[string]bool, len(items))
	expected := make(map[string]string, len(items))
	for _, item := range items {
		expected[item.Receipt.Scope+"\x00"+item.Receipt.Key] = item.Receipt.Hash
	}
	for rows.Next() {
		var scope, key, hash string
		if err = rows.Scan(&scope, &key, &hash); err != nil {
			break
		}
		identity := scope + "\x00" + key
		if expected[identity] != hash || fresh[identity] {
			err = streamlog.ErrContentConflict
			break
		}
		fresh[identity] = true
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	if elapsed := time.Since(insertStarted); elapsed >= 100*time.Millisecond {
		log.Printf("stream compact key reservation items=%d inserted=%d insert_seconds=%.3f", len(items), len(fresh), elapsed.Seconds())
	}
	if len(fresh) != len(items) {
		collisions := make([]streamDiscoveryLookupKey, 0, len(items)-len(fresh))
		for _, item := range items {
			if !fresh[item.Receipt.Scope+"\x00"+item.Receipt.Key] {
				collisions = append(collisions, streamDiscoveryLookupKey{Scope: item.Receipt.Scope, Key: item.Receipt.Key})
			}
		}
		collisionRaw, err := json.Marshal(collisions)
		if err != nil {
			return nil, err
		}
		rows, err := tx.QueryContext(ctx, `SELECT k.scope_id,k.event_key,k.content_sha256
 FROM jsonb_to_recordset($2::jsonb) AS v(scope_id text,event_key text)
 JOIN stream_discovery_event_keys_compact k ON k.key_hash=sentinel_stream_discovery_key_hash($1,v.scope_id,v.event_key)
 AND k.epoch=$1 AND k.scope_id=v.scope_id AND k.event_key=v.event_key`, epoch, collisionRaw)
		if err != nil {
			return nil, err
		}
		prior := make(map[string]string, len(collisions))
		for rows.Next() {
			var scope, key, hash string
			if err = rows.Scan(&scope, &key, &hash); err != nil {
				break
			}
			prior[scope+"\x00"+key] = hash
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			identity := item.Receipt.Scope + "\x00" + item.Receipt.Key
			if !fresh[identity] && prior[identity] != item.Receipt.Hash {
				return nil, streamlog.ErrContentConflict
			}
		}
	}
	if dualWrite && len(fresh) > 0 {
		newItems := make([]streamPreparedDiscovery, 0, len(fresh))
		for _, item := range items {
			if fresh[item.Receipt.Scope+"\x00"+item.Receipt.Key] {
				newItems = append(newItems, item)
			}
		}
		legacyFresh, err := reserveStreamDiscoveryKeys(ctx, tx, epoch, month, newItems)
		if err != nil {
			return nil, err
		}
		if len(legacyFresh) != len(newItems) {
			return nil, streamlog.ErrContentConflict
		}
	}
	return fresh, nil
}

// Reserve new keys in the same projection transaction before touching facts.
// The unique ledger already has to probe these keys to enforce idempotency;
// RETURNING removes the extra 1,000 random index lookups on the normal path.
// Only actual conflicts need the prior hash read and can be skipped as replay.
func reserveStreamDiscoveryKeys(ctx context.Context, tx *sql.Tx, epoch string, month time.Time, items []streamPreparedDiscovery, receiptSegmentID ...string) (map[string]bool, error) {
	var input any
	query := `INSERT INTO stream_discovery_event_keys(epoch,scope_id,event_key,content_sha256,accepted_month,first_accepted_at)
 SELECT $1,v.scope_id,v.event_key,v.content_sha256,$2,v.accepted_at
 FROM jsonb_to_recordset($3::jsonb) AS v(scope_id text,event_key text,content_sha256 text,accepted_at timestamptz)
 ON CONFLICT DO NOTHING RETURNING scope_id,event_key,content_sha256`
	args := []any{epoch, month}
	if len(receiptSegmentID) != 0 {
		if len(receiptSegmentID) != 1 || receiptSegmentID[0] == "" {
			return nil, streamlog.ErrContentConflict
		}
		type inputKey struct {
			Scope    string    `json:"scope_id"`
			Key      string    `json:"event_key"`
			Hash     string    `json:"content_sha256"`
			Accepted time.Time `json:"accepted_at"`
			Ordinal  int       `json:"ordinal"`
		}
		keys := make([]inputKey, 0, len(items))
		for ordinal, item := range items {
			keys = append(keys, inputKey{item.Receipt.Scope, item.Receipt.Key, item.Receipt.Hash, item.Receipt.Accepted, ordinal})
		}
		// 按主编排索引 (scope_id, event_key) 升序探测唯一键，减少机械盘随机寻道
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].Scope != keys[j].Scope {
				return keys[i].Scope < keys[j].Scope
			}
			return keys[i].Key < keys[j].Key
		})
		input = keys
		query = `INSERT INTO stream_discovery_event_keys(epoch,scope_id,event_key,content_sha256,accepted_month,first_accepted_at,receipt_segment_id,receipt_ordinal)
 SELECT $1,v.scope_id,v.event_key,v.content_sha256,$2,v.accepted_at,$4,v.ordinal
 FROM jsonb_to_recordset($3::jsonb) AS v(scope_id text,event_key text,content_sha256 text,accepted_at timestamptz,ordinal integer)
 ON CONFLICT DO NOTHING RETURNING scope_id,event_key,content_sha256`
	} else {
		receipts := streamReceiptList(items)
		sort.Slice(receipts, func(i, j int) bool {
			if receipts[i].Scope != receipts[j].Scope {
				return receipts[i].Scope < receipts[j].Scope
			}
			return receipts[i].Key < receipts[j].Key
		})
		input = receipts
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	args = append(args, raw)
	if len(receiptSegmentID) != 0 {
		args = append(args, receiptSegmentID[0])
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	fresh := make(map[string]bool, len(items))
	expected := make(map[string]string, len(items))
	for _, item := range items {
		expected[item.Receipt.Scope+"\x00"+item.Receipt.Key] = item.Receipt.Hash
	}
	for rows.Next() {
		var scope, key, hash string
		if err = rows.Scan(&scope, &key, &hash); err != nil {
			break
		}
		identity := scope + "\x00" + key
		if expected[identity] != hash || fresh[identity] {
			err = streamlog.ErrContentConflict
			break
		}
		fresh[identity] = true
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(fresh) == len(items) {
		return fresh, nil
	}
	collisions := make([]streamPreparedDiscovery, 0, len(items)-len(fresh))
	for _, item := range items {
		if !fresh[item.Receipt.Scope+"\x00"+item.Receipt.Key] {
			collisions = append(collisions, item)
		}
	}
	prior, err := loadStreamDiscoveryReceipts(ctx, tx, epoch, collisions)
	if err != nil {
		return nil, err
	}
	for _, item := range collisions {
		if hash, ok := prior[item.Receipt.Scope+"\x00"+item.Receipt.Key]; !ok || hash != item.Receipt.Hash {
			return nil, streamlog.ErrContentConflict
		}
	}
	return fresh, nil
}

func loadStreamFactVersions(ctx context.Context, tx *sql.Tx, epoch string, items []streamPreparedDiscovery) (map[string]streamDiscoveryFact, error) {
	type keyRow struct {
		Device string `json:"device_key"`
		Fact   string `json:"fact_key"`
	}
	keys := make([]keyRow, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		if !item.HasFact {
			continue
		}
		identity := item.Fact.Device + "\x00" + item.Fact.Key
		if !seen[identity] {
			seen[identity] = true
			keys = append(keys, keyRow{item.Fact.Device, item.Fact.Key})
		}
	}
	result := make(map[string]streamDiscoveryFact, len(keys))
	if len(keys) == 0 {
		return result, nil
	}
	raw, err := json.Marshal(keys)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT f.device_key,f.fact_key,f.scope_id,f.event_key,f.visible_event_key,f.revision,f.first_observed_at,f.observed_at,f.valid_until,f.withdrawn,f.semantic_hash,f.mac,f.recognition_fields,
 f.ip,f.sensor_id,f.site,f.domain,f.vlan,f.vrf,f.interface_name,f.protocol,f.address_binding
 FROM jsonb_to_recordset($2::jsonb) AS v(device_key text,fact_key text)
 JOIN stream_discovery_facts f ON f.epoch=$1 AND f.device_key=v.device_key AND f.fact_key=v.fact_key`, epoch, raw)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var fact streamDiscoveryFact
		var recognitionFields []byte
		if err := rows.Scan(&fact.Device, &fact.Key, &fact.Scope, &fact.Event, &fact.EvidenceEvent, &fact.Revision, &fact.FirstObserved, &fact.Observed, &fact.ValidUntil, &fact.Withdrawn, &fact.SemanticHash, &fact.MAC, &recognitionFields,
			&fact.IP, &fact.Sensor, &fact.Site, &fact.Domain, &fact.VLAN, &fact.VRF, &fact.Interface, &fact.Protocol, &fact.AddressBinding); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(recognitionFields, &fact.RecognitionFields); err != nil {
			return nil, err
		}
		fact.Epoch = epoch
		result[fact.Device+"\x00"+fact.Key] = fact
	}
	return result, rows.Err()
}

func addRecognitionDirtyMACs(changed map[string]bool, previous *streamDiscoveryFact, next streamDiscoveryFact) {
	if len(next.RecognitionFields) > 0 && next.MAC != "" {
		changed[next.MAC] = true
	}
	if previous != nil && len(previous.RecognitionFields) > 0 && previous.MAC != "" {
		changed[previous.MAC] = true
	}
}

func writeStreamDiscoveryFacts(ctx context.Context, tx *sql.Tx, facts map[string]streamDiscoveryFact) error {
	return writeStreamDiscoveryFactsCount(ctx, tx, facts, nil)
}

func writeStreamDiscoveryFactsCount(ctx context.Context, tx *sql.Tx, facts map[string]streamDiscoveryFact, affected *int64) error {
	if len(facts) == 0 {
		return nil
	}
	keys := make([]string, 0, len(facts))
	for key := range facts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	input := make([]streamDiscoveryFact, 0, len(keys))
	for _, key := range keys {
		input = append(input, facts[key])
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO stream_discovery_facts(epoch,device_key,fact_key,scope_id,source_id,protocol,service_instance,event_key,visible_event_key,revision,first_observed_at,observed_at,valid_until,withdrawn,semantic_hash,ip,mac,name,manufacturer,model_name,device_type,candidate_type,candidate_reason,excluded,capabilities,address_binding,sensor_id,site,domain,vlan,vrf,interface_name,recognition_fields)
 SELECT v.epoch,v.device_key,v.fact_key,v.scope_id,v.source_id,v.protocol,v.service_instance,v.event_key,v.visible_event_key,v.revision,v.first_observed_at,v.observed_at,v.valid_until,v.withdrawn,v.semantic_hash,v.ip,v.mac,v.name,v.manufacturer,v.model_name,v.device_type,v.candidate_type,v.candidate_reason,v.excluded,coalesce(v.capabilities,'{}'::text[]),v.address_binding,v.sensor_id,v.site,v.domain,v.vlan,v.vrf,v.interface_name,coalesce(v.recognition_fields,'{}'::jsonb)
 FROM jsonb_to_recordset($1::jsonb) AS v(epoch text,device_key text,fact_key text,scope_id text,source_id text,protocol text,service_instance text,event_key text,visible_event_key text,revision bigint,first_observed_at timestamptz,observed_at timestamptz,valid_until timestamptz,withdrawn boolean,semantic_hash text,ip text,mac text,name text,manufacturer text,model_name text,device_type text,candidate_type text,candidate_reason text,excluded boolean,capabilities text[],address_binding boolean,sensor_id text,site text,domain text,vlan text,vrf text,interface_name text,recognition_fields jsonb)
 ON CONFLICT(epoch,device_key,fact_key) DO UPDATE SET scope_id=EXCLUDED.scope_id,source_id=EXCLUDED.source_id,protocol=EXCLUDED.protocol,service_instance=EXCLUDED.service_instance,event_key=EXCLUDED.event_key,visible_event_key=EXCLUDED.visible_event_key,revision=EXCLUDED.revision,first_observed_at=least(stream_discovery_facts.first_observed_at,EXCLUDED.first_observed_at),observed_at=EXCLUDED.observed_at,valid_until=EXCLUDED.valid_until,withdrawn=EXCLUDED.withdrawn,semantic_hash=EXCLUDED.semantic_hash,ip=EXCLUDED.ip,mac=EXCLUDED.mac,name=EXCLUDED.name,manufacturer=EXCLUDED.manufacturer,model_name=EXCLUDED.model_name,device_type=EXCLUDED.device_type,candidate_type=EXCLUDED.candidate_type,candidate_reason=EXCLUDED.candidate_reason,excluded=EXCLUDED.excluded,capabilities=EXCLUDED.capabilities,address_binding=EXCLUDED.address_binding,sensor_id=EXCLUDED.sensor_id,site=EXCLUDED.site,domain=EXCLUDED.domain,vlan=EXCLUDED.vlan,vrf=EXCLUDED.vrf,interface_name=EXCLUDED.interface_name,recognition_fields=EXCLUDED.recognition_fields
 WHERE ((EXCLUDED.event_key=stream_discovery_facts.event_key AND EXCLUDED.revision>stream_discovery_facts.revision)
 OR (EXCLUDED.event_key<>stream_discovery_facts.event_key AND (EXCLUDED.observed_at,EXCLUDED.event_key)>(stream_discovery_facts.observed_at,stream_discovery_facts.event_key)))
 AND (stream_discovery_facts.semantic_hash IS DISTINCT FROM EXCLUDED.semantic_hash
  OR stream_discovery_facts.address_binding IS DISTINCT FROM EXCLUDED.address_binding
  OR stream_discovery_facts.withdrawn IS DISTINCT FROM EXCLUDED.withdrawn
  OR stream_discovery_facts.scope_id IS DISTINCT FROM EXCLUDED.scope_id
  OR stream_discovery_facts.ip IS DISTINCT FROM EXCLUDED.ip
  OR stream_discovery_facts.mac IS DISTINCT FROM EXCLUDED.mac
  OR stream_discovery_facts.name IS DISTINCT FROM EXCLUDED.name
  OR stream_discovery_facts.manufacturer IS DISTINCT FROM EXCLUDED.manufacturer
  OR stream_discovery_facts.model_name IS DISTINCT FROM EXCLUDED.model_name
  OR stream_discovery_facts.device_type IS DISTINCT FROM EXCLUDED.device_type
  OR stream_discovery_facts.candidate_type IS DISTINCT FROM EXCLUDED.candidate_type
  OR stream_discovery_facts.candidate_reason IS DISTINCT FROM EXCLUDED.candidate_reason
  OR stream_discovery_facts.excluded IS DISTINCT FROM EXCLUDED.excluded
  OR stream_discovery_facts.capabilities IS DISTINCT FROM EXCLUDED.capabilities
  OR stream_discovery_facts.recognition_fields IS DISTINCT FROM EXCLUDED.recognition_fields
  OR stream_discovery_facts.sensor_id IS DISTINCT FROM EXCLUDED.sensor_id
  OR stream_discovery_facts.site IS DISTINCT FROM EXCLUDED.site
  OR stream_discovery_facts.domain IS DISTINCT FROM EXCLUDED.domain
  OR stream_discovery_facts.vlan IS DISTINCT FROM EXCLUDED.vlan
  OR stream_discovery_facts.vrf IS DISTINCT FROM EXCLUDED.vrf
  OR stream_discovery_facts.interface_name IS DISTINCT FROM EXCLUDED.interface_name
  OR stream_discovery_facts.source_id IS DISTINCT FROM EXCLUDED.source_id
  OR stream_discovery_facts.protocol IS DISTINCT FROM EXCLUDED.protocol
  OR stream_discovery_facts.service_instance IS DISTINCT FROM EXCLUDED.service_instance
  OR EXCLUDED.first_observed_at<stream_discovery_facts.first_observed_at
  OR EXCLUDED.valid_until<stream_discovery_facts.valid_until
  OR EXCLUDED.valid_until>=stream_discovery_facts.valid_until+interval '5 minutes'
  OR stream_discovery_facts.device_type IN ('router','gateway','access_point','switch','firewall')
  OR EXCLUDED.device_type IN ('router','gateway','access_point','switch','firewall'))`, raw)
	if err != nil {
		return err
	}
	if affected != nil {
		*affected, err = result.RowsAffected()
	}
	return err
}

func markStreamRecognitionDirty(ctx context.Context, tx *sql.Tx, macs map[string]bool) error {
	if len(macs) == 0 {
		return nil
	}
	values := make([]string, 0, len(macs))
	for mac := range macs {
		values = append(values, mac)
	}
	sort.Strings(values)
	_, err := tx.ExecContext(ctx, `SELECT mark_endpoint_recognition_dirty(e.endpoint_id)
 FROM endpoint_entities e
 JOIN (SELECT DISTINCT lower(mac) AS mac FROM unnest($1::text[]) AS m(mac)) changed
   ON e.primary_mac=changed.mac
 WHERE e.entity_role='endpoint'`, values)
	return err
}

// markStreamRecognitionDirtyNow is the immediate path: the existing dirty
// function handles completed, leased and historical-lane rows, then any realtime
// job that an earlier batch deferred is promoted so the visible change does not
// wait for its original window.
func markStreamRecognitionDirtyNow(ctx context.Context, tx *sql.Tx, macs map[string]bool) error {
	if err := markStreamRecognitionDirty(ctx, tx, macs); err != nil {
		return err
	}
	return promoteDeferredRecognitionJobs(ctx, tx, macs)
}

// promoteDeferredRecognitionJobs makes pending, unclaimed realtime jobs
// claimable now. It only moves not_before, keeping the row's generation and
// queue time; a job that is already claimable or leased is left alone.
func promoteDeferredRecognitionJobs(ctx context.Context, tx *sql.Tx, macs map[string]bool) error {
	if len(macs) == 0 {
		return nil
	}
	values := make([]string, 0, len(macs))
	for mac := range macs {
		values = append(values, mac)
	}
	sort.Strings(values)
	array := "{" + strings.Join(values, ",") + "}"
	_, err := tx.ExecContext(ctx, `UPDATE endpoint_recognition_jobs j
 SET not_before=clock_timestamp()
 FROM endpoint_entities e
 WHERE e.endpoint_id=j.endpoint_id
   AND e.entity_role='endpoint'
   AND e.primary_mac = ANY($1::text[])
   AND j.processed_generation<j.dirty_generation
   AND j.lease_until<=clock_timestamp()
   AND j.lane=0
   AND j.attempts=0
   AND j.last_error=''
   AND j.not_before>clock_timestamp()`, array)
	return err
}

// markStreamRecognitionDirtyDeferred coalesces repeat observations into one
// bounded future run. It mirrors mark_endpoint_recognition_dirty: a pending,
// unclaimed, realtime job is left untouched (same row, same queue time); a
// completed, leased or historical-lane job gets a new generation, is moved to
// the realtime lane and is scheduled after the window. That keeps a renewal
// from being swallowed without rewriting a job that is already waiting.
func markStreamRecognitionDirtyDeferred(ctx context.Context, tx *sql.Tx, macs map[string]bool, delay time.Duration) error {
	if len(macs) == 0 {
		return nil
	}
	values := make([]string, 0, len(macs))
	for mac := range macs {
		values = append(values, mac)
	}
	sort.Strings(values)
	// MACs are lower-case hex with colons, so a text array literal is safe and
	// keeps the statement testable without a driver-specific slice encoding.
	array := "{" + strings.Join(values, ",") + "}"
	_, err := tx.ExecContext(ctx, `INSERT INTO endpoint_recognition_jobs(endpoint_id,dirty_generation,not_before,updated_at)
 SELECT e.endpoint_id,1,clock_timestamp()+make_interval(secs=>$2),now()
 FROM endpoint_entities e
 JOIN (SELECT DISTINCT lower(mac) AS mac FROM unnest($1::text[]) AS m(mac)) changed
   ON e.primary_mac=changed.mac
 WHERE e.entity_role='endpoint'
 ON CONFLICT(endpoint_id) DO UPDATE SET
  dirty_generation=endpoint_recognition_jobs.dirty_generation+1,
  lane=0,
  not_before=clock_timestamp()+make_interval(secs=>$2),
  updated_at=now()
 WHERE endpoint_recognition_jobs.processed_generation>=endpoint_recognition_jobs.dirty_generation
    OR endpoint_recognition_jobs.lease_until>clock_timestamp()
    OR endpoint_recognition_jobs.lane=1`, array, int(delay.Seconds()))
	return err
}

type streamDiscoveryChange struct {
	Epoch      string          `json:"epoch"`
	Device     string          `json:"device_key"`
	Event      string          `json:"event_key"`
	Accepted   time.Time       `json:"accepted_at"`
	Observed   time.Time       `json:"observed_at"`
	Kind       string          `json:"change_kind"`
	BeforeHash string          `json:"before_hash"`
	AfterHash  string          `json:"after_hash"`
	BodyRef    json.RawMessage `json:"body_ref"`
}

func writeStreamDiscoveryChanges(ctx context.Context, tx *sql.Tx, changes []streamDiscoveryChange) error {
	if len(changes) == 0 {
		return nil
	}
	raw, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO stream_discovery_changes(epoch,device_key,event_key,accepted_at,observed_at,change_kind,before_hash,after_hash,body_ref)
 SELECT v.epoch,v.device_key,v.event_key,v.accepted_at,v.observed_at,v.change_kind,v.before_hash,v.after_hash,v.body_ref
 FROM jsonb_to_recordset($1::jsonb) AS v(epoch text,device_key text,event_key text,accepted_at timestamptz,observed_at timestamptz,change_kind text,before_hash text,after_hash text,body_ref jsonb)`, raw)
	return err
}

func writeStreamDiscoveryReceipts(ctx context.Context, tx *sql.Tx, month time.Time, segment streamlog.Segment, id, mode string, items []streamPreparedDiscovery) error {
	type row struct {
		streamDiscoveryReceipt
		BodyRef json.RawMessage       `json:"body_ref"`
		Input   recognitiondiag.Input `json:"recognition_input"`
		Status  string                `json:"recognition_status"`
	}
	input := make([]row, 0, len(items))
	for _, item := range items {
		metadata, status := recognitionInput(item)
		input = append(input, row{item.Receipt, streamDiscoveryBodyRef(segment, item.Receipt), metadata, status})
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return err
	}
	var locator any
	state := "pending"
	if mode == "segment" || mode == "manifest" {
		locator, state = id, "segment"
	}
	result, err := tx.ExecContext(ctx, insertRecognitionReceiptsSQL, month, segment.Epoch, raw, state, locator)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != int64(len(items)) {
		return fmt.Errorf("stream discovery receipt raced with another segment: %w", streamlog.ErrUnconfirmed)
	}
	return nil
}

// The manifest shares the projection transaction with compact key locators.
// Null result slots belong to keys already reserved by an older segment.
func writeStreamReceiptManifest(ctx context.Context, tx *sql.Tx, id string, segment streamlog.Segment, prepared, fresh, omitted []streamPreparedDiscovery) error {
	resultsByKey := make(map[string]string, len(fresh))
	for _, item := range fresh {
		resultsByKey[item.Receipt.Scope+"\x00"+item.Receipt.Key] = item.Receipt.Result
	}
	results := make([]*string, len(prepared))
	for ordinal, item := range prepared {
		if value, ok := resultsByKey[item.Receipt.Scope+"\x00"+item.Receipt.Key]; ok {
			result := value
			results[ordinal] = &result
		}
	}
	raw, err := json.Marshal(results)
	if err != nil {
		return err
	}
	if isSegmentKeyedPassiveSegment(segment) || isSegmentKeyedDeviceSegment(segment) {
		if len(fresh) != len(prepared) || omitted == nil {
			return streamlog.ErrContentConflict
		}
		scope, hashes, err := stream3ScopeAndHashes(prepared)
		if err != nil {
			return err
		}
		for _, result := range results {
			if result == nil || *result == "" {
				return streamlog.ErrContentConflict
			}
		}
		summary, err := json.Marshal(streamRecognitionSummary(omitted))
		if err != nil {
			return err
		}
		scheme := "stream3"
		if isSegmentKeyedDeviceSegment(segment) {
			scheme = "stream4"
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO stream_discovery_segment_receipt_manifests(segment_id,archive_month,body_layout,results,recognition_summary,key_scheme,scope_id,content_hashes)
	 VALUES($1,$2,$3,$4::jsonb,$5::jsonb,'`+scheme+`',$6,$7)`, id, segment.ArchiveMonth, segment.BodyLayout, raw, summary, scope, hashes)
		return err
	}
	if segment.Source == "device-signals" && omitted != nil {
		summary, err := json.Marshal(streamRecognitionSummary(omitted))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO stream_discovery_segment_receipt_manifests(segment_id,archive_month,body_layout,results,recognition_summary,key_scheme)
 VALUES($1,$2,$3,$4::jsonb,$5::jsonb,'device-signals')`, id, segment.ArchiveMonth, segment.BodyLayout, raw, summary)
		return err
	}
	if omitted == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO stream_discovery_segment_receipt_manifests(segment_id,archive_month,body_layout,results)
	 VALUES($1,$2,$3,$4::jsonb)`, id, segment.ArchiveMonth, segment.BodyLayout, raw)
		return err
	}
	summary, err := json.Marshal(streamRecognitionSummary(omitted))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO stream_discovery_segment_receipt_manifests(segment_id,archive_month,body_layout,results,recognition_summary)
	 VALUES($1,$2,$3,$4::jsonb,$5::jsonb)`, id, segment.ArchiveMonth, segment.BodyLayout, raw, summary)
	return err
}

type streamRecognitionCounts struct {
	Inputs       int64 `json:"inputs"`
	Parsed       int64 `json:"parsed"`
	Features     int64 `json:"features"`
	Insufficient int64 `json:"insufficient"`
	Errors       int64 `json:"errors"`
}

func streamRecognitionSummary(items []streamPreparedDiscovery) map[string]streamRecognitionCounts {
	summary := make(map[string]streamRecognitionCounts)
	for _, item := range items {
		input, status := recognitionInput(item)
		c := summary[input.Protocol]
		c.Inputs++
		if input.Parsed {
			c.Parsed++
		}
		if input.Features > 0 {
			c.Features++
		}
		if status == "no_features" || status == "insufficient_evidence" {
			c.Insufficient++
		}
		if status == "parse_error" || status == "diagnostic_limit" {
			c.Errors++
		}
		summary[input.Protocol] = c
	}
	return summary
}

func splitStreamManifestReceipts(items []streamPreparedDiscovery, freshDiagnostics bool) (receipts, omitted []streamPreparedDiscovery) {
	// A fixed fresh start owns only later diagnostic work. Earlier events still
	// have exact receipts in the segment manifest and their raw source archive.
	if !freshDiagnostics {
		return nil, items
	}
	receipts = make([]streamPreparedDiscovery, 0, len(items))
	omitted = make([]streamPreparedDiscovery, 0, len(items))
	for _, item := range items {
		_, status := recognitionInput(item)
		if status == "unattributed" || status == "processing" {
			receipts = append(receipts, item)
		} else {
			omitted = append(omitted, item)
		}
	}
	return receipts, omitted
}

func streamManifestFreshDiagnostics(ctx context.Context, tx *sql.Tx, accepted time.Time) (bool, error) {
	var since time.Time
	err := tx.QueryRowContext(ctx, `SELECT (state->>'since')::timestamptz
 FROM read_model_runtime_state WHERE name='recognition-fresh-cutoff'`).Scan(&since)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return !accepted.Before(since), nil
}
