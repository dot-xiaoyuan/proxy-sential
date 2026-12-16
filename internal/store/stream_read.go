package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/streamlog"
)

// StreamBodyRef is the complete physical locator of one authoritative event
// body. Callers must retain all fields instead of querying every month by ID.
type StreamBodyRef struct {
	Epoch      string `json:"epoch,omitempty"`
	Class      string `json:"class"`
	Month      string `json:"month"`
	Scope      string `json:"scope"`
	Key        string `json:"key"`
	SHA256     string `json:"sha256"`
	BodyLayout string `json:"body_layout,omitempty"`
}

func streamBodyTable(class, layout string) string {
	if layout == "v2" {
		return "stream_event_body_" + class + "_v2"
	}
	return "stream_event_body_" + class
}

type StreamEvidence struct {
	Event        normalized.Event
	Body         json.RawMessage
	RawSource    []byte
	RawAvailable bool
	BodySHA256   string
	RawSHA256    string
	rawSegmentID string
}

func (ref StreamBodyRef) Validate() error {
	if ref.Class != "short" && ref.Class != "evidence" {
		return errors.New("invalid stream body retention class")
	}
	if ref.BodyLayout != "" && ref.BodyLayout != "v2" {
		return errors.New("invalid stream body layout")
	}
	if len(ref.Month) != 6 {
		return errors.New("invalid stream body archive month")
	}
	if _, err := time.Parse("200601", ref.Month); err != nil {
		return fmt.Errorf("invalid stream body archive month: %w", err)
	}
	if ref.Scope == "" || ref.Key == "" {
		return errors.New("stream body scope and event key are required")
	}
	if len(ref.SHA256) != 64 {
		return errors.New("invalid stream body hash")
	}
	if _, err := hex.DecodeString(ref.SHA256); err != nil {
		return fmt.Errorf("invalid stream body hash: %w", err)
	}
	return nil
}

func ParseStreamBodyRef(raw string) (StreamBodyRef, error) {
	var ref StreamBodyRef
	if err := json.Unmarshal([]byte(raw), &ref); err != nil {
		return StreamBodyRef{}, err
	}
	if err := ref.Validate(); err != nil {
		return StreamBodyRef{}, err
	}
	return ref, nil
}

// GetStreamEventByRef reads only one retained class, month and scoped key. It
// verifies both the row hash and body bytes before returning evidence.
func (s *ClickHouseStore) GetStreamEventByRef(ctx context.Context, ref StreamBodyRef) (normalized.Event, bool, error) {
	evidence, found, err := s.getStreamBody(ctx, ref)
	return evidence.Event, found, err
}

// GetStreamEventsByRefs resolves a bounded set of narrow index rows in one
// primary-key lookup per retention class and archive month. It verifies the
// stored hash and the body bytes; a missing or conflicting row cannot be
// interpreted as an empty event.
func (s *ClickHouseStore) GetStreamEventsByRefs(ctx context.Context, refs []StreamBodyRef) (map[StreamBodyRef]normalized.Event, error) {
	bodies, err := s.getStreamBodiesByRefs(ctx, refs, true)
	if err != nil {
		return nil, err
	}
	result := make(map[StreamBodyRef]normalized.Event, len(bodies))
	for ref, item := range bodies {
		result[ref] = item.Event
	}
	return result, nil
}

// getStreamBodiesByRefs returns the exact archived bytes as well as the
// decoded event. Case creation can protect up to 100 originals without
// issuing one ClickHouse query per reference inside its PostgreSQL transaction.
func (s *ClickHouseStore) getStreamBodiesByRefs(ctx context.Context, refs []StreamBodyRef, optimizeLiveRead bool) (map[StreamBodyRef]StreamEvidence, error) {
	if s == nil || len(refs) == 0 || len(refs) > 100 {
		return nil, errors.New("stream batch body read needs one to 100 references")
	}
	type groupKey struct{ class, month, layout, scope string }
	groups := make(map[groupKey]map[string]StreamBodyRef)
	for _, ref := range refs {
		if err := ref.Validate(); err != nil {
			return nil, err
		}
		group := groupKey{ref.Class, ref.Month, ref.BodyLayout, ref.Scope}
		if groups[group] == nil {
			groups[group] = make(map[string]StreamBodyRef)
		}
		key := ref.Scope + "\x00" + ref.Key
		if prior, found := groups[group][key]; found && prior.SHA256 != ref.SHA256 {
			return nil, streamPositionConflict("body.batch_refs", "same_key_different_hash", time.Time{}, prior, ref.Key, ref.SHA256)
		}
		groups[group][key] = ref
	}
	order := make([]groupKey, 0, len(groups))
	for key := range groups {
		order = append(order, key)
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].month != order[j].month {
			return order[i].month < order[j].month
		}
		if order[i].class != order[j].class {
			return order[i].class < order[j].class
		}
		if order[i].layout != order[j].layout {
			return order[i].layout < order[j].layout
		}
		return order[i].scope < order[j].scope
	})
	result := make(map[StreamBodyRef]StreamEvidence, len(refs))
	for _, group := range order {
		expected := groups[group]
		keys := make([]string, 0, len(expected))
		for _, ref := range expected {
			keys = append(keys, chQuote(ref.Key))
		}
		sort.Strings(keys)
		limit := 101 * len(expected)
		// Read only the narrow key columns first. Selecting body in this query
		// made a 100-reference lookup pull hundreds of megabytes when a table
		// contained repeated physical rows. The first pass also preserves the
		// conflict check for a key that has more than one content hash.
		locator := "archive_month=" + group.month + " AND scope_id=" + chQuote(group.scope)
		keyFilter := "event_key IN (" + strings.Join(keys, ",") + ")"
		filter := " PREWHERE " + locator + " AND " + keyFilter
		settings := "max_threads=1,max_memory_usage=268435456,max_execution_time=10"
		if optimizeLiveRead && group.layout == "v2" {
			// Live windows rarely request the same key set. Filter the keys
			// before reading scope and hash columns from the matching granules.
			filter = " PREWHERE " + keyFilter + " WHERE " + locator
			settings = "optimize_move_to_prewhere=0," + settings
		}
		metadataQuery := "SELECT scope_id,event_key,content_sha256 FROM " + streamBodyTable(group.class, group.layout) +
			filter + fmt.Sprintf(" LIMIT %d SETTINGS %s FORMAT JSONEachRow", limit, settings)
		data, err := s.query(ctx, metadataQuery)
		if err != nil {
			return nil, err
		}
		seen := make(map[string]int, len(expected))
		for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
			if len(line) == 0 {
				continue
			}
			var row struct {
				Scope     string `json:"scope_id"`
				Key       string `json:"event_key"`
				Hash      string `json:"content_sha256"`
				Exception string `json:"exception"`
			}
			if err := json.Unmarshal(line, &row); err != nil {
				return nil, err
			}
			// 纵深防御：若底层仍透传流式异常行，必须按查询失败返回而非误报数据冲突。
			if row.Exception != "" {
				return nil, fmt.Errorf("clickhouse stream metadata query exception: %s", row.Exception)
			}
			key := row.Scope + "\x00" + row.Key
			ref, found := expected[key]
			if !found {
				return nil, streamPositionConflict("body.metadata", "unrequested_row", time.Time{}, StreamBodyRef{Class: group.class, Month: group.month, BodyLayout: group.layout, Scope: group.scope, Key: row.Key}, row.Key, row.Hash, "requested_key", "unrequested_key")
			}
			if row.Hash != ref.SHA256 {
				return nil, streamPositionConflict("body.metadata", "hash_mismatch", time.Time{}, ref, row.Key, row.Hash)
			}
			if seen[key] >= 100 {
				return nil, streamPositionConflict("body.metadata", "duplicate_overflow", time.Time{}, ref, row.Key, row.Hash)
			}
			seen[key]++
		}
		if len(seen) != len(expected) {
			return nil, streamlog.ErrUnconfirmed
		}

		// The narrow read above always runs, including on cache hits: a late
		// conflicting physical row or a missing original must remain visible.
		// Only the wide body read may use recently verified immutable bytes.
		bodyKeys := make([]string, 0, len(expected))
		bodyEventKeys := make([]string, 0, len(expected))
		bodySeen := make(map[string]bool, len(expected))
		for _, ref := range expected {
			key := ref.Scope + "\x00" + ref.Key
			if optimizeLiveRead && s.verifiedStreamBodies != nil {
				if body, ok := s.verifiedStreamBodies.get(ref, time.Now()); ok {
					evidence, err := decodeVerifiedStreamBody(ref, body)
					if err != nil {
						return nil, err
					}
					result[ref] = evidence
					bodySeen[key] = true
					continue
				}
			}
			bodyKeys = append(bodyKeys, "("+chQuote(ref.Key)+","+chQuote(ref.SHA256)+")")
			bodyEventKeys = append(bodyEventKeys, chQuote(ref.Key))
		}
		if len(bodyKeys) == 0 {
			continue
		}
		sort.Strings(bodyKeys)
		sort.Strings(bodyEventKeys)
		// 显式保留单列 event_key IN 条件，避免 ClickHouse 25.9 对复合元组 IN 忽略第二主键列 event_key；
		// v2 实时读取下同样先在 PREWHERE 过滤 event_key 并关闭 optimize_move_to_prewhere，避免提前解压非匹配行的 body 宽列。
		bodyEventKeyFilter := "event_key IN (" + strings.Join(bodyEventKeys, ",") + ")"
		bodyTupleFilter := "(event_key,content_sha256) IN (" + strings.Join(bodyKeys, ",") + ")"
		bodyFilter := " PREWHERE archive_month=" + group.month + " AND " + bodyEventKeyFilter + " AND scope_id=" + chQuote(group.scope) + " AND " + bodyTupleFilter
		bodySettings := "max_threads=1,max_memory_usage=268435456,max_execution_time=10"
		if optimizeLiveRead && group.layout == "v2" {
			bodyFilter = " PREWHERE " + bodyEventKeyFilter + " WHERE archive_month=" + group.month + " AND scope_id=" + chQuote(group.scope) + " AND " + bodyTupleFilter
			bodySettings = "optimize_move_to_prewhere=0," + bodySettings
		}
		// Fetch one body for each uncached triple. LIMIT BY keeps a duplicate
		// physical copy from forcing the wide body column through the response.
		bodyQuery := "SELECT scope_id,event_key,content_sha256,body FROM " + streamBodyTable(group.class, group.layout) +
			bodyFilter +
			" LIMIT 1 BY scope_id,event_key,content_sha256" +
			" SETTINGS " + bodySettings + " FORMAT JSONEachRow"
		bodyData, err := s.query(ctx, bodyQuery)
		if err != nil {
			return nil, err
		}
		for _, line := range bytes.Split(bytes.TrimSpace(bodyData), []byte{'\n'}) {
			if len(line) == 0 {
				continue
			}
			var row struct {
				Scope     string `json:"scope_id"`
				Key       string `json:"event_key"`
				Hash      string `json:"content_sha256"`
				Body      string `json:"body"`
				Exception string `json:"exception"`
			}
			if err := json.Unmarshal(line, &row); err != nil {
				return nil, err
			}
			// 纵深防御：流式查询末尾若附带 ClickHouse 异常对象，按普通查询失败返回，绝不误报 unrequested_row 冲突。
			if row.Exception != "" {
				return nil, fmt.Errorf("clickhouse stream body query exception: %s", row.Exception)
			}
			key := row.Scope + "\x00" + row.Key
			ref, found := expected[key]
			if !found {
				return nil, streamPositionConflict("body.bytes", "unrequested_row", time.Time{}, StreamBodyRef{Class: group.class, Month: group.month, BodyLayout: group.layout, Scope: group.scope, Key: row.Key}, row.Key, row.Hash, "requested_key", "unrequested_key")
			}
			if row.Hash != ref.SHA256 {
				return nil, streamPositionConflict("body.bytes", "hash_mismatch", time.Time{}, ref, row.Key, row.Hash)
			}
			if bodySeen[key] {
				return nil, streamPositionConflict("body.bytes", "duplicate_row", time.Time{}, ref, row.Key, row.Hash)
			}
			body := []byte(row.Body)
			evidence, err := decodeVerifiedStreamBody(ref, body)
			if err != nil {
				return nil, err
			}
			result[ref] = evidence
			bodySeen[key] = true
			if optimizeLiveRead && s.verifiedStreamBodies != nil && evidence.Event.SourceEventType == "capture_coverage" &&
				stringFromMap(evidence.Event.Subject, "ip") == "" && stringFromMap(evidence.Event.Subject, "mac") == "" {
				s.verifiedStreamBodies.put(ref, body, time.Now())
			}
		}
		if len(bodySeen) != len(expected) {
			return nil, streamlog.ErrUnconfirmed
		}
	}
	return result, nil
}

func decodeVerifiedStreamBody(ref StreamBodyRef, body []byte) (StreamEvidence, error) {
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != ref.SHA256 {
		return StreamEvidence{}, streamPositionConflict("body.decode", "bytes_hash_mismatch", time.Time{}, ref, "", hex.EncodeToString(sum[:]))
	}
	var event normalized.Event
	if err := json.Unmarshal(body, &event); err != nil {
		return StreamEvidence{}, err
	}
	if event.EventID == "" {
		return StreamEvidence{}, streamPositionConflict("body.decode", "event_id_missing", time.Time{}, ref, "", "", "present_event_id", "missing_event_id")
	}
	return StreamEvidence{Event: event, Body: body, BodySHA256: ref.SHA256}, nil
}

func (s *ClickHouseStore) GetStreamEvidenceByRef(ctx context.Context, ref StreamBodyRef) (StreamEvidence, bool, error) {
	evidence, found, err := s.getStreamBody(ctx, ref)
	if err != nil || !found || evidence.rawSegmentID == "" {
		return evidence, found, err
	}
	query := "SELECT raw_sha256,raw_base64 FROM stream_source_raw WHERE archive_month=" + ref.Month +
		" AND segment_id=" + chQuote(evidence.rawSegmentID) +
		" SETTINGS max_threads=1,max_memory_usage=268435456,max_execution_time=10 FORMAT JSONEachRow"
	data, err := s.query(ctx, query)
	if err != nil {
		return StreamEvidence{}, false, err
	}
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var row struct {
			Hash string `json:"raw_sha256"`
			Raw  string `json:"raw_base64"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return StreamEvidence{}, false, err
		}
		raw, err := base64.StdEncoding.DecodeString(row.Raw)
		if err != nil {
			return StreamEvidence{}, false, err
		}
		sum := sha256.Sum256(raw)
		if row.Hash != evidence.RawSHA256 || hex.EncodeToString(sum[:]) != evidence.RawSHA256 || (evidence.RawAvailable && !bytes.Equal(evidence.RawSource, raw)) {
			kind := "raw_hash_mismatch"
			if row.Hash == evidence.RawSHA256 && hex.EncodeToString(sum[:]) == evidence.RawSHA256 {
				kind = "raw_duplicate_mismatch"
			}
			return StreamEvidence{}, false, streamPositionConflict("body.raw", kind, time.Time{}, ref, "", hex.EncodeToString(sum[:]))
		}
		evidence.RawSource, evidence.RawAvailable = raw, true
	}
	if !evidence.RawAvailable {
		return StreamEvidence{}, false, streamlog.ErrUnconfirmed
	}
	return evidence, true, nil
}

func (s *ClickHouseStore) getStreamBody(ctx context.Context, ref StreamBodyRef) (StreamEvidence, bool, error) {
	if err := ref.Validate(); err != nil {
		return StreamEvidence{}, false, err
	}
	query := "SELECT content_sha256,body,raw_segment_id,raw_sha256 FROM " + streamBodyTable(ref.Class, ref.BodyLayout) +
		" WHERE archive_month=" + ref.Month + " AND scope_id=" + chQuote(ref.Scope) +
		" AND event_key=" + chQuote(ref.Key) +
		" LIMIT 101 SETTINGS max_threads=1,max_memory_usage=268435456,max_execution_time=10 FORMAT JSONEachRow"
	data, err := s.query(ctx, query)
	if err != nil {
		return StreamEvidence{}, false, err
	}
	var result StreamEvidence
	found := false
	rows := 0
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		rows++
		if rows > 100 {
			return StreamEvidence{}, false, streamPositionConflict("body.single", "duplicate_overflow", time.Time{}, ref, "", "")
		}
		var row struct {
			Hash         string `json:"content_sha256"`
			Body         string `json:"body"`
			RawSegmentID string `json:"raw_segment_id"`
			RawSHA256    string `json:"raw_sha256"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return StreamEvidence{}, false, err
		}
		sum := sha256.Sum256([]byte(row.Body))
		if row.Hash != ref.SHA256 {
			return StreamEvidence{}, false, streamPositionConflict("body.single", "metadata_hash_mismatch", time.Time{}, ref, "", row.Hash)
		}
		if hex.EncodeToString(sum[:]) != ref.SHA256 {
			return StreamEvidence{}, false, streamPositionConflict("body.single", "bytes_hash_mismatch", time.Time{}, ref, "", hex.EncodeToString(sum[:]))
		}
		var event normalized.Event
		if err := json.Unmarshal([]byte(row.Body), &event); err != nil {
			return StreamEvidence{}, false, err
		}
		if found && (result.Event.EventID != event.EventID || result.rawSegmentID != row.RawSegmentID || result.RawSHA256 != row.RawSHA256) {
			return StreamEvidence{}, false, streamPositionConflict("body.single", "duplicate_metadata_mismatch", time.Time{}, ref, "", "")
		}
		result = StreamEvidence{Event: event, Body: json.RawMessage(row.Body), BodySHA256: ref.SHA256, RawSHA256: row.RawSHA256, rawSegmentID: row.RawSegmentID}
		found = true
	}
	return result, found, nil
}
