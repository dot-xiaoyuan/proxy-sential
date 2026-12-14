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
	"time"
)

// Endpoint state updater.
//
// The terminal list reads one prepared row per endpoint (endpoint_inventory_lookup plus
// endpoint_inventory_accounts). The previous producer kept that row current through
// per-row triggers on eight source tables, a delta queue and a per-origin contribution
// ledger; on 184 that queue reached 5M inserts in 13.5 hours and a single gateway MAC
// held 558k pending deltas. This updater keeps the same read model with a much smaller
// write path:
//
//   - each round reads the endpoints whose source rows changed since a keyset watermark
//     (endpoint_entities, recognition summary, account_sessions, snapshot projection, DHCP
//     leases, name notes);
//   - a round-robin sweep re-derives a slice of every endpoint, so time-based expiry of
//     sessions is reflected without a timer table;
//   - affected endpoints are recomputed set-wise in one statement per chunk and written
//     back with one upsert, skipping rows whose content did not change.
const (
	endpointStateInterval     = 15 * time.Second
	endpointStateChunk        = 50
	endpointStateProgress     = 100
	endpointStateSourceLimit  = 1000
	endpointStateSweep        = 500
	endpointStateStageBudget  = 45 * time.Second
	endpointStateStageTimeout = 90 * time.Second
	// endpointSessionFreshness matches the router binding rule: a session counts as
	// current only while it is open and was refreshed within three reconcile intervals.
	endpointSessionFreshness = 90 * time.Minute
)

type endpointStateKey struct {
	At string `json:"at"`
	ID string `json:"id"`
}

type endpointStateChange struct {
	id    string
	stamp time.Time
}

// Save a source cursor only after its corresponding state rows are durable. A later
// batch may fail without replaying all earlier work or skipping the failed rows.
func (s *PostgresStore) processEndpointStateChanges(ctx context.Context, source string, changes []endpointStateChange, batchSize int, position *endpointStateKey, refresh func(context.Context, []string) error) (int, error) {
	deadline := time.Now().Add(endpointStateStageBudget)
	processed := 0
	for start := 0; start < len(changes); start += batchSize {
		if start > 0 && !time.Now().Before(deadline) {
			break
		}
		end := min(start+batchSize, len(changes))
		ids := make([]string, 0, end-start)
		seen := make(map[string]bool, end-start)
		for _, change := range changes[start:end] {
			if !seen[change.id] {
				ids = append(ids, change.id)
				seen[change.id] = true
			}
		}
		started := time.Now()
		if err := refresh(ctx, ids); err != nil {
			return processed, fmt.Errorf("endpoint state %s batch: %w", source, err)
		}
		last := changes[end-1]
		next := endpointStateKey{At: last.stamp.UTC().Format(time.RFC3339Nano), ID: last.id}
		encoded, _ := json.Marshal(next)
		if _, err := s.backgroundDB().ExecContext(ctx, `UPDATE endpoint_state_watermark SET cursors=jsonb_set(cursors,ARRAY[$1]::text[],$2::jsonb,true),updated_at=now() WHERE singleton`, source, encoded); err != nil {
			return processed, fmt.Errorf("endpoint state %s cursor: %w", source, err)
		}
		*position = next
		processed = end
		if elapsed := time.Since(started); elapsed > 5*time.Second {
			fmt.Fprintf(os.Stderr, "endpoint state %s batch: rows=%d duration=%s\n", source, len(ids), elapsed.Round(time.Millisecond))
		}
	}
	return processed, nil
}

type endpointStateSource struct {
	name  string
	query string
}

// Each source returns (endpoint_id, change time) after a (time, endpoint_id) keyset.
var endpointStateSources = []endpointStateSource{
	{"entities", `SELECT endpoint_id,updated_at FROM endpoint_entities WHERE (updated_at,endpoint_id)>($1,$2) ORDER BY updated_at,endpoint_id LIMIT $3`},
	{"recognition", `SELECT endpoint_id,updated_at FROM endpoint_recognition_summary WHERE (updated_at,endpoint_id)>($1,$2) ORDER BY updated_at,endpoint_id LIMIT $3`},
	{"sessions", `SELECT endpoint_id,updated_at FROM account_sessions WHERE endpoint_id IS NOT NULL AND endpoint_id<>'' AND (updated_at,endpoint_id)>($1,$2) ORDER BY updated_at,endpoint_id LIMIT $3`},
	// Snapshot membership changes only: unchanged members are not rewritten (projectionUpsertSQL), and
	// their confirmation follows the scope snapshot, which the sweep picks up.
	{"projection", `SELECT document->>'endpoint_id',confirmed_at FROM account_identity_session_projection WHERE (confirmed_at,document->>'endpoint_id')>($1,$2) ORDER BY confirmed_at,document->>'endpoint_id' LIMIT $3`},
	{"leases", `SELECT endpoint_id,observed_at FROM device_address_leases WHERE (observed_at,endpoint_id)>($1,$2) ORDER BY observed_at,endpoint_id LIMIT $3`},
	{"notes", `SELECT endpoint_id,updated_at FROM device_name_notes WHERE (updated_at,endpoint_id)>($1,$2) ORDER BY updated_at,endpoint_id LIMIT $3`},
}

func (s *DBStore) RunEndpointStateUpdater(ctx context.Context) {
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, 30*time.Minute)
		refreshed, err := s.pg.endpointStateRound(work)
		cancel()
		report, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		if err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "endpoint state round failed: %v\n", err)
			_, _ = s.pg.backgroundDB().ExecContext(report, `UPDATE endpoint_state_watermark SET last_error=$1,refreshed_endpoints=refreshed_endpoints+$2,updated_at=now() WHERE singleton`, err.Error(), refreshed)
		} else if err == nil {
			_, _ = s.pg.backgroundDB().ExecContext(report, `UPDATE endpoint_state_watermark SET last_error='',last_success_at=now(),refreshed_endpoints=refreshed_endpoints+$1,updated_at=now() WHERE singleton`, refreshed)
		}
		stop()
		select {
		case <-ctx.Done():
			return
		case <-time.After(endpointStateInterval):
		}
	}
}

// endpointStateRound runs one bootstrap step, the change-set pass and one sweep slice.
func (s *PostgresStore) endpointStateRound(ctx context.Context) (int, error) {
	var raw []byte
	var bootstrapCursor string
	var bootstrapComplete bool
	if err := s.backgroundDB().QueryRowContext(ctx, `SELECT cursors,bootstrap_cursor,bootstrap_complete FROM endpoint_state_watermark WHERE singleton`).Scan(&raw, &bootstrapCursor, &bootstrapComplete); err != nil {
		return 0, err
	}
	cursors := map[string]endpointStateKey{}
	if err := json.Unmarshal(raw, &cursors); err != nil {
		return 0, err
	}
	// Pin the first change watermark before bootstrap. Recomputing now()-interval
	// after a slow or failed bootstrap could skip changes to rows already scanned.
	initial := time.Now().UTC().Add(-endpointStateInterval).Format(time.RFC3339Nano)
	initialized := false
	for _, source := range endpointStateSources {
		if cursors[source.name].At == "" {
			cursors[source.name] = endpointStateKey{At: initial}
			initialized = true
		}
	}
	if initialized {
		encoded, _ := json.Marshal(cursors)
		if _, err := s.backgroundDB().ExecContext(ctx, `UPDATE endpoint_state_watermark SET cursors=$1,updated_at=now() WHERE singleton`, encoded); err != nil {
			return 0, err
		}
	}
	// A stalled source keeps its own cursor and error. Other sources still get a
	// bounded turn, with only one step doing database work at a time.
	refreshed := 0
	var failures []error
	run := func(name string, work func(context.Context) (int, error)) {
		if ctx.Err() != nil {
			return
		}
		step, cancel := context.WithTimeout(ctx, endpointStateStageTimeout)
		defer cancel()
		count, err := work(step)
		refreshed += count
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
		}
	}
	run("departures", s.refreshAuthenticationDepartures)
	if !bootstrapComplete {
		run("bootstrap", func(step context.Context) (int, error) {
			return s.refreshEndpointStateRange(step, bootstrapCursor, true)
		})
	}
	for _, source := range endpointStateSources {
		run(source.name, func(step context.Context) (int, error) {
			return s.refreshEndpointStateSource(step, source, cursors[source.name])
		})
	}
	// The sweep ends sessions that go stale without a new source update.
	run("sweep", func(step context.Context) (int, error) {
		return s.refreshEndpointStateRange(step, cursors["sweep"].ID, false)
	})
	return refreshed, errors.Join(append(failures, ctx.Err())...)
}

func (s *PostgresStore) refreshEndpointStateSource(ctx context.Context, source endpointStateSource, position endpointStateKey) (int, error) {
	at, err := time.Parse(time.RFC3339Nano, position.At)
	if err != nil {
		return 0, fmt.Errorf("invalid cursor: %w", err)
	}
	started := time.Now()
	rows, err := s.backgroundDB().QueryContext(ctx, source.query, at, position.ID, endpointStateSourceLimit)
	if err != nil {
		return 0, err
	}
	changes := make([]endpointStateChange, 0, endpointStateSourceLimit)
	for rows.Next() {
		var change endpointStateChange
		if err = rows.Scan(&change.id, &change.stamp); err != nil {
			rows.Close()
			return 0, err
		}
		changes = append(changes, change)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		fmt.Fprintf(os.Stderr, "endpoint state %s scan: rows=%d duration=%s\n", source.name, len(changes), elapsed.Round(time.Millisecond))
	}
	refresh := func(ctx context.Context, ids []string) error {
		if err := s.refreshEndpointStates(ctx, ids); err != nil {
			return err
		}
		if source.name == "sessions" {
			changed := make(map[string]bool, len(ids))
			for _, id := range ids {
				changed[id] = true
			}
			return s.markRecognitionForSessions(ctx, changed)
		}
		return nil
	}
	return s.processEndpointStateChanges(ctx, source.name, changes, endpointStateProgress, &position, refresh)
}

func (s *PostgresStore) refreshEndpointStateRange(ctx context.Context, cursor string, bootstrap bool) (int, error) {
	ids, err := s.endpointIDsAfter(ctx, cursor, endpointStateSweep)
	if err != nil {
		return 0, err
	}
	deadline := time.Now().Add(endpointStateStageBudget)
	refreshed := 0
	for start := 0; start < len(ids); start += endpointStateProgress {
		if start > 0 && !time.Now().Before(deadline) {
			break
		}
		end := min(start+endpointStateProgress, len(ids))
		if err = s.refreshEndpointStates(ctx, ids[start:end]); err != nil {
			return refreshed, err
		}
		if bootstrap {
			_, err = s.backgroundDB().ExecContext(ctx, `UPDATE endpoint_state_watermark SET bootstrap_cursor=$1,updated_at=now() WHERE singleton`, ids[end-1])
		} else {
			encoded, _ := json.Marshal(endpointStateKey{ID: ids[end-1]})
			_, err = s.backgroundDB().ExecContext(ctx, `UPDATE endpoint_state_watermark SET cursors=jsonb_set(cursors,'{sweep}',$1::jsonb,true),updated_at=now() WHERE singleton`, encoded)
		}
		if err != nil {
			return refreshed, err
		}
		refreshed = end
	}
	if refreshed == len(ids) && len(ids) < endpointStateSweep {
		if bootstrap {
			_, err = s.backgroundDB().ExecContext(ctx, `UPDATE endpoint_state_watermark SET bootstrap_complete=true,updated_at=now() WHERE singleton`)
		} else {
			_, err = s.backgroundDB().ExecContext(ctx, `UPDATE endpoint_state_watermark SET cursors=jsonb_set(cursors,'{sweep}','{"id":""}'::jsonb,true),updated_at=now() WHERE singleton`)
		}
	}
	return refreshed, err
}

func (s *PostgresStore) endpointIDsAfter(ctx context.Context, after string, limit int) ([]string, error) {
	rows, err := s.backgroundDB().QueryContext(ctx, `SELECT endpoint_id FROM endpoint_entities WHERE entity_role='endpoint' AND endpoint_id>$1 ORDER BY endpoint_id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

type endpointStateSession struct {
	Account    string            `json:"account"`
	Access     string            `json:"access"`
	IP         string            `json:"ip"`
	At         time.Time         `json:"at"`
	Dimensions map[string]string `json:"dims"`
}

type endpointStateRow struct {
	ID              string          `json:"endpoint_id"`
	Item            json.RawMessage `json:"list_item"`
	LastSeen        *time.Time      `json:"last_seen"`
	Name            string          `json:"device_name"`
	MACKey          string          `json:"mac_key"`
	CurrentIP       string          `json:"current_ip"`
	SearchText      string          `json:"search_text"`
	Dimensions      json.RawMessage `json:"dimensions"`
	FilterBrand     string          `json:"filter_brand"`
	FilterOSFamily  string          `json:"filter_os_family"`
	DeviceRole      string          `json:"device_role"`
	EcosystemHint   string          `json:"ecosystem_hint"`
	ConfidenceScore float64         `json:"confidence_score"`
	ConfidenceTier  int16           `json:"confidence_tier"`
	Accounts        []string        `json:"accounts"`
	AccountAt       *time.Time      `json:"account_at"`
}

// projectionCurrentSQL keeps a snapshot member current while its scope's latest projected snapshot is
// within three reconcile intervals, the same rule the router bindings use.
const projectionCurrentSQL = "src.observed_at>=now()-make_interval(secs=>GREATEST(60,LEAST(86400,COALESCE(NULLIF(p.document->>'reconcile_interval_seconds','')::int,1800)))*3)"

// endpointStateSQL derives every input of one endpoint row in a single set-wise read:
// entity, recognition item, manual name, latest DHCP lease and current sessions. Current
// sessions come from account_sessions (events) and from open members of the snapshot
// projection: a device online since before the event stream existed has no event session.
//
// Sessions and projection members are pre-aggregated per endpoint in CTEs so the two
// large tables are each scanned once for the whole batch instead of once per row.
const endpointStateSQL = `WITH ids AS (SELECT DISTINCT unnest($1::text[]) AS id),
sess_agg AS (
 SELECT s.endpoint_id, jsonb_agg(jsonb_build_object('account',s.account_id,'access',coalesce(s.access_id,''),'ip',coalesce(host(s.ip),''),
   'at',greatest(s.started_at,coalesce(nullif(s.policy_metadata->>'last_confirmed_at','')::timestamptz,s.started_at)),
   'dims',jsonb_strip_nulls(jsonb_build_object('campus_id',nullif(s.campus_id::text,''),'building_id',nullif(s.building_id::text,''),'network_zone_id',nullif(s.network_zone_id::text,''),'department',nullif(s.department::text,''),'person_type',nullif(s.person_type::text,''),
     'ssid',nullif(s.ssid::text,''),'vlan',nullif(s.vlan::text,''),'ap',nullif(s.ap::text,''),'nas_ip',host(s.nas_ip))))) AS sessions
 FROM account_sessions s JOIN ids ON s.endpoint_id=ids.id
 WHERE s.ended_at IS NULL AND s.endpoint_id IS NOT NULL AND s.endpoint_id<>'' AND (s.last_confirmed_at>now()-$2::interval OR (s.last_confirmed_at IS NULL AND s.updated_at>now()-$2::interval))
 GROUP BY s.endpoint_id
),
proj_agg AS (
 SELECT p.document->>'endpoint_id' AS endpoint_id,
  jsonb_agg(jsonb_build_object('account',p.account_id,'access',coalesce(p.document->>'access_id',''),'ip',p.ip,
   'at',` + projectionConfirmedSQL + `,
   'dims',jsonb_strip_nulls(jsonb_build_object('campus_id',nullif(p.document->>'campus_id',''),'building_id',nullif(p.document->>'building_id',''),'network_zone_id',nullif(p.document->>'network_zone_id',''),'department',nullif(p.document->>'department',''),'person_type',nullif(p.document->>'person_type',''),
     'ssid',nullif(p.document->>'ssid',''),'vlan',nullif(p.document->>'vlan',''),'ap',nullif(p.document->>'ap',''),'nas_ip',nullif(p.document->>'nas_ip',''))))) AS sessions
 FROM account_identity_session_projection p JOIN account_identity_projection_sources src USING(source,sensor_id,campus_id,access_domain) JOIN ids ON p.document->>'endpoint_id'=ids.id
 WHERE COALESCE(p.document->>'endpoint_id','')<>'' AND COALESCE(p.document->>'ended_at','')='' AND ` + projectionCurrentSQL + `
 GROUP BY p.document->>'endpoint_id'
)
SELECT e.endpoint_id,coalesce(r.list_item,'{}'::jsonb),coalesce(e.primary_mac,''),coalesce(nullif(n.value,''),r.device_name,''),coalesce(n.value,'')<>'',
 coalesce(e.owner_account,''),coalesce(e.owner_name,''),concat_ws(' ',e.owner_account,e.owner_name,e.owner_department,e.asset_tag),e.last_seen,
 coalesce(l.ip,''),l.observed_at,
 coalesce(sa.sessions,'[]'::jsonb)||coalesce(pa.sessions,'[]'::jsonb),
 coalesce(r.filter_brand,''),coalesce(r.filter_os_family,''),coalesce(r.role,''),coalesce(r.ecosystem_hint,'')
FROM ids JOIN endpoint_entities e ON e.endpoint_id=ids.id AND e.entity_role='endpoint'
LEFT JOIN endpoint_recognition_summary r ON r.endpoint_id=e.endpoint_id
LEFT JOIN device_name_notes n ON n.endpoint_id=e.endpoint_id
LEFT JOIN LATERAL (SELECT host(d.ip) AS ip,d.observed_at FROM device_address_leases d WHERE d.endpoint_id=e.endpoint_id AND d.action='ack' ORDER BY d.observed_at DESC LIMIT 1) l ON true
LEFT JOIN sess_agg sa ON sa.endpoint_id=e.endpoint_id
LEFT JOIN proj_agg pa ON pa.endpoint_id=e.endpoint_id`

func (s *PostgresStore) refreshEndpointStates(ctx context.Context, ids []string) error {
	for start := 0; start < len(ids); start += endpointStateChunk {
		if err := s.refreshEndpointStateChunk(ctx, ids[start:min(start+endpointStateChunk, len(ids))]); err != nil {
			return err
		}
	}
	return nil
}

func (s *PostgresStore) refreshEndpointStateChunk(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	bgDB := s.backgroundDB()
	rows, err := bgDB.QueryContext(ctx, endpointStateSQL, ids, fmt.Sprintf("%d seconds", int(endpointSessionFreshness.Seconds())))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	zoneRules := s.loadNetworkZoneRules(ctx)
	states := make([]endpointStateRow, 0, len(ids))
	found := map[string]bool{}
	for rows.Next() {
		var in endpointStateInput
		var leaseAt, seen sql.NullTime
		var sessions []byte
		if err = rows.Scan(&in.ID, &in.Item, &in.MAC, &in.Name, &in.Manual, &in.OwnerAccount, &in.OwnerName, &in.Owner, &seen, &in.LeaseIP, &leaseAt, &sessions, &in.FilterBrand, &in.FilterOSFamily, &in.DeviceRole, &in.EcosystemHint); err != nil {
			rows.Close()
			return err
		}
		in.Seen = seen
		in.LeaseAt = leaseAt
		if err = json.Unmarshal(sessions, &in.Sessions); err != nil {
			rows.Close()
			return err
		}
		state, buildErr := buildEndpointStateWithZones(in, now, zoneRules)
		if buildErr != nil {
			rows.Close()
			return buildErr
		}
		states = append(states, state)
		found[in.ID] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	missing := []string{}
	for _, id := range ids {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	tx, err := bgDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The read model is rebuilt from durable sources on every sweep; a lost commit only
	// delays one refresh, so this write does not wait for a WAL fsync.
	if _, err = tx.ExecContext(ctx, `SET LOCAL synchronous_commit = off`); err != nil {
		return err
	}
	if len(missing) > 0 {
		for _, table := range []string{"endpoint_inventory_lookup", "endpoint_inventory_accounts"} {
			if _, err = tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE endpoint_id=ANY($1::text[])`, missing); err != nil {
				return err
			}
		}
	}
	if len(states) > 0 {
		body, marshalErr := json.Marshal(states)
		if marshalErr != nil {
			return marshalErr
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO endpoint_inventory_lookup(endpoint_id,list_item,last_seen,device_name,mac_key,current_ip,search_text,dimensions,filter_brand,filter_os_family,device_role,ecosystem_hint,confidence_score,confidence_tier)
 SELECT r.endpoint_id,r.list_item,r.last_seen,r.device_name,r.mac_key,nullif(r.current_ip,'')::inet,r.search_text,coalesce(r.dimensions,'{}'::jsonb),r.filter_brand,r.filter_os_family,r.device_role,r.ecosystem_hint,r.confidence_score,r.confidence_tier
 FROM jsonb_to_recordset($1::jsonb) r(endpoint_id text,list_item jsonb,last_seen timestamptz,device_name text,mac_key text,current_ip text,search_text text,dimensions jsonb,filter_brand text,filter_os_family text,device_role text,ecosystem_hint text,confidence_score double precision,confidence_tier smallint)
 ORDER BY r.endpoint_id
 ON CONFLICT(endpoint_id) DO UPDATE SET list_item=EXCLUDED.list_item,last_seen=EXCLUDED.last_seen,device_name=EXCLUDED.device_name,mac_key=EXCLUDED.mac_key,current_ip=EXCLUDED.current_ip,search_text=EXCLUDED.search_text,dimensions=EXCLUDED.dimensions,filter_brand=EXCLUDED.filter_brand,filter_os_family=EXCLUDED.filter_os_family,device_role=EXCLUDED.device_role,ecosystem_hint=EXCLUDED.ecosystem_hint,confidence_score=EXCLUDED.confidence_score,confidence_tier=EXCLUDED.confidence_tier,updated_at=now()
 WHERE (endpoint_inventory_lookup.list_item,endpoint_inventory_lookup.last_seen,endpoint_inventory_lookup.device_name,endpoint_inventory_lookup.mac_key,endpoint_inventory_lookup.current_ip,endpoint_inventory_lookup.search_text,endpoint_inventory_lookup.dimensions,endpoint_inventory_lookup.filter_brand,endpoint_inventory_lookup.filter_os_family,endpoint_inventory_lookup.device_role,endpoint_inventory_lookup.ecosystem_hint,endpoint_inventory_lookup.confidence_score,endpoint_inventory_lookup.confidence_tier)
   IS DISTINCT FROM (EXCLUDED.list_item,EXCLUDED.last_seen,EXCLUDED.device_name,EXCLUDED.mac_key,EXCLUDED.current_ip,EXCLUDED.search_text,EXCLUDED.dimensions,EXCLUDED.filter_brand,EXCLUDED.filter_os_family,EXCLUDED.device_role,EXCLUDED.ecosystem_hint,EXCLUDED.confidence_score,EXCLUDED.confidence_tier)`, body); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM endpoint_inventory_accounts a USING jsonb_to_recordset($1::jsonb) r(endpoint_id text,accounts text[])
 WHERE a.endpoint_id=r.endpoint_id AND NOT (a.account_id=ANY(coalesce(r.accounts,ARRAY[]::text[])))`, body); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO endpoint_inventory_accounts(endpoint_id,account_id,observed_at)
 SELECT r.endpoint_id,a.account_id,r.account_at FROM jsonb_to_recordset($1::jsonb) r(endpoint_id text,accounts text[],account_at timestamptz) CROSS JOIN LATERAL unnest(r.accounts) a(account_id)
 ORDER BY 1,2
 ON CONFLICT(endpoint_id,account_id) DO UPDATE SET observed_at=EXCLUDED.observed_at WHERE endpoint_inventory_accounts.observed_at IS DISTINCT FROM EXCLUDED.observed_at`, body); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type endpointStateInput struct {
	ID, MAC, Name, OwnerAccount, OwnerName, Owner, LeaseIP string
	FilterBrand, FilterOSFamily, DeviceRole, EcosystemHint string
	Item                                                   []byte
	Manual                                                 bool
	Seen, LeaseAt                                          sql.NullTime
	Sessions                                               []endpointStateSession
}

// buildEndpointState composes the list row exactly as the previous projection did:
// recognition item, entity ownership, manual name, then the latest account/access/IP.
func buildEndpointState(in endpointStateInput, now time.Time) (endpointStateRow, error) {
	return buildEndpointStateWithZones(in, now, nil)
}

func buildEndpointStateWithZones(in endpointStateInput, now time.Time, zoneRules []networkZoneRule) (endpointStateRow, error) {
	var item EndpointDeviceInventory
	if err := json.Unmarshal(in.Item, &item); err != nil {
		return endpointStateRow{}, err
	}
	item.EndpointID, item.PrimaryMAC, item.OwnerAccount, item.OwnerName = in.ID, in.MAC, in.OwnerAccount, in.OwnerName
	if in.Name == "" {
		item.DeviceName = nil
	} else {
		if item.DeviceName == nil {
			item.DeviceName = &DeviceName{}
		}
		item.DeviceName.Value = in.Name
		if in.Manual {
			item.DeviceName.Manual = true
			item.DeviceName.Source = "manual_note"
			item.DeviceName.Status = "current"
		}
	}
	profile := EndpointIdentityProfile{}
	dimensions := map[string]string{}
	var dimensionsAt time.Time
	for _, session := range in.Sessions {
		if session.At.After(now) {
			continue
		}
		stamp := session.At.UTC().Format(time.RFC3339Nano)
		profile.IPHistory = append(profile.IPHistory, IdentityIPMACHistory{AccountID: session.Account, LastSeen: stamp})
		if session.IP != "" {
			profile.IPHistory = append(profile.IPHistory, IdentityIPMACHistory{IP: session.IP, LastSeen: stamp})
		}
		if session.Access != "" {
			profile.AccessHistory = append(profile.AccessHistory, IdentityAccessHistory{AccessID: session.Access, LastSeen: stamp})
		}
		if session.At.After(dimensionsAt) {
			dimensions, dimensionsAt = session.Dimensions, session.At
		}
	}
	if in.LeaseIP != "" && in.LeaseAt.Valid && !in.LeaseAt.Time.After(now) {
		profile.IPHistory = append(profile.IPHistory, IdentityIPMACHistory{IP: in.LeaseIP, LastSeen: in.LeaseAt.Time.UTC().Format(time.RFC3339Nano)})
	}
	applyLatestInventoryAssociations(&item, profile, now)
	// The state sweep re-derives every endpoint, so it is also the durable
	// backfill path for the per-family address fields the list displays.
	item.CurrentIPv4 = recentEndpointIPFamily(profile.IPHistory, 4)
	item.CurrentIPv6 = recentEndpointIPFamily(profile.IPHistory, 6)
	latest := latestInventoryAssociations(profile, now)
	seen := in.Seen
	if seen.Valid && seen.Time.After(now) {
		seen = sql.NullTime{}
	}
	for _, at := range []time.Time{latest.AccountAt, latest.IPAt, latest.AccessAt} {
		if !at.IsZero() && (!seen.Valid || at.After(seen.Time)) {
			seen = sql.NullTime{Time: at, Valid: true}
		}
	}
	// The lookup column backs IP filtering; prefer the operational IPv4 while
	// the list item keeps both families for display.
	row := endpointStateRow{ID: in.ID, Name: in.Name, CurrentIP: firstNonEmpty(item.CurrentIPv4, item.CurrentIP), Accounts: append([]string{}, item.CurrentAccountCandidates...)}
	item.LastSeen = ""
	if seen.Valid {
		// Minute precision keeps a busy endpoint from rewriting its row on every event batch.
		at := seen.Time.UTC().Truncate(time.Minute)
		row.LastSeen = &at
		item.LastSeen = at.Format(time.RFC3339Nano)
	}
	if !latest.AccountAt.IsZero() {
		at := latest.AccountAt.UTC()
		row.AccountAt = &at
	}
	row.MACKey = strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "").Replace(in.MAC))
	row.SearchText = strings.ToLower(strings.Join([]string{in.ID, in.MAC, row.MACKey, item.CurrentIP, in.Name, strings.Join(item.CurrentAccountCandidates, " "), item.CurrentAccessID, in.Owner, item.Brand, item.Model, item.OSFamily, item.DeviceType}, " "))
	projected := ProjectDeviceInventoryListItem(item)
	compact, err := json.Marshal(projected)
	if err != nil {
		return endpointStateRow{}, err
	}
	row.Item = compact
	// 同步落盘高频筛选与识别度物化列，消除列表/metadata/汇总的跨表 JOIN 与逐行 JSONB 解析。
	row.FilterBrand = resolveMaterializedFilterBrand(in.FilterBrand, projected)
	row.FilterOSFamily = resolveMaterializedFilterOSFamily(in.FilterOSFamily, projected)
	row.DeviceRole = resolveMaterializedDeviceRole(in.DeviceRole, projected)
	row.EcosystemHint = strings.TrimSpace(firstNonEmpty(in.EcosystemHint, item.EcosystemHint))
	row.ConfidenceScore = computeBaseDeviceConfidence(projected)
	row.ConfidenceTier = computeConfidenceTier(row.ConfidenceScore)
	if dimensions == nil {
		dimensions = map[string]string{}
	} else {
		copied := make(map[string]string, len(dimensions)+3)
		for k, v := range dimensions {
			copied[k] = v
		}
		dimensions = copied
	}
	enrichDimensionsFromZones(zoneRules, dimensions, row.CurrentIP)
	row.Dimensions, _ = json.Marshal(dimensions)
	return row, nil
}

func isUnknownRecognitionText(v string) bool {
	lower := strings.ToLower(strings.TrimSpace(v))
	return lower == "" || lower == "unknown" || lower == "未知" || lower == "未识别"
}

// resolveMaterializedFilterBrand 按 endpoint_recognition_summary 相同口径推导 filter_brand，
// 保证写入值恒非空（未识别固定落盘为 "unknown"）。
func resolveMaterializedFilterBrand(summaryBrand string, item DeviceInventoryListItem) string {
	if trimmed := strings.TrimSpace(summaryBrand); trimmed != "" {
		return trimmed
	}
	if item.RecognitionConflict {
		if item.BrandInference != nil && item.BrandInference.Status == "inferred" && strings.TrimSpace(item.BrandInference.Brand) != "" {
			return strings.TrimSpace(item.BrandInference.Brand)
		}
		return "unknown"
	}
	if trimmed := strings.TrimSpace(item.Brand); !isUnknownRecognitionText(trimmed) {
		return trimmed
	}
	if item.BrandInference != nil && item.BrandInference.Status == "inferred" && strings.TrimSpace(item.BrandInference.Brand) != "" {
		return strings.TrimSpace(item.BrandInference.Brand)
	}
	if (item.BrandInference == nil || item.BrandInference.Status == "" || item.BrandInference.Status == "insufficient") &&
		item.BrandReference != nil && strings.TrimSpace(item.BrandReference.Brand) != "" {
		return strings.TrimSpace(item.BrandReference.Brand)
	}
	return "unknown"
}

// resolveMaterializedFilterOSFamily 按 endpoint_recognition_summary 相同口径推导 filter_os_family。
func resolveMaterializedFilterOSFamily(summaryOS string, item DeviceInventoryListItem) string {
	if trimmed := strings.TrimSpace(summaryOS); trimmed != "" {
		return trimmed
	}
	if item.RecognitionConflict {
		return "unknown"
	}
	if trimmed := strings.TrimSpace(item.OSFamily); !isUnknownRecognitionText(trimmed) {
		return trimmed
	}
	return "unknown"
}

// resolveMaterializedDeviceRole 归一化终端设备角色，未识别统一落盘为 "unknown"。
func resolveMaterializedDeviceRole(summaryRole string, item DeviceInventoryListItem) string {
	if trimmed := strings.ToLower(strings.TrimSpace(summaryRole)); trimmed != "" {
		return trimmed
	}
	if trimmed := strings.ToLower(strings.TrimSpace(item.DeviceType)); trimmed != "" {
		return trimmed
	}
	return "unknown"
}

// computeBaseDeviceConfidence 计算终端原始识别置信度（0~1），与历史 baseDeviceConfidenceSQL 口径完全一致。
func computeBaseDeviceConfidence(item DeviceInventoryListItem) float64 {
	if !isUnknownRecognitionText(item.DeviceType) && item.DeviceTypeConfidence > 0 {
		return item.DeviceTypeConfidence
	}
	if !isUnknownRecognitionText(item.Brand) && item.BrandConfidence > 0 {
		return item.BrandConfidence
	}
	if item.BrandInference != nil && item.BrandInference.Confidence > 0 {
		return item.BrandInference.Confidence
	}
	if !isUnknownRecognitionText(item.OSFamily) && item.OSFamilyConfidence > 0 {
		return item.OSFamilyConfidence
	}
	return 0
}

// computeConfidenceTier 将原始识别置信度映射为离散档位（3=高, 2=中, 1=低, 0=未识别）。
func computeConfidenceTier(score float64) int16 {
	switch {
	case score >= 0.85:
		return 3
	case score >= 0.65:
		return 2
	case score > 0:
		return 1
	default:
		return 0
	}
}

// endpointStateProjection reports the updater's progress in the shape the list and
// detail responses already expose.
func endpointStateProjection(ctx context.Context, db inventoryRowQueryer) (InventoryProjectionState, error) {
	var s InventoryProjectionState
	var updated time.Time
	var success sql.NullTime
	err := db.QueryRowContext(ctx, `SELECT bootstrap_complete,last_error,last_success_at,updated_at FROM endpoint_state_watermark WHERE singleton`).Scan(&s.Complete, &s.Error, &success, &updated)
	if err == sql.ErrNoRows {
		return InventoryProjectionState{Status: "backfilling"}, nil
	}
	if err != nil {
		return s, err
	}
	// Rows written by the previous projection stay readable while the updater refills them.
	s.Available = true
	s.Updating = !s.Complete
	s.AsOf = updated.UTC().Format(time.RFC3339Nano)
	if success.Valid {
		s.AsOf = success.Time.UTC().Format(time.RFC3339Nano)
		s.ProcessingLagSeconds = max(0, time.Since(success.Time).Seconds())
	}
	s.ResultVersion = s.AsOf
	switch {
	case s.Error != "":
		s.Status = "failed"
	case !s.Complete:
		s.Status = "backfilling"
	case s.ProcessingLagSeconds > 2*endpointStateInterval.Seconds()+60:
		s.Status = "processing"
		s.Updating = true
	default:
		s.Status = "ready"
	}
	return s, nil
}

// markRecognitionForSessions replaces the per-row recognition trigger on account_sessions
// (dropped in migration 140). That trigger took recognition job row locks inside the
// authentication lane's long session insert and blocked every other writer of the same
// endpoints; here the change set is marked once per round, sorted, in a short transaction.
func (s *PostgresStore) markRecognitionForSessions(ctx context.Context, changed map[string]bool) error {
	if len(changed) == 0 {
		return nil
	}
	ids := make([]string, 0, len(changed))
	for id := range changed {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	_, err := s.backgroundDB().ExecContext(ctx, `SELECT mark_endpoint_recognition_dirty(id) FROM unnest($1::text[]) AS t(id) ORDER BY id`, ids)
	return err
}

// TouchSharedEndpointEntity 同步刷新当前共享活跃终端的最近在线时间并触发缺失建档，
// 避免共享列表中的在线终端因长时间未收发新 DHCP 报文而从终端台账消失。
func TouchSharedEndpointEntity(ctx context.Context, db *sql.DB, endpointID string, seenAt time.Time) {
	if db == nil || !strings.HasPrefix(endpointID, "mac:") || seenAt.IsZero() {
		return
	}
	mac := strings.TrimPrefix(endpointID, "mac:")
	touchCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	_, _ = db.ExecContext(touchCtx, `
INSERT INTO endpoint_entities(endpoint_id, primary_mac, entity_role, first_seen, last_seen, updated_at)
VALUES($1, $2, 'endpoint', $3, $3, now())
ON CONFLICT(endpoint_id) DO UPDATE SET
  last_seen = GREATEST(endpoint_entities.last_seen, EXCLUDED.last_seen),
  updated_at = now()
WHERE endpoint_entities.last_seen IS NULL
   OR endpoint_entities.last_seen < EXCLUDED.last_seen - interval '3 minutes'`,
		endpointID, mac, seenAt.UTC())
}
