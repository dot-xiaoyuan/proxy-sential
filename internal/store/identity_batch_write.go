package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"time"
)

// Batched writes for the identity path.
//
// Every function here replaces a per-item ExecContext loop with one multi-row statement.
// The field measured the cost of the old shape directly: the identity materializer spends
// several statements per event (identity_ip_mac_history, endpoint_entities, policy
// observations, device signal facts, device leases, endpoint device profiles) and died on
// the write side at ~1% of the arrival rate, with a single INSERT into the 9.4 GB
// identity_ip_mac_history taking twelve seconds while other statements waited on row
// locks. Progress notes for the batches keep the statements proportional to the number of
// tables, not to the number of events.
//
// Rules that keep the batches safe:
//   - an empty slice issues no statement at all;
//   - rows are sorted by their conflict key before the arrays are built, so concurrent
//     writers acquire row locks in a deterministic order;
//   - jsonb columns are passed as text arrays and cast per element, which keeps the
//     parameter types independent of the driver's jsonb array encoding.

// jsonText renders a value as JSON text for a text[] parameter that is cast to jsonb.
func jsonText(value any) string {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 {
		return "null"
	}
	return string(raw)
}

// insertIPMACHistoryBatch inserts binding windows. The conflict update keeps the existing
// first_seen and only extends the window, which is what the per-row upsert did.
func insertIPMACHistoryBatch(ctx context.Context, tx *sql.Tx, items []IdentityIPMACHistory) error {
	if len(items) == 0 {
		return nil
	}
	items = append([]IdentityIPMACHistory(nil), items...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].EventID < items[j].EventID })

	eventID := make([]string, len(items))
	endpointID := make([]string, len(items))
	accountID := make([]string, len(items))
	entityRole := make([]string, len(items))
	ip := make([]string, len(items))
	mac := make([]string, len(items))
	source := make([]string, len(items))
	firstSeen := make([]time.Time, len(items))
	lastSeen := make([]time.Time, len(items))
	confidence := make([]float64, len(items))
	sample := make([]string, len(items))
	for index, item := range items {
		eventID[index], endpointID[index], accountID[index] = item.EventID, item.EndpointID, item.AccountID
		entityRole[index], ip[index], mac[index], source[index] = item.EntityRole, item.IP, item.MAC, item.Source
		firstSeen[index], lastSeen[index] = identitySQLTime(item.FirstSeen), identitySQLTime(item.LastSeen)
		confidence[index], sample[index] = item.IdentityConfidence, jsonText(item.EventIDsSample)
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO identity_ip_mac_history(event_id, endpoint_id, account_id, entity_role, ip, mac, source, first_seen, last_seen, identity_confidence, event_ids_sample)
SELECT t.event_id, t.endpoint_id, t.account_id, t.entity_role, NULLIF(t.ip, '')::inet, t.mac, t.source, t.first_seen, t.last_seen, t.confidence, NULLIF(t.sample, '')::jsonb
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::timestamptz[], $9::timestamptz[], $10::float8[], $11::text[])
  AS t(event_id, endpoint_id, account_id, entity_role, ip, mac, source, first_seen, last_seen, confidence, sample)
ON CONFLICT(event_id) DO UPDATE SET
  endpoint_id = EXCLUDED.endpoint_id,
  account_id = EXCLUDED.account_id,
  entity_role = EXCLUDED.entity_role,
  ip = EXCLUDED.ip,
  mac = EXCLUDED.mac,
  source = EXCLUDED.source,
  last_seen = GREATEST(identity_ip_mac_history.last_seen, EXCLUDED.last_seen),
  identity_confidence = GREATEST(identity_ip_mac_history.identity_confidence, EXCLUDED.identity_confidence),
  event_ids_sample = EXCLUDED.event_ids_sample
-- Same no-op guard as the entity upsert: this is the hottest statement on the field, and a
-- replayed event used to rewrite the row with identical values, which cost a new tuple
-- version, all five index entries and the row triggers. Each predicate mirrors one
-- assignment above.
WHERE identity_ip_mac_history.endpoint_id IS DISTINCT FROM EXCLUDED.endpoint_id
   OR identity_ip_mac_history.account_id IS DISTINCT FROM EXCLUDED.account_id
   OR identity_ip_mac_history.entity_role IS DISTINCT FROM EXCLUDED.entity_role
   OR identity_ip_mac_history.ip IS DISTINCT FROM EXCLUDED.ip
   OR identity_ip_mac_history.mac IS DISTINCT FROM EXCLUDED.mac
   OR identity_ip_mac_history.source IS DISTINCT FROM EXCLUDED.source
   OR EXCLUDED.last_seen > identity_ip_mac_history.last_seen
   OR EXCLUDED.identity_confidence > identity_ip_mac_history.identity_confidence
   OR identity_ip_mac_history.event_ids_sample IS DISTINCT FROM EXCLUDED.event_ids_sample`,
		eventID, endpointID, accountID, entityRole, ip, mac, source, firstSeen, lastSeen, confidence, sample)
	return err
}

// extendIPMACHistoryWindows advances last_seen for binding windows that are already stored.
func extendIPMACHistoryWindows(ctx context.Context, tx *sql.Tx, eventID []string, lastSeen []time.Time) error {
	if len(eventID) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `
UPDATE identity_ip_mac_history h
SET last_seen = GREATEST(h.last_seen, v.last_seen)
FROM (SELECT * FROM unnest($1::text[], $2::timestamptz[]) AS t(event_id, last_seen)) v
WHERE h.event_id = v.event_id AND h.last_seen < v.last_seen`,
		eventID, lastSeen)
	return err
}

func insertAccessHistoryBatch(ctx context.Context, tx *sql.Tx, items []IdentityAccessHistory) error {
	if len(items) == 0 {
		return nil
	}
	items = append([]IdentityAccessHistory(nil), items...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].EventID < items[j].EventID })

	eventID := make([]string, len(items))
	endpointID := make([]string, len(items))
	accountID := make([]string, len(items))
	entityRole := make([]string, len(items))
	accessID := make([]string, len(items))
	accessType := make([]string, len(items))
	ap := make([]string, len(items))
	switchID := make([]string, len(items))
	switchPort := make([]string, len(items))
	vlan := make([]string, len(items))
	campusID := make([]string, len(items))
	buildingID := make([]string, len(items))
	networkZoneID := make([]string, len(items))
	ssid := make([]string, len(items))
	nasIP := make([]string, len(items))
	source := make([]string, len(items))
	firstSeen := make([]time.Time, len(items))
	lastSeen := make([]time.Time, len(items))
	confidence := make([]float64, len(items))
	sample := make([]string, len(items))
	for index, item := range items {
		eventID[index], endpointID[index], accountID[index], entityRole[index] = item.EventID, item.EndpointID, item.AccountID, item.EntityRole
		accessID[index], accessType[index], ap[index], switchID[index], switchPort[index] = item.AccessID, item.AccessType, item.AP, item.SwitchID, item.SwitchPort
		vlan[index], campusID[index], buildingID[index], networkZoneID[index], ssid[index], nasIP[index] = item.VLAN, item.CampusID, item.BuildingID, item.NetworkZoneID, item.SSID, item.NASIP
		source[index] = item.Source
		firstSeen[index], lastSeen[index] = identitySQLTime(item.FirstSeen), identitySQLTime(item.LastSeen)
		confidence[index], sample[index] = item.IdentityConfidence, jsonText(item.EventIDsSample)
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO identity_access_history(event_id, endpoint_id, account_id, entity_role, access_id, access_type, ap, switch_id, switch_port, vlan, source, first_seen, last_seen, identity_confidence, event_ids_sample, campus_id, building_id, network_zone_id, ssid, nas_ip)
SELECT t.event_id, t.endpoint_id, t.account_id, t.entity_role, t.access_id, NULLIF(t.access_type,''), NULLIF(t.ap,''), NULLIF(t.switch_id,''), NULLIF(t.switch_port,''), NULLIF(t.vlan,''), t.source, t.first_seen, t.last_seen, t.confidence, NULLIF(t.sample,'')::jsonb, NULLIF(t.campus_id,''), NULLIF(t.building_id,''), NULLIF(t.network_zone_id,''), NULLIF(t.ssid,''), NULLIF(t.nas_ip,'')::inet
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::timestamptz[], $13::timestamptz[], $14::float8[], $15::text[], $16::text[], $17::text[], $18::text[], $19::text[], $20::text[])
  AS t(event_id, endpoint_id, account_id, entity_role, access_id, access_type, ap, switch_id, switch_port, vlan, source, first_seen, last_seen, confidence, sample, campus_id, building_id, network_zone_id, ssid, nas_ip)
ON CONFLICT(event_id) DO UPDATE SET
  endpoint_id = EXCLUDED.endpoint_id,
  account_id = EXCLUDED.account_id,
  entity_role = EXCLUDED.entity_role,
  access_id = EXCLUDED.access_id,
  access_type = EXCLUDED.access_type,
  ap = EXCLUDED.ap,
  switch_id = EXCLUDED.switch_id,
  switch_port = EXCLUDED.switch_port,
  vlan = EXCLUDED.vlan,
  source = EXCLUDED.source,
  last_seen = GREATEST(identity_access_history.last_seen, EXCLUDED.last_seen),
  identity_confidence = GREATEST(identity_access_history.identity_confidence, EXCLUDED.identity_confidence),
  event_ids_sample = EXCLUDED.event_ids_sample
-- No-op guard, same rationale as identity_ip_mac_history and endpoint_entities: this table
-- carries inventory_projection_change, so replaying an event used to write an identical row
-- version and re-dirty the endpoint's inventory projection for nothing. Each predicate
-- mirrors exactly one assignment above.
WHERE identity_access_history.endpoint_id IS DISTINCT FROM EXCLUDED.endpoint_id
   OR identity_access_history.account_id IS DISTINCT FROM EXCLUDED.account_id
   OR identity_access_history.entity_role IS DISTINCT FROM EXCLUDED.entity_role
   OR identity_access_history.access_id IS DISTINCT FROM EXCLUDED.access_id
   OR identity_access_history.access_type IS DISTINCT FROM EXCLUDED.access_type
   OR identity_access_history.ap IS DISTINCT FROM EXCLUDED.ap
   OR identity_access_history.switch_id IS DISTINCT FROM EXCLUDED.switch_id
   OR identity_access_history.switch_port IS DISTINCT FROM EXCLUDED.switch_port
   OR identity_access_history.vlan IS DISTINCT FROM EXCLUDED.vlan
   OR identity_access_history.source IS DISTINCT FROM EXCLUDED.source
   OR EXCLUDED.last_seen > identity_access_history.last_seen
   OR EXCLUDED.identity_confidence > identity_access_history.identity_confidence
   OR identity_access_history.event_ids_sample IS DISTINCT FROM EXCLUDED.event_ids_sample`,
		eventID, endpointID, accountID, entityRole, accessID, accessType, ap, switchID, switchPort, vlan, source,
		firstSeen, lastSeen, confidence, sample, campusID, buildingID, networkZoneID, ssid, nasIP)
	return err
}

func extendAccessHistoryWindows(ctx context.Context, tx *sql.Tx, eventID []string, lastSeen []time.Time) error {
	if len(eventID) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `
UPDATE identity_access_history h
SET last_seen = GREATEST(h.last_seen, v.last_seen)
FROM (SELECT * FROM unnest($1::text[], $2::timestamptz[]) AS t(event_id, last_seen)) v
WHERE h.event_id = v.event_id AND h.last_seen < v.last_seen`,
		eventID, lastSeen)
	return err
}

func upsertEndpointEntitiesBatch(ctx context.Context, tx *sql.Tx, items []EndpointEntity) error {
	if len(items) == 0 {
		return nil
	}
	filtered := make([]EndpointEntity, 0, len(items))
	for _, item := range items {
		if item.EndpointID != "" {
			filtered = append(filtered, item)
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].EndpointID < filtered[j].EndpointID })

	endpointID := make([]string, len(filtered))
	primaryMAC := make([]string, len(filtered))
	entityRole := make([]string, len(filtered))
	firstSeen := make([]time.Time, len(filtered))
	lastSeen := make([]time.Time, len(filtered))
	confidence := make([]float64, len(filtered))
	attributes := make([]string, len(filtered))
	for index, item := range filtered {
		endpointID[index], primaryMAC[index], entityRole[index] = item.EndpointID, item.PrimaryMAC, item.EntityRole
		firstSeen[index], lastSeen[index] = identitySQLTime(item.FirstSeen), identitySQLTime(item.LastSeen)
		confidence[index], attributes[index] = item.IdentityConfidence, jsonText(item.Attributes)
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO endpoint_entities(endpoint_id, primary_mac, entity_role, first_seen, last_seen, identity_confidence, attributes)
SELECT t.endpoint_id, t.primary_mac, t.entity_role, t.first_seen, t.last_seen, t.confidence, NULLIF(t.attributes,'')::jsonb
FROM unnest($1::text[], $2::text[], $3::text[], $4::timestamptz[], $5::timestamptz[], $6::float8[], $7::text[])
  AS t(endpoint_id, primary_mac, entity_role, first_seen, last_seen, confidence, attributes)
ORDER BY t.endpoint_id
ON CONFLICT(endpoint_id) DO UPDATE SET
  primary_mac = COALESCE(endpoint_entities.primary_mac, EXCLUDED.primary_mac),
  entity_role = EXCLUDED.entity_role,
  first_seen = LEAST(endpoint_entities.first_seen, EXCLUDED.first_seen),
  last_seen = GREATEST(endpoint_entities.last_seen, EXCLUDED.last_seen),
  identity_confidence = GREATEST(endpoint_entities.identity_confidence, EXCLUDED.identity_confidence),
  attributes = CASE WHEN EXCLUDED.last_seen >= endpoint_entities.last_seen THEN endpoint_entities.attributes || EXCLUDED.attributes ELSE EXCLUDED.attributes || endpoint_entities.attributes END,
  updated_at = now()
-- Skip updates that would write the row back unchanged. PostgreSQL fires row triggers and
-- writes a new tuple version (plus every index entry) even when the new values equal the
-- old ones, so without this guard every replayed or duplicated event re-dirtied the
-- inventory projection and paid a full index/write cost for nothing. Each predicate mirrors
-- exactly one assignment above, so a skipped row is one whose stored values are already the
-- result of the update.
WHERE (endpoint_entities.primary_mac IS NULL AND EXCLUDED.primary_mac IS NOT NULL)
   OR endpoint_entities.entity_role IS DISTINCT FROM EXCLUDED.entity_role
   OR EXCLUDED.first_seen < endpoint_entities.first_seen
   OR EXCLUDED.last_seen > endpoint_entities.last_seen
   OR EXCLUDED.identity_confidence > endpoint_entities.identity_confidence
   OR endpoint_entities.attributes IS DISTINCT FROM (CASE WHEN EXCLUDED.last_seen >= endpoint_entities.last_seen THEN endpoint_entities.attributes || EXCLUDED.attributes ELSE EXCLUDED.attributes || endpoint_entities.attributes END)`,
		endpointID, primaryMAC, entityRole, firstSeen, lastSeen, confidence, attributes)
	return err
}

func upsertInfrastructureEntitiesBatch(ctx context.Context, tx *sql.Tx, items []InfrastructureEntity) error {
	if len(items) == 0 {
		return nil
	}
	filtered := make([]InfrastructureEntity, 0, len(items))
	for _, item := range items {
		if item.EntityID != "" {
			filtered = append(filtered, item)
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].EntityID < filtered[j].EntityID })

	entityID := make([]string, len(filtered))
	ip := make([]string, len(filtered))
	mac := make([]string, len(filtered))
	entityRole := make([]string, len(filtered))
	name := make([]string, len(filtered))
	source := make([]string, len(filtered))
	firstSeen := make([]time.Time, len(filtered))
	lastSeen := make([]time.Time, len(filtered))
	attributes := make([]string, len(filtered))
	for index, item := range filtered {
		entityID[index], ip[index], mac[index] = item.EntityID, item.IP, item.MAC
		entityRole[index], name[index], source[index] = item.EntityRole, item.Name, item.Source
		firstSeen[index], lastSeen[index] = identitySQLTime(item.FirstSeen), identitySQLTime(item.LastSeen)
		attributes[index] = jsonText(item.Attributes)
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO infrastructure_entities(entity_id, ip, mac, entity_role, name, source, first_seen, last_seen, attributes)
SELECT t.entity_id, NULLIF(t.ip,'')::inet, t.mac, t.entity_role, t.name, t.source, t.first_seen, t.last_seen, NULLIF(t.attributes,'')::jsonb
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::timestamptz[], $8::timestamptz[], $9::text[])
  AS t(entity_id, ip, mac, entity_role, name, source, first_seen, last_seen, attributes)
ON CONFLICT(entity_id) DO UPDATE SET
  ip = COALESCE(EXCLUDED.ip, infrastructure_entities.ip),
  mac = COALESCE(EXCLUDED.mac, infrastructure_entities.mac),
  entity_role = EXCLUDED.entity_role,
  name = COALESCE(EXCLUDED.name, infrastructure_entities.name),
  first_seen = LEAST(infrastructure_entities.first_seen, EXCLUDED.first_seen),
  last_seen = GREATEST(infrastructure_entities.last_seen, EXCLUDED.last_seen),
  attributes = infrastructure_entities.attributes || EXCLUDED.attributes,
  updated_at = now()`,
		entityID, ip, mac, entityRole, name, source, firstSeen, lastSeen, attributes)
	return err
}

// Keep the existing value-merge rules; metadata-only confirmation must not
// move updated_at, which is used by current-session readers.
const accountSessionValuesChangedSQL = `account_sessions.account_id IS DISTINCT FROM EXCLUDED.account_id
   OR account_sessions.endpoint_id IS DISTINCT FROM EXCLUDED.endpoint_id
   OR account_sessions.ip IS DISTINCT FROM EXCLUDED.ip
   OR account_sessions.mac IS DISTINCT FROM EXCLUDED.mac
   OR account_sessions.access_id IS DISTINCT FROM EXCLUDED.access_id
   OR account_sessions.source IS DISTINCT FROM EXCLUDED.source
   OR EXCLUDED.started_at < account_sessions.started_at
   OR (EXCLUDED.ended_at IS NOT NULL AND account_sessions.ended_at IS DISTINCT FROM EXCLUDED.ended_at)
   OR EXCLUDED.identity_confidence > account_sessions.identity_confidence
   OR account_sessions.raw_ref IS DISTINCT FROM account_sessions.raw_ref || EXCLUDED.raw_ref
   OR (EXCLUDED.person_type IS NOT NULL AND account_sessions.person_type IS DISTINCT FROM EXCLUDED.person_type)
   OR (EXCLUDED.department IS NOT NULL AND account_sessions.department IS DISTINCT FROM EXCLUDED.department)
   OR (EXCLUDED.campus_id IS NOT NULL AND account_sessions.campus_id IS DISTINCT FROM EXCLUDED.campus_id)
   OR (EXCLUDED.building_id IS NOT NULL AND account_sessions.building_id IS DISTINCT FROM EXCLUDED.building_id)
   OR (EXCLUDED.network_zone_id IS NOT NULL AND account_sessions.network_zone_id IS DISTINCT FROM EXCLUDED.network_zone_id)
   OR (EXCLUDED.ssid IS NOT NULL AND account_sessions.ssid IS DISTINCT FROM EXCLUDED.ssid)
   OR (EXCLUDED.vlan IS NOT NULL AND account_sessions.vlan IS DISTINCT FROM EXCLUDED.vlan)
   OR (EXCLUDED.ap IS NOT NULL AND account_sessions.ap IS DISTINCT FROM EXCLUDED.ap)
   OR (EXCLUDED.nas_ip IS NOT NULL AND account_sessions.nas_ip IS DISTINCT FROM EXCLUDED.nas_ip)
   OR (EXCLUDED.session_status IS NOT NULL AND account_sessions.session_status IS DISTINCT FROM EXCLUDED.session_status)`

const accountSessionMetadataNewerSQL = `COALESCE(NULLIF(account_sessions.policy_metadata->>'last_confirmed_at','')::timestamptz,'-infinity'::timestamptz) <= COALESCE(NULLIF(EXCLUDED.policy_metadata->>'last_confirmed_at','')::timestamptz,'-infinity'::timestamptz)`

const upsertAccountSessionsSQL = `
INSERT INTO account_sessions(session_id, account_id, endpoint_id, ip, mac, access_id, source, started_at, ended_at, identity_confidence, raw_ref, person_type, department, campus_id, building_id, network_zone_id, ssid, vlan, ap, nas_ip, session_status, policy_metadata)
SELECT t.session_id, t.account_id, t.endpoint_id, NULLIF(t.ip,'')::inet, t.mac, t.access_id, t.source, t.started_at, CASE WHEN t.ended_valid THEN t.ended_at ELSE NULL END, t.confidence, t.raw_ref::jsonb, NULLIF(t.person_type,''), NULLIF(t.department,''), NULLIF(t.campus_id,''), NULLIF(t.building_id,''), NULLIF(t.network_zone_id,''), NULLIF(t.ssid,''), NULLIF(t.vlan,''), NULLIF(t.ap,''), NULLIF(t.nas_ip,'')::inet, NULLIF(t.session_status,''), t.metadata::jsonb
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::timestamptz[], $9::timestamptz[], $10::boolean[], $11::float8[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[], $19::text[], $20::text[], $21::text[], $22::text[], $23::text[])
  AS t(session_id, account_id, endpoint_id, ip, mac, access_id, source, started_at, ended_at, ended_valid, confidence, raw_ref, person_type, department, campus_id, building_id, network_zone_id, ssid, vlan, ap, nas_ip, session_status, metadata)
ON CONFLICT(session_id) DO UPDATE SET
  account_id = EXCLUDED.account_id,
  endpoint_id = EXCLUDED.endpoint_id,
  ip = EXCLUDED.ip,
  mac = EXCLUDED.mac,
  access_id = EXCLUDED.access_id,
  source = EXCLUDED.source,
  started_at = LEAST(account_sessions.started_at, EXCLUDED.started_at),
  ended_at = COALESCE(EXCLUDED.ended_at, account_sessions.ended_at),
  identity_confidence = GREATEST(account_sessions.identity_confidence, EXCLUDED.identity_confidence),
  raw_ref = account_sessions.raw_ref || EXCLUDED.raw_ref,
  person_type = COALESCE(EXCLUDED.person_type, account_sessions.person_type),
  department = COALESCE(EXCLUDED.department, account_sessions.department),
  campus_id = COALESCE(EXCLUDED.campus_id, account_sessions.campus_id),
  building_id = COALESCE(EXCLUDED.building_id, account_sessions.building_id),
  network_zone_id = COALESCE(EXCLUDED.network_zone_id, account_sessions.network_zone_id),
  ssid = COALESCE(EXCLUDED.ssid, account_sessions.ssid),
  vlan = COALESCE(EXCLUDED.vlan, account_sessions.vlan),
  ap = COALESCE(EXCLUDED.ap, account_sessions.ap),
  nas_ip = COALESCE(EXCLUDED.nas_ip, account_sessions.nas_ip),
  session_status = COALESCE(EXCLUDED.session_status, account_sessions.session_status),
  policy_metadata = CASE WHEN ` + accountSessionMetadataNewerSQL + ` THEN EXCLUDED.policy_metadata ELSE account_sessions.policy_metadata END,
  updated_at = CASE WHEN (` + accountSessionValuesChangedSQL + `) THEN now() ELSE account_sessions.updated_at END
-- No-op guard. account_sessions carries inventory_projection_change, and this upsert runs on
-- every identity event, so an unchanged replay wrote a full row version plus every index
-- entry and re-dirtied the projection. Assignments that preserve the stored value when the
-- incoming one is NULL reduce to "the incoming value is present and different"; the rest
-- mirror their assignment directly. updated_at is deliberately absent: it must only move
-- when something else does.
WHERE (` + accountSessionValuesChangedSQL + `)
 OR ((` + accountSessionMetadataNewerSQL + `) AND account_sessions.policy_metadata IS DISTINCT FROM EXCLUDED.policy_metadata)`

func upsertAccountSessionsBatch(ctx context.Context, tx *sql.Tx, items []AccountSession) error {
	return upsertAccountSessionsBatchWithSQL(ctx, tx, items, upsertAccountSessionsSQL)
}

func upsertAccountSessionsBatchWithSQL(ctx context.Context, tx *sql.Tx, items []AccountSession, statement string) error {
	args := accountSessionBatchArguments(items)
	if len(args) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, statement, args...)
	return err
}

func accountSessionBatchArguments(items []AccountSession) []any {
	if len(items) == 0 {
		return nil
	}
	filtered := make([]AccountSession, 0, len(items))
	for _, item := range items {
		if item.SessionID != "" && item.AccountID != "" {
			filtered = append(filtered, item)
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].SessionID < filtered[j].SessionID })

	sessionID := make([]string, len(filtered))
	accountID := make([]string, len(filtered))
	endpointID := make([]string, len(filtered))
	ip := make([]string, len(filtered))
	mac := make([]string, len(filtered))
	accessID := make([]string, len(filtered))
	source := make([]string, len(filtered))
	startedAt := make([]time.Time, len(filtered))
	endedAt := make([]time.Time, len(filtered))
	endedValid := make([]bool, len(filtered))
	confidence := make([]float64, len(filtered))
	rawRef := make([]string, len(filtered))
	personType := make([]string, len(filtered))
	department := make([]string, len(filtered))
	campusID := make([]string, len(filtered))
	buildingID := make([]string, len(filtered))
	networkZoneID := make([]string, len(filtered))
	ssid := make([]string, len(filtered))
	vlan := make([]string, len(filtered))
	ap := make([]string, len(filtered))
	nasIP := make([]string, len(filtered))
	sessionStatus := make([]string, len(filtered))
	metadata := make([]string, len(filtered))
	for index, item := range filtered {
		sessionID[index], accountID[index], endpointID[index] = item.SessionID, item.AccountID, item.EndpointID
		ip[index], mac[index], accessID[index], source[index] = item.IP, item.MAC, item.AccessID, item.Source
		startedAt[index] = identitySQLTime(item.StartedAt)
		if ended, ok := parseTime(item.EndedAt); ok {
			endedAt[index], endedValid[index] = ended, true
		}
		confidence[index], rawRef[index] = item.IdentityConfidence, jsonText(item.RawRef)
		if item.RawRef == nil {
			// JSON null concatenates into an array, so null || null would
			// manufacture a changed provenance value on every identical replay.
			rawRef[index] = "{}"
		}
		personType[index], department[index], campusID[index] = item.PersonType, item.Department, item.CampusID
		buildingID[index], networkZoneID[index], ssid[index] = item.BuildingID, item.NetworkZoneID, item.SSID
		vlan[index], ap[index], nasIP[index], sessionStatus[index] = item.VLAN, item.AP, item.NASIP, item.SessionStatus
		metadata[index] = jsonText(item)
	}
	return []any{
		sessionID, accountID, endpointID, ip, mac, accessID, source, startedAt, endedAt, endedValid, confidence, rawRef,
		personType, department, campusID, buildingID, networkZoneID, ssid, vlan, ap, nasIP, sessionStatus, metadata}
}

func insertDeviceLeasesBatch(ctx context.Context, db deviceLeaseExecutor, leases []deviceLease) error {
	if len(leases) == 0 {
		return nil
	}
	leases = append([]deviceLease(nil), leases...)
	sort.SliceStable(leases, func(i, j int) bool {
		if leases[i].Sensor != leases[j].Sensor {
			return leases[i].Sensor < leases[j].Sensor
		}
		return leases[i].EventID < leases[j].EventID
	})
	sensor := make([]string, len(leases))
	campus := make([]string, len(leases))
	eventID := make([]string, len(leases))
	ip := make([]string, len(leases))
	endpoint := make([]string, len(leases))
	observedAt := make([]time.Time, len(leases))
	validUntil := make([]time.Time, len(leases))
	action := make([]string, len(leases))
	for index, lease := range leases {
		sensor[index], campus[index], eventID[index], ip[index] = lease.Sensor, lease.Campus, lease.EventID, lease.IP
		endpoint[index], observedAt[index], validUntil[index], action[index] = lease.Endpoint, lease.At, lease.Until, lease.Action
	}
	_, err := db.ExecContext(ctx, `
INSERT INTO device_address_leases(sensor_id, campus_id, event_id, ip, endpoint_id, observed_at, valid_until, action)
SELECT t.sensor_id, t.campus_id, t.event_id, t.ip::inet, t.endpoint_id, t.observed_at, t.valid_until, t.action
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::timestamptz[], $7::timestamptz[], $8::text[])
  AS t(sensor_id, campus_id, event_id, ip, endpoint_id, observed_at, valid_until, action)
ON CONFLICT DO NOTHING`,
		sensor, campus, eventID, ip, endpoint, observedAt, validUntil, action)
	return err
}

func upsertEndpointDeviceProfilesBatch(ctx context.Context, tx *sql.Tx, items []EndpointDeviceInventory) error {
	if len(items) == 0 {
		return nil
	}
	filtered := make([]EndpointDeviceInventory, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		if item.EndpointID == "" || seen[item.EndpointID] {
			continue
		}
		seen[item.EndpointID] = true
		filtered = append(filtered, item)
	}
	if len(filtered) == 0 {
		return nil
	}
	// Only profiles whose content actually changed are written. The identity path rebuilds
	// every endpoint's profile on every batch, and on the field that meant rewriting rows
	// that almost never change: 687k updates against a 28 MB heap. Unchanged endpoints are
	// now skipped after one indexed read.
	changed, err := changedEndpointDeviceProfiles(ctx, tx, filtered)
	if err != nil {
		return err
	}
	filtered = changed
	if len(filtered) == 0 {
		return nil
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].EndpointID < filtered[j].EndpointID })

	endpointID := make([]string, len(filtered))
	vendor := make([]string, len(filtered))
	brand := make([]string, len(filtered))
	model := make([]string, len(filtered))
	deviceType := make([]string, len(filtered))
	osFamily := make([]string, len(filtered))
	recognitionConfidence := make([]float64, len(filtered))
	vendorConfidence := make([]float64, len(filtered))
	brandConfidence := make([]float64, len(filtered))
	modelConfidence := make([]float64, len(filtered))
	deviceTypeConfidence := make([]float64, len(filtered))
	osFamilyConfidence := make([]float64, len(filtered))
	recognitionSource := make([]string, len(filtered))
	fingerprintVersion := make([]string, len(filtered))
	randomizedMAC := make([]bool, len(filtered))
	recognitionConflict := make([]bool, len(filtered))
	evidenceSummary := make([]string, len(filtered))
	for index, item := range filtered {
		endpointID[index], vendor[index], brand[index], model[index] = item.EndpointID, item.Vendor, item.Brand, item.Model
		deviceType[index], osFamily[index] = item.DeviceType, item.OSFamily
		recognitionConfidence[index], vendorConfidence[index], brandConfidence[index] = item.RecognitionConfidence, item.VendorConfidence, item.BrandConfidence
		modelConfidence[index], deviceTypeConfidence[index], osFamilyConfidence[index] = item.ModelConfidence, item.DeviceTypeConfidence, item.OSFamilyConfidence
		recognitionSource[index], fingerprintVersion[index] = item.RecognitionSource, item.FingerprintVersion
		randomizedMAC[index], recognitionConflict[index] = item.RandomizedMAC, item.RecognitionConflict
		evidenceSummary[index] = jsonText(map[string]any{
			"summary":        item.Summary,
			"source":         item.RecognitionSource,
			"randomized_mac": item.RandomizedMAC,
		})
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO endpoint_device_profiles(endpoint_id, vendor, brand, model, device_type, os_family, recognition_confidence, vendor_confidence, brand_confidence, model_confidence, device_type_confidence, os_family_confidence, recognition_source, fingerprint_version, randomized_mac, recognition_conflict, evidence_summary)
SELECT t.endpoint_id, t.vendor, t.brand, t.model, t.device_type, t.os_family, t.recognition_confidence, t.vendor_confidence, t.brand_confidence, t.model_confidence, t.device_type_confidence, t.os_family_confidence, t.recognition_source, t.fingerprint_version, t.randomized_mac, t.recognition_conflict, NULLIF(t.evidence_summary,'')::jsonb
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::float8[], $8::float8[], $9::float8[], $10::float8[], $11::float8[], $12::float8[], $13::text[], $14::text[], $15::boolean[], $16::boolean[], $17::text[])
  AS t(endpoint_id, vendor, brand, model, device_type, os_family, recognition_confidence, vendor_confidence, brand_confidence, model_confidence, device_type_confidence, os_family_confidence, recognition_source, fingerprint_version, randomized_mac, recognition_conflict, evidence_summary)
ON CONFLICT(endpoint_id) DO UPDATE SET
  vendor = EXCLUDED.vendor,
  brand = EXCLUDED.brand,
  model = EXCLUDED.model,
  device_type = EXCLUDED.device_type,
  os_family = EXCLUDED.os_family,
  recognition_confidence = EXCLUDED.recognition_confidence,
  vendor_confidence = EXCLUDED.vendor_confidence,
  brand_confidence = EXCLUDED.brand_confidence,
  model_confidence = EXCLUDED.model_confidence,
  device_type_confidence = EXCLUDED.device_type_confidence,
  os_family_confidence = EXCLUDED.os_family_confidence,
  recognition_source = EXCLUDED.recognition_source,
  fingerprint_version = EXCLUDED.fingerprint_version,
  randomized_mac = EXCLUDED.randomized_mac,
  recognition_conflict = EXCLUDED.recognition_conflict,
  evidence_summary = EXCLUDED.evidence_summary,
  updated_at = now()`,
		endpointID, vendor, brand, model, deviceType, osFamily, recognitionConfidence, vendorConfidence, brandConfidence,
		modelConfidence, deviceTypeConfidence, osFamilyConfidence, recognitionSource, fingerprintVersion, randomizedMAC,
		recognitionConflict, evidenceSummary)
	return err
}

// policyIdentityRow is one row of policy_identity_observations before serialization.
type policyIdentityRow struct {
	EventID     string
	ConfirmedAt time.Time
	AccountID   string
	SessionID   string
	SessionData string
}

func insertPolicyIdentityObservationsBatch(ctx context.Context, tx *sql.Tx, rows []policyIdentityRow) error {
	if len(rows) == 0 {
		return nil
	}
	rows = append([]policyIdentityRow(nil), rows...)
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].EventID < rows[j].EventID })

	eventID := make([]string, len(rows))
	observedAt := make([]time.Time, len(rows))
	accountID := make([]string, len(rows))
	sessionID := make([]string, len(rows))
	sessionData := make([]string, len(rows))
	for index, row := range rows {
		eventID[index], observedAt[index], accountID[index], sessionID[index] = row.EventID, row.ConfirmedAt, row.AccountID, row.SessionID
		sessionData[index] = row.SessionData
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO policy_identity_observations(event_id, observed_at, account_id, session_id, session_data)
SELECT t.event_id, t.observed_at, t.account_id, t.session_id, NULLIF(t.session_data,'')::jsonb
FROM unnest($1::text[], $2::timestamptz[], $3::text[], $4::text[], $5::text[])
  AS t(event_id, observed_at, account_id, session_id, session_data)
ON CONFLICT(event_id) DO NOTHING`,
		eventID, observedAt, accountID, sessionID, sessionData)
	return err
}

// upsertDeviceSignalFactsBatch applies one upsert per distinct signal in a
// batch. The seen_count sample is display-only and retains its existing
// at-least-once replay semantics without a second row rewrite.
func upsertDeviceSignalFactsBatch(ctx context.Context, tx *sql.Tx, sensorID string, signals []DeviceSignal) error {
	if len(signals) == 0 {
		return nil
	}
	signals = append([]DeviceSignal(nil), signals...)
	sort.SliceStable(signals, func(i, j int) bool { return signals[i].SignalID < signals[j].SignalID })

	signalID := make([]string, len(signals))
	ip := make([]string, len(signals))
	source := make([]string, len(signals))
	kind := make([]string, len(signals))
	value := make([]string, len(signals))
	normalized := make([]string, len(signals))
	strength := make([]string, len(signals))
	confidence := make([]float64, len(signals))
	weight := make([]int64, len(signals))
	firstSeen := make([]time.Time, len(signals))
	lastSeen := make([]time.Time, len(signals))
	sample := make([]string, len(signals))
	now := time.Now()
	for index, signal := range signals {
		signalID[index], ip[index], source[index] = signal.SignalID, signal.IP, signal.Source
		kind[index], value[index], normalized[index], strength[index] = signal.Kind, signal.Value, signal.NormalizedValue, signal.Strength
		confidence[index], weight[index] = signal.Confidence, int64(signal.Weight)
		start := nullableTime(signal.FirstSeen)
		end := nullableTime(signal.LastSeen)
		if !start.Valid && end.Valid {
			start = end
		}
		if !end.Valid && start.Valid {
			end = start
		}
		if !start.Valid || !end.Valid {
			start = sql.NullTime{Time: now, Valid: true}
			end = sql.NullTime{Time: now, Valid: true}
		}
		firstSeen[index], lastSeen[index] = start.Time, end.Time
		sample[index] = jsonText(signalEventIDs(signal))
	}
	// The signal facts are keyed by (sensor_id, signal_id); the duplicate signal ids that
	// a batch can contain are collapsed by the conflict update, so deduplicate the
	// arrays first to keep the statement from updating the same row twice.
	facts := map[string]int{}
	for index, id := range signalID {
		facts[id] = index
	}
	unique := make([]int, 0, len(facts))
	for _, index := range facts {
		unique = append(unique, index)
	}
	sort.Ints(unique)
	// Collapse sample counts with the same signal key before the upsert. A new
	// row and a conflicting row can then be updated in one statement, without
	// the second UPDATE that previously rewrote every signal in this batch.
	type signalEvents struct {
		count int
		ids   []string
	}
	perSignal := map[string]*signalEvents{}
	for _, signal := range signals {
		eids := signalEventIDs(signal)
		if len(eids) == 0 {
			continue
		}
		se := perSignal[signal.SignalID]
		if se == nil {
			se = &signalEvents{}
			perSignal[signal.SignalID] = se
		}
		se.count += len(eids)
		se.ids = append(se.ids, eids...)
	}
	seenCounts := make([]int64, 0, len(unique))
	samples := make([]string, 0, len(unique))
	for _, index := range unique {
		se := perSignal[signalID[index]]
		if se == nil {
			seenCounts = append(seenCounts, 0)
			samples = append(samples, sample[index])
			continue
		}
		seenCounts = append(seenCounts, int64(se.count))
		ids := signalEventIDs(DeviceSignal{EventIDsSample: se.ids})
		if len(ids) > 20 {
			ids = ids[:20]
		}
		samples = append(samples, jsonText(ids))
	}
	pick := func(values []string) []string {
		out := make([]string, 0, len(unique))
		for _, index := range unique {
			out = append(out, values[index])
		}
		return out
	}
	pickFloat := func(values []float64) []float64 {
		out := make([]float64, 0, len(unique))
		for _, index := range unique {
			out = append(out, values[index])
		}
		return out
	}
	pickInt := func(values []int64) []int64 {
		out := make([]int64, 0, len(unique))
		for _, index := range unique {
			out = append(out, values[index])
		}
		return out
	}
	pickTime := func(values []time.Time) []time.Time {
		out := make([]time.Time, 0, len(unique))
		for _, index := range unique {
			out = append(out, values[index])
		}
		return out
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO device_signal_facts(sensor_id, signal_id, ip, source, kind, value, normalized_value, strength, confidence, weight, first_seen, last_seen, seen_count, event_ids_sample)
SELECT $1, t.signal_id, t.ip::inet, t.source, t.kind, t.value, t.normalized_value, t.strength, t.confidence, t.weight::int, t.first_seen, t.last_seen, t.seen_count::int, NULLIF(t.sample,'')::jsonb
FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::float8[], $10::bigint[], $11::timestamptz[], $12::timestamptz[], $13::bigint[], $14::text[])
  AS t(signal_id, ip, source, kind, value, normalized_value, strength, confidence, weight, first_seen, last_seen, seen_count, sample)
ON CONFLICT(sensor_id, signal_id) DO UPDATE SET
  value = EXCLUDED.value,
  confidence = GREATEST(device_signal_facts.confidence, EXCLUDED.confidence),
  weight = GREATEST(device_signal_facts.weight, EXCLUDED.weight),
  first_seen = LEAST(device_signal_facts.first_seen, EXCLUDED.first_seen),
  last_seen = GREATEST(device_signal_facts.last_seen, EXCLUDED.last_seen),
  seen_count = device_signal_facts.seen_count + EXCLUDED.seen_count,
  event_ids_sample = CASE WHEN EXCLUDED.seen_count > 0 THEN (
    SELECT COALESCE(jsonb_agg(id), device_signal_facts.event_ids_sample)
    FROM (SELECT DISTINCT value AS id
          FROM jsonb_array_elements_text(
            COALESCE(EXCLUDED.event_ids_sample,'[]'::jsonb) ||
            COALESCE(device_signal_facts.event_ids_sample,'[]'::jsonb))
          LIMIT 20) sub)
    ELSE device_signal_facts.event_ids_sample END,
  updated_at = now()
WHERE device_signal_facts.value IS DISTINCT FROM EXCLUDED.value
   OR device_signal_facts.confidence < EXCLUDED.confidence
   OR device_signal_facts.weight < EXCLUDED.weight
   OR device_signal_facts.first_seen > EXCLUDED.first_seen
   OR device_signal_facts.last_seen < EXCLUDED.last_seen
   OR EXCLUDED.seen_count > 0`,
		sensorID, pick(signalID), pick(ip), pick(source), pick(kind), pick(value), pick(normalized), pick(strength),
		pickFloat(confidence), pickInt(weight), pickTime(firstSeen), pickTime(lastSeen), seenCounts, samples)
	return err
}

// changedEndpointDeviceProfiles keeps the items whose stored profile differs. A missing
// stored row always counts as changed.
func changedEndpointDeviceProfiles(ctx context.Context, tx *sql.Tx, items []EndpointDeviceInventory) ([]EndpointDeviceInventory, error) {
	if len(items) == 0 {
		return nil, nil
	}
	ids := make([]string, 0, len(items))
	for _, item := range items {
		ids = append(ids, item.EndpointID)
	}
	rows, err := tx.QueryContext(ctx, `SELECT endpoint_id, vendor, brand, model, device_type, os_family, recognition_confidence, vendor_confidence, brand_confidence, model_confidence, device_type_confidence, os_family_confidence, recognition_source, fingerprint_version, randomized_mac, recognition_conflict
FROM endpoint_device_profiles WHERE endpoint_id = ANY($1::text[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type profileKey struct {
		vendor, brand, model, deviceType, osFamily string
		recognitionSource, fingerprintVersion      string
		recognitionConfidence, vendorConfidence    float64
		brandConfidence, modelConfidence           float64
		deviceTypeConfidence, osFamilyConfidence   float64
		randomizedMAC, recognitionConflict         bool
	}
	stored := map[string]profileKey{}
	for rows.Next() {
		var key profileKey
		var endpointID string
		if err = rows.Scan(&endpointID, &key.vendor, &key.brand, &key.model, &key.deviceType, &key.osFamily,
			&key.recognitionConfidence, &key.vendorConfidence, &key.brandConfidence, &key.modelConfidence,
			&key.deviceTypeConfidence, &key.osFamilyConfidence, &key.recognitionSource, &key.fingerprintVersion,
			&key.randomizedMAC, &key.recognitionConflict); err != nil {
			return nil, err
		}
		stored[endpointID] = key
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	out := make([]EndpointDeviceInventory, 0, len(items))
	for _, item := range items {
		current, found := stored[item.EndpointID]
		if !found {
			out = append(out, item)
			continue
		}
		if current.vendor != item.Vendor || current.brand != item.Brand || current.model != item.Model ||
			current.deviceType != item.DeviceType || current.osFamily != item.OSFamily ||
			current.recognitionConfidence != item.RecognitionConfidence || current.vendorConfidence != item.VendorConfidence ||
			current.brandConfidence != item.BrandConfidence || current.modelConfidence != item.ModelConfidence ||
			current.deviceTypeConfidence != item.DeviceTypeConfidence || current.osFamilyConfidence != item.OSFamilyConfidence ||
			current.recognitionSource != item.RecognitionSource || current.fingerprintVersion != item.FingerprintVersion ||
			current.randomizedMAC != item.RandomizedMAC || current.recognitionConflict != item.RecognitionConflict {
			out = append(out, item)
		}
	}
	return out, nil
}

// Identity write serialisation.
//
// identityWriteLockKey is a single advisory key for every identity writer in the cluster:
// they all materialize the same endpoint, session and history rows, so the only way to
// avoid cross-writer lock queues is to admit one writer at a time.
const identityWriteLockSQL = `SELECT pg_try_advisory_xact_lock(hashtextextended('proxy-sentinel-identity-write', 7137))`

// tryIdentityWriteLock reports whether this transaction may write identity state now. The
// materializers use it to skip a batch instead of queueing behind another writer.
func tryIdentityWriteLock(ctx context.Context, tx *sql.Tx) (bool, error) {
	if err := boundIdentityStatements(ctx, tx); err != nil {
		return false, err
	}
	var locked bool
	if err := tx.QueryRowContext(ctx, identityWriteLockSQL).Scan(&locked); err != nil {
		return false, err
	}
	return locked, nil
}

// lockIdentityWrite waits for the identity write lock. The transaction's deadline bounds
// the wait, and this transaction already holding the lock may take it again.
func lockIdentityWrite(ctx context.Context, tx *sql.Tx) error {
	return lockIdentityWriteScoped(ctx, tx, "")
}

func lockIdentityWriteScoped(ctx context.Context, tx *sql.Tx, scope string) error {
	if err := boundIdentityStatements(ctx, tx); err != nil {
		return err
	}
	lockName := IdentityWriteLockName(scope)
	// 当启用分区锁时，分区写者先持有全局共享意向锁，确保与全局/混合批次排他锁严格互斥。
	if lockName != AdvisoryLockIdentityWriteName {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1, $2))`, AdvisoryLockIdentityWriteName, AdvisoryLockIdentityWriteSeed); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, $2))`, lockName, AdvisoryLockIdentityWriteSeed)
	return err
}

// ErrIdentityWriteLockBusy reports that a batch gave up waiting for the identity write
// lock. The cursor does not move, so the batch is retried; the error keeps the stall visible.
var ErrIdentityWriteLockBusy = errors.New("identity write lock busy")

func awaitIdentityWriteLock(ctx context.Context, tx *sql.Tx, budget time.Duration) (bool, error) {
	return awaitIdentityWriteLockScoped(ctx, tx, "", budget)
}

func awaitIdentityWriteLockScoped(ctx context.Context, tx *sql.Tx, scope string, budget time.Duration) (bool, error) {
	if err := boundIdentityStatements(ctx, tx); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT set_config('lock_timeout',$1,true)`, strconv.FormatInt(max(1, budget.Milliseconds()), 10)); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT identity_write_lock`); err != nil {
		return false, err
	}
	lockName := IdentityWriteLockName(scope)
	var err error
	if lockName != AdvisoryLockIdentityWriteName {
		_, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1, $2))`, AdvisoryLockIdentityWriteName, AdvisoryLockIdentityWriteSeed)
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, $2))`, lockName, AdvisoryLockIdentityWriteSeed)
	}
	if err != nil {
		var pgErr interface{ SQLState() string }
		if errors.As(err, &pgErr) && pgErr.SQLState() == "55P03" {
			if _, rollbackErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT identity_write_lock`); rollbackErr != nil {
				return false, rollbackErr
			}
			return false, nil
		}
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT identity_write_lock`); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT set_config('lock_timeout','0',true)`); err != nil {
		return false, err
	}
	return true, nil
}

// Client cancellation alone can leave a disconnected backend doing expensive
// history I/O while retaining its advisory lock. Enforce the remaining budget
// inside PostgreSQL as well; SET LOCAL never changes other connections.
// enqueueSharedDeviceProfileJobs marks shared device profile jobs dirty for the given
// endpoint/MAC pairs in one batch SQL, replacing the per-row PL/pgSQL trigger that
// previously ran inside every account_sessions and projection INSERT.
func enqueueSharedDeviceProfileJobs(ctx context.Context, tx *sql.Tx, sessions []AccountSession, observedAt time.Time) error {
	endpointSet := map[string]struct{}{}
	macSet := map[string]struct{}{}
	for _, s := range sessions {
		if s.EndpointID != "" {
			endpointSet[s.EndpointID] = struct{}{}
		}
		if normalized := normalizedSharedProfileMAC(s.MAC); normalized != "" {
			macSet[normalized] = struct{}{}
		}
	}
	if len(endpointSet) == 0 && len(macSet) == 0 {
		return nil
	}
	endpoints := make([]string, 0, len(endpointSet))
	for id := range endpointSet {
		endpoints = append(endpoints, id)
	}
	macs := make([]string, 0, len(macSet))
	for m := range macSet {
		macs = append(macs, m)
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO shared_device_profile_jobs(subject_key,sensor_id,campus_id,endpoint_id,mac,ip,vlan,observed_at)
SELECT DISTINCT ON (k.key)
  k.key, p.sensor_id, coalesce(p.campus_id,''), coalesce(p.endpoint_id,''),
  coalesce(p.mac,''), p.primary_ip, coalesce(p.vlan,''), $3
FROM shared_device_profiles p
CROSS JOIN LATERAL (SELECT
  coalesce(nullif(p.sensor_id,''),'') || ':' ||
  CASE WHEN coalesce(p.endpoint_id,'')<>'' THEN 'endpoint:'||p.endpoint_id
       WHEN regexp_replace(lower(coalesce(p.mac,'')),'[^0-9a-f]','','g')<>'' THEN 'mac:'||regexp_replace(lower(p.mac),'[^0-9a-f]','','g')
       ELSE 'address:'||coalesce(p.campus_id,'')||':'||coalesce(p.vlan,'')||':'||host(p.primary_ip)
  END AS key
) k
WHERE p.merged_into_profile_id IS NULL
  AND (p.endpoint_id = ANY($1::text[]) OR regexp_replace(lower(p.mac),'[^0-9a-f]','','g') = ANY($2::text[]))
  AND $3 >= (SELECT cutover_at FROM shared_device_profile_runtime WHERE singleton)
ORDER BY k.key,p.profile_id
ON CONFLICT(subject_key) DO UPDATE SET
  sensor_id = CASE WHEN EXCLUDED.sensor_id<>'' THEN EXCLUDED.sensor_id ELSE shared_device_profile_jobs.sensor_id END,
  campus_id = CASE WHEN EXCLUDED.campus_id<>'' THEN EXCLUDED.campus_id ELSE shared_device_profile_jobs.campus_id END,
  endpoint_id = CASE WHEN EXCLUDED.endpoint_id<>'' THEN EXCLUDED.endpoint_id ELSE shared_device_profile_jobs.endpoint_id END,
  mac = CASE WHEN EXCLUDED.mac<>'' THEN EXCLUDED.mac ELSE shared_device_profile_jobs.mac END,
  ip = coalesce(EXCLUDED.ip, shared_device_profile_jobs.ip),
  vlan = CASE WHEN EXCLUDED.vlan<>'' THEN EXCLUDED.vlan ELSE shared_device_profile_jobs.vlan END,
  observed_at = greatest(shared_device_profile_jobs.observed_at, EXCLUDED.observed_at),
  dirty_since = CASE WHEN shared_device_profile_jobs.processed_generation>=shared_device_profile_jobs.dirty_generation THEN now() ELSE shared_device_profile_jobs.dirty_since END,
  dirty_generation = shared_device_profile_jobs.dirty_generation+1,
  not_before = least(shared_device_profile_jobs.not_before, now()),
  updated_at = now()
-- An unclaimed dirty job will read the latest committed session state. It
-- already represents all pending changes for this subject; adding another
-- generation or refreshing its scheduling timestamp does no useful work.
-- A live lease is different: its reader may have taken a snapshot already,
-- so a concurrent change must leave a newer generation pending.
WHERE shared_device_profile_jobs.processed_generation>=shared_device_profile_jobs.dirty_generation
 OR shared_device_profile_jobs.lease_until>=now()
 OR shared_device_profile_jobs.not_before>now()
 OR (shared_device_profile_jobs.sensor_id,shared_device_profile_jobs.campus_id,
     shared_device_profile_jobs.endpoint_id,shared_device_profile_jobs.mac,
     shared_device_profile_jobs.ip,shared_device_profile_jobs.vlan)
    IS DISTINCT FROM (EXCLUDED.sensor_id,EXCLUDED.campus_id,EXCLUDED.endpoint_id,
     EXCLUDED.mac,EXCLUDED.ip,EXCLUDED.vlan)`, endpoints, macs, observedAt)
	return err
}

func boundIdentityStatements(ctx context.Context, tx *sql.Tx) error {
	budget := identityWorkBudget
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline))
	}
	if budget <= 0 {
		return context.DeadlineExceeded
	}
	_, err := tx.ExecContext(ctx, `SELECT set_config('statement_timeout',$1,true)`, strconv.FormatInt(max(1, budget.Milliseconds()), 10))
	return err
}
