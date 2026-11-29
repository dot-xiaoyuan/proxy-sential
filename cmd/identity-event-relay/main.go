package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"proxy-sentinel/internal/eventbus"
)

const relayTopic = "ps.identity.events.v1"

type identityEvent struct {
	SchemaVersion   int             `json:"schema_version"`
	EventType       string          `json:"event_type"`
	SessionID       string          `json:"session_id"`
	AccountID       string          `json:"account_id"`
	EndpointID      string          `json:"endpoint_id"`
	IP              string          `json:"ip"`
	MAC             string          `json:"mac"`
	Source          string          `json:"source"`
	SensorID        string          `json:"sensor_id"`
	StartedAt       *time.Time      `json:"started_at,omitempty"`
	EndedAt         *time.Time      `json:"ended_at,omitempty"`
	LastConfirmedAt *time.Time      `json:"last_confirmed_at,omitempty"`
	IdentityConf    float64         `json:"identity_confidence"`
	VLAN            string          `json:"vlan"`
	NASIP           string          `json:"nas_ip"`
	SessionStatus   string          `json:"session_status"`
	PolicyMetadata  json.RawMessage `json:"policy_metadata,omitempty"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

func main() {
	pgDSN := flag.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN")
	brokers := flag.String("brokers", os.Getenv("PROXY_SENTINEL_EVENT_BUS_BROKERS"), "Kafka brokers")
	topic := flag.String("topic", relayTopic, "identity topic")
	clientID := flag.String("client-id", "identity-event-relay", "Kafka client id")
	interval := flag.Duration("interval", time.Second, "poll interval")
	lookback := flag.Duration("lookback", time.Minute, "initial lookback when no cursor exists")
	replayWindow := flag.Duration("replay-window", 2*time.Second, "safe lookback window to catch out-of-order concurrent commits before cursor")
	flag.Parse()
	if strings.TrimSpace(*pgDSN) == "" || strings.TrimSpace(*brokers) == "" {
		fmt.Fprintln(os.Stderr, "identity-event-relay requires postgres-dsn and brokers")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	pool, err := pgxpool.New(ctx, *pgDSN)
	if err != nil {
		fmt.Fprintln(os.Stderr, "identity-event-relay:", err)
		os.Exit(2)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "identity-event-relay:", err)
		os.Exit(2)
	}
	producer, err := eventbus.NewKafkaProducer(eventbus.Config{
		Enabled: true, Brokers: splitBrokers(*brokers), ClientID: *clientID,
		DiscoveryTopic: *topic, Linger: 5 * time.Millisecond, Queue: 8192, MaxRecordBytes: 900 << 10,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "identity-event-relay:", err)
		os.Exit(2)
	}
	defer producer.Close()
	if err := ensureCursor(ctx, pool, *lookback); err != nil {
		fmt.Fprintln(os.Stderr, "identity-event-relay:", err)
		os.Exit(2)
	}
	log.Printf("identity-event-relay started topic=%s brokers=%s replay_window=%s", *topic, *brokers, *replayWindow)
	dedup := newRelayDedup(*replayWindow)
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		if err := relayBatch(ctx, pool, producer, *topic, *replayWindow, dedup); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("identity-event-relay: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func ensureCursor(ctx context.Context, pool *pgxpool.Pool, lookback time.Duration) error {
	_, err := pool.Exec(ctx, `INSERT INTO identity_event_relay_state(singleton,updated_at,session_id)
VALUES(TRUE, now()-$1::interval, '') ON CONFLICT(singleton) DO NOTHING`, fmt.Sprintf("%d seconds", int(lookback.Seconds())))
	return err
}

type sessionRow struct {
	SessionID, AccountID, EndpointID, IP, MAC, Source, SensorID, VLAN, NASIP, Status string
	Started, Ended, Confirmed, Updated                                               *time.Time
	Confidence                                                                       float64
	Policy                                                                           []byte
}

type relayDedup struct {
	window time.Duration
	seen   map[string]time.Time
}

func newRelayDedup(window time.Duration) *relayDedup {
	if window < 0 {
		window = 0
	}
	return &relayDedup{window: window, seen: make(map[string]time.Time)}
}

func (d *relayDedup) alreadySent(sessionID string, updatedAt time.Time) bool {
	if d == nil || d.window <= 0 {
		return false
	}
	prev, ok := d.seen[sessionID]
	return ok && !updatedAt.After(prev)
}

func (d *relayDedup) markSent(sessionID string, updatedAt time.Time) {
	if d == nil || d.window <= 0 {
		return
	}
	if prev, ok := d.seen[sessionID]; !ok || updatedAt.After(prev) {
		d.seen[sessionID] = updatedAt
	}
}

func (d *relayDedup) prune(cursor time.Time) {
	if d == nil || d.window <= 0 || len(d.seen) == 0 {
		return
	}
	cutoff := cursor.Add(-2 * d.window)
	for id, ts := range d.seen {
		if ts.Before(cutoff) {
			delete(d.seen, id)
		}
	}
}

func computeRelayScanStart(cursor time.Time, cursorID string, replayWindow time.Duration) (time.Time, string) {
	if replayWindow <= 0 || cursor.IsZero() {
		return cursor, cursorID
	}
	return cursor.Add(-replayWindow), ""
}

func advanceRelayCursor(prevTime time.Time, prevID string, rows []sessionRow) (time.Time, string) {
	nextTime, nextID := prevTime, prevID
	for _, r := range rows {
		ts := derefTime(r.Updated)
		if ts.After(nextTime) || (ts.Equal(nextTime) && r.SessionID > nextID) {
			nextTime = ts
			nextID = r.SessionID
		}
	}
	return nextTime, nextID
}

const (
	relayPageSize            = 500
	relayMaxPagesPerRun      = 20
	relayMaxReplayCatchupRun = 1000
)

func relayBatch(ctx context.Context, pool *pgxpool.Pool, producer *eventbus.KafkaProducer, topic string, replayWindow time.Duration, dedup *relayDedup) error {
	var cursor time.Time
	var cursorID string
	if err := pool.QueryRow(ctx, `SELECT updated_at,session_id FROM identity_event_relay_state WHERE singleton=TRUE`).Scan(&cursor, &cursorID); err != nil {
		return err
	}
	origCursor, origCursorID := cursor, cursorID
	scanStart, scanID := computeRelayScanStart(cursor, cursorID, replayWindow)
	totalSent := 0
	totalScanned := 0
	nextTime, nextID := cursor, cursorID
	forwardPages := 0

	for page := 0; page < relayMaxReplayCatchupRun; page++ {
		rows, err := pool.Query(ctx, `SELECT session_id,coalesce(account_id,''),coalesce(endpoint_id,''),
coalesce(host(ip),''),coalesce(mac,''),coalesce(source,''),coalesce(sensor_id,''),
started_at,ended_at,last_confirmed_at,identity_confidence,coalesce(vlan,''),coalesce(host(nas_ip),''),
coalesce(session_status,''),coalesce(policy_metadata,'{}'::jsonb),updated_at
FROM account_sessions
WHERE (updated_at,session_id) > ($1,$2)
ORDER BY updated_at,session_id LIMIT $3`, scanStart, scanID, relayPageSize)
		if err != nil {
			return err
		}
		list := make([]sessionRow, 0, relayPageSize)
		for rows.Next() {
			var r sessionRow
			if err := rows.Scan(&r.SessionID, &r.AccountID, &r.EndpointID, &r.IP, &r.MAC, &r.Source, &r.SensorID,
				&r.Started, &r.Ended, &r.Confirmed, &r.Confidence, &r.VLAN, &r.NASIP, &r.Status, &r.Policy, &r.Updated); err != nil {
				rows.Close()
				return err
			}
			list = append(list, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(list) == 0 {
			break
		}
		totalScanned += len(list)
		toSend := make([]sessionRow, 0, len(list))
		for _, r := range list {
			if dedup != nil && dedup.alreadySent(r.SessionID, derefTime(r.Updated)) {
				continue
			}
			toSend = append(toSend, r)
		}
		if len(toSend) > 0 {
			var wg sync.WaitGroup
			var mu sync.Mutex
			var firstErr error
			for _, r := range toSend {
				event := identityEvent{
					SchemaVersion: 1, EventType: "identity_session", SessionID: r.SessionID,
					AccountID: r.AccountID, EndpointID: r.EndpointID, IP: r.IP, MAC: r.MAC,
					Source: r.Source, SensorID: r.SensorID, StartedAt: r.Started, EndedAt: r.Ended,
					LastConfirmedAt: r.Confirmed, IdentityConf: r.Confidence, VLAN: r.VLAN,
					NASIP: r.NASIP, SessionStatus: r.Status, PolicyMetadata: json.RawMessage(r.Policy), UpdatedAt: derefTime(r.Updated),
				}
				raw, err := json.Marshal(event)
				if err != nil {
					return err
				}
				wg.Add(1)
				if err := producer.Produce(ctx, eventbus.Record{
					Topic: topic, Key: []byte(r.SessionID), Value: raw,
					Headers: map[string]string{"event_type": "identity_session", "schema_version": "1"},
				}, func(deliveryErr error) {
					defer wg.Done()
					if deliveryErr != nil {
						mu.Lock()
						if firstErr == nil {
							firstErr = deliveryErr
						}
						mu.Unlock()
					}
				}); err != nil {
					wg.Done()
					return err
				}
			}
			wg.Wait()
			if err := producer.Flush(ctx); err != nil {
				return err
			}
			if firstErr != nil {
				return firstErr
			}
			for _, r := range toSend {
				dedup.markSent(r.SessionID, derefTime(r.Updated))
			}
			totalSent += len(toSend)
		}
		nextTime, nextID = advanceRelayCursor(nextTime, nextID, list)
		if nextTime.After(cursor) || (nextTime.Equal(cursor) && nextID > cursorID) {
			if _, err := pool.Exec(ctx, `UPDATE identity_event_relay_state SET updated_at=$1,session_id=$2 WHERE singleton=TRUE`, nextTime, nextID); err != nil {
				return err
			}
			cursor, cursorID = nextTime, nextID
		}
		last := list[len(list)-1]
		lastTS := derefTime(last.Updated)
		if len(list) < relayPageSize {
			break
		}
		// 越过本轮进入时的 origCursor 后，最多连续翻 relayMaxPagesPerRun 页追平积压；
		// 尚未越过 origCursor 时继续推进扫描窗，避免高密度 2 秒窗口超过 10,000 行陷入活锁。
		passedOrig := lastTS.After(origCursor) || (lastTS.Equal(origCursor) && last.SessionID >= origCursorID)
		if passedOrig {
			forwardPages++
			if forwardPages >= relayMaxPagesPerRun {
				break
			}
		}
		scanStart, scanID = lastTS, last.SessionID
	}
	dedup.prune(nextTime)
	if totalSent > 0 {
		log.Printf("identity-event-relay: produced=%d scanned=%d through=%s", totalSent, totalScanned, nextTime.UTC().Format(time.RFC3339Nano))
	}
	return nil
}

func derefTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

func splitBrokers(raw string) []string {
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if broker := strings.TrimSpace(part); broker != "" {
			out = append(out, broker)
		}
	}
	return out
}
