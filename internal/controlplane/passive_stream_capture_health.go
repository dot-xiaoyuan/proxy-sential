package controlplane

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const passiveStreamDisabledCacheTTL = 30 * time.Second

// passiveStreamHealthCache 仅缓存已确认处于 disabled 状态的被动采集探针结果，
// 避免已停用 204 被动发现的节点在每次 /readyz 重复查询大表并在高 I/O 尖峰时误报 800ms 超时；
// 活跃、延迟或故障状态始终实时查询不缓存。
type passiveStreamHealthCache struct {
	mu          sync.RWMutex
	sensor      string
	disabledTil time.Time
}

func (c *passiveStreamHealthCache) check(ctx context.Context, db *sql.DB, sensor string, now time.Time) componentHealth {
	if c != nil {
		c.mu.RLock()
		hit := c.sensor == sensor && now.Before(c.disabledTil)
		c.mu.RUnlock()
		if hit {
			return componentHealth{Status: "disabled"}
		}
	}
	item := passiveStreamCaptureHealth(ctx, db, sensor)
	if c != nil {
		c.mu.Lock()
		if item.Status == "disabled" {
			c.sensor = sensor
			c.disabledTil = now.Add(passiveStreamDisabledCacheTTL)
		} else if c.sensor == sensor {
			c.disabledTil = time.Time{}
		}
		c.mu.Unlock()
	}
	return item
}

// passiveStreamCaptureHealth is intentionally optional on /readyz. A backlog
// pause is an operational fault, but making the API restart on that condition
// would make the discovery worker repeat its expensive journal recovery.
// Capture and projection watermarks are distinct: neither proves that every
// source segment has been projected, because journal pending state is local.
func passiveStreamCaptureHealth(ctx context.Context, db *sql.DB, sensor string) componentHealth {
	var enabled int64
	var captured sql.NullTime
	var captureError sql.NullString
	err := db.QueryRowContext(ctx, `SELECT count(*),min(updated_at),min(nullif(error,''))
 FROM discovery_protocol_runtime
 WHERE sensor_id=$1 AND owner='discovery-worker' AND enabled`, sensor).Scan(&enabled, &captured, &captureError)
	if err != nil {
		return componentHealth{Status: "unavailable", Error: "capture_watermark_read_failed"}
	}
	now := time.Now()
	item := classifyPassiveStreamCapture(enabled, captured, captureError, now)
	var epoch string
	// 先查当前传感器最新 active passive-discovery cutover，再用范围等值(>= AND <=)
	// 配合 ORDER BY epoch ASC, projected_at DESC 强制命中 stream_projection_segments_epoch
	// 索引，避免通用执行计划误走 projected_cursor 倒扫全表导致 /readyz 超时。
	err = db.QueryRowContext(ctx, `SELECT epoch FROM stream_source_cutovers
 WHERE sensor_id=$1 AND source_kind='passive-discovery' AND state='active'
 ORDER BY cutover_at DESC LIMIT 1`, sensor).Scan(&epoch)
	var acceptedAt, projectedAt time.Time
	if err == nil {
		err = db.QueryRowContext(ctx, `SELECT accepted_at,projected_at FROM stream_projection_segments
 WHERE epoch>=$1 AND epoch<=$1
 ORDER BY epoch ASC,projected_at DESC LIMIT 1`, epoch).Scan(&acceptedAt, &projectedAt)
	}
	if errors.Is(err, sql.ErrNoRows) {
		if enabled == 0 && !captureError.Valid {
			return componentHealth{Status: "disabled"}
		}
		if item.Status == "ready" {
			item.Status = "initializing"
		}
		item.Error = strings.TrimSpace(item.Error + " projection_watermark_absent")
		return item
	}
	if err != nil {
		if item.Status == "ready" {
			item.Status = "unavailable"
		}
		item.Error = strings.TrimSpace(item.Error + " projection_watermark_read_failed")
		return item
	}
	item.SourceEpoch = epoch
	item.LastProjectedInputAt = acceptedAt.UTC().Format(time.RFC3339Nano)
	item.ProcessedAt = projectedAt.UTC().Format(time.RFC3339Nano)
	lag := max(0, projectedAt.Sub(acceptedAt).Seconds())
	item.ProcessingLagSeconds = &lag
	if lag > (5 * time.Minute).Seconds() {
		if item.Status == "ready" {
			item.Status = "delayed"
		}
		item.Error = strings.TrimSpace(item.Error + " " + fmt.Sprintf("last_completed_processing_lag=%s", time.Duration(lag*float64(time.Second)).Round(time.Second)))
	}
	// A quiet source may have no new segment to project. Without the local
	// journal cursor, an old completion cannot prove either a current backlog
	// or that the projection is caught up.
	if now.Sub(projectedAt) > 5*time.Minute {
		if item.Status == "ready" {
			item.Status = "unknown"
		}
		item.Error = strings.TrimSpace(item.Error + " projection_progress_unverified")
	}
	return item
}

func classifyPassiveStreamCapture(enabled int64, captured sql.NullTime, captureError sql.NullString, now time.Time) componentHealth {
	item := componentHealth{Status: "ready", SourceProgressStatus: "unverified"}
	if enabled == 0 {
		item.Status, item.Error = "initializing", "passive_capture_not_configured"
		return item
	}
	if !captured.Valid {
		item.Status, item.Error = "stale", "capture_watermark_absent"
		return item
	}
	item.UpdatedAt = captured.Time.UTC().Format(time.RFC3339Nano)
	if captured.Time.After(now.Add(5 * time.Second)) {
		item.Status, item.Error = "failed", "capture_watermark_in_future"
		return item
	}
	age := now.Sub(captured.Time)
	if age > 5*time.Minute {
		item.Status, item.Error = "stale", fmt.Sprintf("capture_heartbeat_stale age=%s", age.Round(time.Second))
		return item
	}
	if age > 15*time.Second {
		item.Status, item.Error = "delayed", fmt.Sprintf("capture_heartbeat_stale age=%s", age.Round(time.Second))
		return item
	}
	if captureError.Valid && strings.TrimSpace(captureError.String) != "" {
		item.Status = "failed"
		item.Error = "capture_runtime_error"
		if captureError.String == "capture_heartbeat_stale" {
			item.Status, item.Error = "delayed", "capture_heartbeat_stale"
		}
	}
	return item
}
