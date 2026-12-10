package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"proxy-sentinel/internal/sharedaccess"
)

// SharedScoringConfigSettingKey 为共享评分配置在 control_plane_settings 表中的主键。
const SharedScoringConfigSettingKey = "shared_access_scoring_config"

const sharedScoringConfigCacheTTL = 5 * time.Second

// SharedScoringConfigStore 定义共享评分配置的读取、更新、重置与缓存失效能力。
type SharedScoringConfigStore interface {
	GetSharedScoringConfig(ctx context.Context) (sharedaccess.BehaviorScoringConfig, error)
	SaveSharedScoringConfig(ctx context.Context, updates []sharedaccess.BehaviorScoringSignalUpdate, updatedBy string) (sharedaccess.BehaviorScoringConfig, error)
	ResetSharedScoringConfig(ctx context.Context, updatedBy string) (sharedaccess.BehaviorScoringConfig, error)
	InvalidateSharedScoringConfigCache()
}

var _ SharedScoringConfigStore = (*DBStore)(nil)

type sharedScoringConfigCacheEntry struct {
	config    sharedaccess.BehaviorScoringConfig
	expiresAt time.Time
}

var (
	sharedScoringConfigCacheMu sync.Mutex
	sharedScoringConfigCache   = map[*sql.DB]sharedScoringConfigCacheEntry{}
	scoringConfigNow           = time.Now
)

// ActiveSharedScoringConfig 读取当前生效的共享评分配置；当数据库不可用或未初始化时回退为默认配置。
func (s *DBStore) ActiveSharedScoringConfig(ctx context.Context) sharedaccess.BehaviorScoringConfig {
	if s == nil || s.pg == nil || s.pg.db == nil {
		return sharedaccess.DefaultBehaviorScoringConfig()
	}
	cfg, err := s.GetSharedScoringConfig(ctx)
	if err != nil {
		if stale, ok := staleSharedScoringConfig(s.pg.db); ok {
			return stale
		}
		return sharedaccess.DefaultBehaviorScoringConfig()
	}
	return cfg
}

// GetSharedScoringConfig 读取共享评分配置（带 5 秒内存缓存）。
func (s *DBStore) GetSharedScoringConfig(ctx context.Context) (sharedaccess.BehaviorScoringConfig, error) {
	if s == nil || s.pg == nil {
		return sharedaccess.DefaultBehaviorScoringConfig(), nil
	}
	return GetSharedScoringConfigWithDB(ctx, s.pg.db)
}

// SaveSharedScoringConfig 更新共享评分配置并立即失效内存缓存。
func (s *DBStore) SaveSharedScoringConfig(ctx context.Context, updates []sharedaccess.BehaviorScoringSignalUpdate, updatedBy string) (sharedaccess.BehaviorScoringConfig, error) {
	if s == nil || s.pg == nil {
		return sharedaccess.BehaviorScoringConfig{}, errors.New("shared scoring config store requires postgres")
	}
	return SaveSharedScoringConfigWithDB(ctx, s.pg.db, updates, updatedBy)
}

// ResetSharedScoringConfig 恢复默认共享评分配置并立即失效内存缓存。
func (s *DBStore) ResetSharedScoringConfig(ctx context.Context, updatedBy string) (sharedaccess.BehaviorScoringConfig, error) {
	if s == nil || s.pg == nil {
		return sharedaccess.BehaviorScoringConfig{}, errors.New("shared scoring config store requires postgres")
	}
	return ResetSharedScoringConfigWithDB(ctx, s.pg.db, updatedBy)
}

// InvalidateSharedScoringConfigCache 立即失效当前存储实例关联的评分配置缓存。
func (s *DBStore) InvalidateSharedScoringConfigCache() {
	if s == nil || s.pg == nil {
		return
	}
	InvalidateSharedScoringConfigCacheForDB(s.pg.db)
}

// GetSharedScoringConfigWithDB 从指定 PostgreSQL 连接读取共享评分配置，并维护短 TTL 内存缓存。
func GetSharedScoringConfigWithDB(ctx context.Context, db *sql.DB) (sharedaccess.BehaviorScoringConfig, error) {
	if db == nil {
		return sharedaccess.DefaultBehaviorScoringConfig(), nil
	}
	now := scoringConfigNow()
	if cached, ok := cachedSharedScoringConfig(db, now); ok {
		return cached, nil
	}
	var raw []byte
	err := db.QueryRowContext(ctx, `SELECT setting_value FROM control_plane_settings WHERE setting_key=$1`, SharedScoringConfigSettingKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		cfg := sharedaccess.DefaultBehaviorScoringConfig()
		storeSharedScoringConfigCache(db, cfg, now.Add(sharedScoringConfigCacheTTL))
		return cfg, nil
	}
	if err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	var loaded sharedaccess.BehaviorScoringConfig
	if len(raw) > 0 {
		if err = json.Unmarshal(raw, &loaded); err != nil {
			return sharedaccess.BehaviorScoringConfig{}, err
		}
	}
	cfg := sharedaccess.NormalizeBehaviorScoringConfig(loaded)
	storeSharedScoringConfigCache(db, cfg, now.Add(sharedScoringConfigCacheTTL))
	return cfg, nil
}

// SaveSharedScoringConfigWithDB 在事务中更新控制面设置表中的共享评分配置，提交后立即失效缓存。
func SaveSharedScoringConfigWithDB(ctx context.Context, db *sql.DB, updates []sharedaccess.BehaviorScoringSignalUpdate, updatedBy string) (sharedaccess.BehaviorScoringConfig, error) {
	now := scoringConfigNow()
	if _, err := sharedaccess.DefaultBehaviorScoringConfig().ApplyUpdates(updates, updatedBy, now); err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	if db == nil {
		return sharedaccess.BehaviorScoringConfig{}, errors.New("shared scoring config store requires postgres")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	defer tx.Rollback()

	current, err := loadSharedScoringConfigTx(ctx, tx)
	if err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	next, err := current.ApplyUpdates(updates, updatedBy, now)
	if err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	if err = upsertSharedScoringConfigTx(ctx, tx, next); err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	if err = tx.Commit(); err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	InvalidateSharedScoringConfigCacheForDB(db)
	return next, nil
}

// ResetSharedScoringConfigWithDB 将共享评分配置恢复为默认值并持久化，提交后立即失效缓存。
func ResetSharedScoringConfigWithDB(ctx context.Context, db *sql.DB, updatedBy string) (sharedaccess.BehaviorScoringConfig, error) {
	if db == nil {
		return sharedaccess.BehaviorScoringConfig{}, errors.New("shared scoring config store requires postgres")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	defer tx.Rollback()

	current, err := loadSharedScoringConfigTx(ctx, tx)
	if err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	next := sharedaccess.ResetBehaviorScoringConfig(current, updatedBy, scoringConfigNow())
	if err = upsertSharedScoringConfigTx(ctx, tx, next); err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	if err = tx.Commit(); err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	InvalidateSharedScoringConfigCacheForDB(db)
	return next, nil
}

// InvalidateSharedScoringConfigCacheForDB 清除指定数据库连接的评分配置缓存。
func InvalidateSharedScoringConfigCacheForDB(db *sql.DB) {
	if db == nil {
		return
	}
	sharedScoringConfigCacheMu.Lock()
	delete(sharedScoringConfigCache, db)
	sharedScoringConfigCacheMu.Unlock()
}

func loadSharedScoringConfigTx(ctx context.Context, tx *sql.Tx) (sharedaccess.BehaviorScoringConfig, error) {
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT setting_value FROM control_plane_settings WHERE setting_key=$1 FOR UPDATE`, SharedScoringConfigSettingKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return sharedaccess.DefaultBehaviorScoringConfig(), nil
	}
	if err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	var loaded sharedaccess.BehaviorScoringConfig
	if len(raw) > 0 {
		if err = json.Unmarshal(raw, &loaded); err != nil {
			return sharedaccess.BehaviorScoringConfig{}, err
		}
	}
	return sharedaccess.NormalizeBehaviorScoringConfig(loaded), nil
}

func upsertSharedScoringConfigTx(ctx context.Context, tx *sql.Tx, cfg sharedaccess.BehaviorScoringConfig) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO control_plane_settings(setting_key,setting_value,updated_at)
VALUES($1,$2::jsonb,now())
ON CONFLICT(setting_key) DO UPDATE SET setting_value=EXCLUDED.setting_value,updated_at=now()`, SharedScoringConfigSettingKey, string(raw))
	return err
}

func cachedSharedScoringConfig(db *sql.DB, now time.Time) (sharedaccess.BehaviorScoringConfig, bool) {
	sharedScoringConfigCacheMu.Lock()
	defer sharedScoringConfigCacheMu.Unlock()
	entry, ok := sharedScoringConfigCache[db]
	if !ok || !now.Before(entry.expiresAt) {
		return sharedaccess.BehaviorScoringConfig{}, false
	}
	return entry.config, true
}

func staleSharedScoringConfig(db *sql.DB) (sharedaccess.BehaviorScoringConfig, bool) {
	sharedScoringConfigCacheMu.Lock()
	defer sharedScoringConfigCacheMu.Unlock()
	entry, ok := sharedScoringConfigCache[db]
	if !ok {
		return sharedaccess.BehaviorScoringConfig{}, false
	}
	return entry.config, true
}

func storeSharedScoringConfigCache(db *sql.DB, cfg sharedaccess.BehaviorScoringConfig, expiresAt time.Time) {
	sharedScoringConfigCacheMu.Lock()
	defer sharedScoringConfigCacheMu.Unlock()
	if len(sharedScoringConfigCache) > 64 {
		now := scoringConfigNow()
		for k, v := range sharedScoringConfigCache {
			if !now.Before(v.expiresAt) {
				delete(sharedScoringConfigCache, k)
			}
		}
	}
	sharedScoringConfigCache[db] = sharedScoringConfigCacheEntry{
		config:    cfg,
		expiresAt: expiresAt,
	}
}
