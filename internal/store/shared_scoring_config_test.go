package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"proxy-sentinel/internal/sharedaccess"
)

func TestSharedScoringConfigStoreCacheSaveAndReset(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	baseNow := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	prevNow := scoringConfigNow
	scoringConfigNow = func() time.Time { return baseNow }
	defer func() {
		scoringConfigNow = prevNow
		InvalidateSharedScoringConfigCacheForDB(db)
	}()

	s := &DBStore{pg: &PostgresStore{db: db}}

	// 1. 初次读取无记录，返回默认配置并缓存 5 秒。
	mock.ExpectQuery(`SELECT setting_value FROM control_plane_settings WHERE setting_key=\$1`).
		WithArgs(SharedScoringConfigSettingKey).
		WillReturnError(sql.ErrNoRows)

	cfg, err := s.GetSharedScoringConfig(context.Background())
	if err != nil {
		t.Fatalf("first GetSharedScoringConfig error: %v", err)
	}
	if len(cfg.Signals) != 7 || cfg.Version != 1 {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	// 5 秒内再次读取命中缓存，不应触发 SQL 查询。
	baseNow = baseNow.Add(3 * time.Second)
	cachedCfg, err := s.GetSharedScoringConfig(context.Background())
	if err != nil {
		t.Fatalf("cached GetSharedScoringConfig error: %v", err)
	}
	if cachedCfg.Version != cfg.Version {
		t.Fatalf("cached mismatch: %+v", cachedCfg)
	}

	// 超过 5 秒缓存过期后重新查询数据库。
	baseNow = baseNow.Add(3 * time.Second)
	mock.ExpectQuery(`SELECT setting_value FROM control_plane_settings WHERE setting_key=\$1`).
		WithArgs(SharedScoringConfigSettingKey).
		WillReturnError(sql.ErrNoRows)
	if _, err = s.GetSharedScoringConfig(context.Background()); err != nil {
		t.Fatalf("expired reload error: %v", err)
	}

	// 2. 保存部分信号更新后立即失效缓存。
	disabled := false
	weight := 15
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT setting_value FROM control_plane_settings WHERE setting_key=\$1 FOR UPDATE`).
		WithArgs(SharedScoringConfigSettingKey).
		WillReturnError(sql.ErrNoRows)
	mock.ExpectExec(`INSERT INTO control_plane_settings`).
		WithArgs(SharedScoringConfigSettingKey, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	saved, err := s.SaveSharedScoringConfig(context.Background(), []sharedaccess.BehaviorScoringSignalUpdate{
		{Key: sharedaccess.SharedScoringSignalTTLPath, Enabled: &disabled},
		{Key: sharedaccess.SharedScoringSignalRouterIdentity, Weight: &weight},
	}, "admin")
	if err != nil {
		t.Fatalf("SaveSharedScoringConfig error: %v", err)
	}
	if saved.Version != 2 || saved.UpdatedBy != "admin" {
		t.Fatalf("unexpected saved metadata: %+v", saved)
	}

	// 保存后立即读取必须穿透缓存查询数据库并读到新配置。
	savedRaw, _ := json.Marshal(saved)
	mock.ExpectQuery(`SELECT setting_value FROM control_plane_settings WHERE setting_key=\$1`).
		WithArgs(SharedScoringConfigSettingKey).
		WillReturnRows(sqlmock.NewRows([]string{"setting_value"}).AddRow(savedRaw))
	reloaded, err := s.GetSharedScoringConfig(context.Background())
	if err != nil {
		t.Fatalf("reload after save error: %v", err)
	}
	if sig, _ := reloaded.Signal(sharedaccess.SharedScoringSignalTTLPath); sig.Enabled {
		t.Fatalf("expected disabled ttl_path after save, got %+v", sig)
	}
	if sig, _ := reloaded.Signal(sharedaccess.SharedScoringSignalRouterIdentity); sig.Weight != 15 {
		t.Fatalf("expected router_identity weight 15 after save, got %+v", sig)
	}

	// 3. 重置配置后立即失效缓存并恢复默认权重。
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT setting_value FROM control_plane_settings WHERE setting_key=\$1 FOR UPDATE`).
		WithArgs(SharedScoringConfigSettingKey).
		WillReturnRows(sqlmock.NewRows([]string{"setting_value"}).AddRow(savedRaw))
	mock.ExpectExec(`INSERT INTO control_plane_settings`).
		WithArgs(SharedScoringConfigSettingKey, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	resetCfg, err := s.ResetSharedScoringConfig(context.Background(), "operator")
	if err != nil {
		t.Fatalf("ResetSharedScoringConfig error: %v", err)
	}
	if resetCfg.Version != 3 || resetCfg.UpdatedBy != "operator" {
		t.Fatalf("unexpected reset metadata: %+v", resetCfg)
	}
	if sig, _ := resetCfg.Signal(sharedaccess.SharedScoringSignalTTLPath); !sig.Enabled || sig.Weight != 35 {
		t.Fatalf("expected reset ttl_path default, got %+v", sig)
	}

	// 验证 Reset 后缓存同样立即失效。
	resetRaw, _ := json.Marshal(resetCfg)
	mock.ExpectQuery(`SELECT setting_value FROM control_plane_settings WHERE setting_key=\$1`).
		WithArgs(SharedScoringConfigSettingKey).
		WillReturnRows(sqlmock.NewRows([]string{"setting_value"}).AddRow(resetRaw))
	afterReset, err := s.GetSharedScoringConfig(context.Background())
	if err != nil {
		t.Fatalf("reload after reset error: %v", err)
	}
	if afterReset.Version != 3 {
		t.Fatalf("expected version 3 after reset, got %d", afterReset.Version)
	}

	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSharedScoringConfigActiveFallbackWithoutPG(t *testing.T) {
	var nilStore *DBStore
	cfg := nilStore.ActiveSharedScoringConfig(context.Background())
	if len(cfg.Signals) != 7 {
		t.Fatalf("expected default signals from nil store, got %+v", cfg)
	}
	noPG := &DBStore{}
	cfg = noPG.ActiveSharedScoringConfig(context.Background())
	if len(cfg.Signals) != 7 {
		t.Fatalf("expected default signals without pg, got %+v", cfg)
	}
}

func TestSharedBehaviorTrafficVisibleSupportsEnabledCombinationsWithoutTTLandTLS(t *testing.T) {
	for _, groups := range [][]string{
		{"ua_os", "tcp_stack"},
		{"ua_os", "tls_stack"},
		{"ua_os", "dhcp_stack"},
		{"dhcp_stack", "tcp_stack"},
		{"dhcp_stack", "ttl_path"},
	} {
		if !sharedBehaviorTrafficVisible(sharedaccess.BehaviorAssessment{SignalGroups: groups}) {
			t.Fatalf("expected traffic visible for enabled combination %v", groups)
		}
	}
	if sharedBehaviorTrafficVisible(sharedaccess.BehaviorAssessment{SignalGroups: []string{"ua_os"}}) {
		t.Fatal("single signal group must not be traffic visible")
	}
	if sharedBehaviorTrafficVisible(sharedaccess.BehaviorAssessment{SignalGroups: []string{"tcp_stack", "tls_stack"}}) {
		t.Fatal("tcp_stack+tls_stack alone must not be traffic visible")
	}
}
