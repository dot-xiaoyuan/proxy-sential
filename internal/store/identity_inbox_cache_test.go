package store

import (
	"testing"
	"time"
)

func TestIdentityAcceptCacheScopeAndCutoverLifecycle(t *testing.T) {
	var cache identityAcceptCache
	if cache.scopeReady("scope-1", true) {
		t.Fatal("empty cache should not report scope ready")
	}
	cache.markScopeReady("scope-1", true)
	if !cache.scopeReady("scope-1", true) {
		t.Fatal("expected split scope to be ready")
	}
	// 模式切换（split=false）不能错误复用 split=true 的缓存。
	if cache.scopeReady("scope-1", false) {
		t.Fatal("different split mode must not hit cache")
	}
	cache.invalidateScope("scope-1")
	if cache.scopeReady("scope-1", true) {
		t.Fatal("invalidated scope must miss cache")
	}

	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	cache.markCutoverActive("epoch-1", "scope-1", "ncu-auth-redis", 100, now)
	if !cache.cutoverActive("epoch-1", "scope-1", "ncu-auth-redis", 101, now.Add(10*time.Second)) {
		t.Fatal("expected active cutover hit for sequence > startOffset within TTL")
	}
	if cache.cutoverActive("epoch-1", "scope-1", "ncu-auth-redis", 100, now.Add(10*time.Second)) {
		t.Fatal("sequence == startOffset must not hit cutover cache")
	}
	if cache.cutoverActive("epoch-1", "scope-1", "ncu-auth-redis", 105, now.Add(identityActiveCutoverCacheTTL)) {
		t.Fatal("expired cutover cache must miss")
	}
	if cache.cutoverActive("epoch-2", "scope-1", "ncu-auth-redis", 105, now.Add(5*time.Second)) {
		t.Fatal("different epoch must not hit cutover cache")
	}
}
