package outbound

import (
	"errors"
	"testing"
	"time"
)

func TestBackoffAndPermanentError(t *testing.T) {
	if Backoff(1) != time.Second || Backoff(2) != 2*time.Second || Backoff(30) != time.Hour {
		t.Fatalf("unexpected backoff sequence: %v %v %v", Backoff(1), Backoff(2), Backoff(30))
	}
	perm := PermanentError{Err: errors.New("400 bad request")}
	if !IsPermanent(perm) {
		t.Fatal("expected PermanentError to be recognized")
	}
	if IsPermanent(errors.New("502 bad gateway")) {
		t.Fatal("transient error must not be permanent")
	}
}

func TestTokenCacheAndExtraction(t *testing.T) {
	token, ttl := ExtractTokenAndTTL([]byte(`{"data":{"access_token":"abc","expires_in":120}}`))
	if token != "abc" || ttl != 90*time.Second {
		t.Fatalf("unexpected token/ttl: %q %v", token, ttl)
	}
	cache := NewTokenCache()
	key := CacheKey("POST", "https://auth.example/token", "scope")
	cache.Set(key, token, ttl)
	got, ok := cache.Get(key)
	if !ok || got != "abc" {
		t.Fatalf("expected cached token abc, got %q ok=%t", got, ok)
	}
}
