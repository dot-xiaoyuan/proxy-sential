// Package outbound provides shared HTTP transport pooling, OAuth2 token caching,
// retry classification, and exponential backoff primitives for outbound delivery
// integrations (behavior reporting, notifications, etc.).
package outbound

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const DefaultTokenTTL = 4 * time.Minute

func allowOutboundLoopback() bool {
	if testing.Testing() {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(os.Getenv("PROXY_SENTINEL_OUTBOUND_ALLOW_LOOPBACK")), "true")
}

func isBlockedOutboundIP(p netip.Addr, allowLoopback bool) bool {
	p = p.Unmap()
	if p.IsLinkLocalUnicast() || p.IsLinkLocalMulticast() || p.IsUnspecified() || p.IsMulticast() {
		return true
	}
	if !allowLoopback && p.IsLoopback() {
		return true
	}
	return false
}

func safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	allowLoopback := allowOutboundLoopback()
	validated := make([]string, 0, len(ips))
	for _, ipAddr := range ips {
		parsed, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			continue
		}
		p := parsed.Unmap()
		if isBlockedOutboundIP(p, allowLoopback) {
			return nil, fmt.Errorf("outbound target address %s is blocked", p)
		}
		if ipAddr.Zone != "" && p.Is6() {
			validated = append(validated, p.WithZone(ipAddr.Zone).String())
		} else {
			validated = append(validated, p.String())
		}
	}
	if len(validated) == 0 {
		return nil, fmt.Errorf("no valid outbound IP resolved for %s", host)
	}
	var dialer net.Dialer
	dialer.Timeout = 10 * time.Second
	dialer.KeepAlive = 30 * time.Second
	var lastErr error
	// 直接对已校验的 IP 拨号，避免再次解析 host 导致 DNS Rebinding (TOCTOU)。
	for _, targetIP := range validated {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(targetIP, port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

var (
	defaultTransport = func() *http.Transport {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		t.DialContext = safeDialContext
		t.MaxIdleConns = 64
		t.MaxIdleConnsPerHost = 16
		t.IdleConnTimeout = 90 * time.Second
		return t
	}()
	insecureTransport = func() *http.Transport {
		t := defaultTransport.Clone()
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit site opt-in
		return t
	}()
)

// NewClient returns an http.Client backed by a shared pooled http.Transport so
// callers never leak idle connections when creating per-delivery senders.
// Automatic redirects are disabled so Authorization/Signature headers are never leaked across redirects.
func NewClient(timeout time.Duration, tlsSkipVerify bool) *http.Client {
	transport := defaultTransport
	if tlsSkipVerify {
		transport = insecureTransport
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// PermanentError marks a non-retryable outbound failure (such as HTTP 4xx).
type PermanentError struct {
	Err error
}

func (e PermanentError) Error() string { return e.Err.Error() }
func (e PermanentError) Unwrap() error { return e.Err }

func IsPermanent(err error) bool {
	var target PermanentError
	return errors.As(err, &target)
}

// Backoff returns bounded exponential retry delay (1s, 2s, 4s, ..., capped at 1h).
func Backoff(attempt int) time.Duration {
	if attempt <= 1 {
		return time.Second
	}
	shift := attempt - 1
	if shift > 12 {
		shift = 12
	}
	delay := time.Second << shift
	if delay > time.Hour {
		return time.Hour
	}
	return delay
}

type cachedToken struct {
	value     string
	expiresAt time.Time
}

// TokenCache caches OAuth2 bearer tokens keyed by credential/endpoint fingerprint.
type TokenCache struct {
	mu    sync.RWMutex
	items map[string]cachedToken
}

func NewTokenCache() *TokenCache {
	return &TokenCache{items: map[string]cachedToken{}}
}

func CacheKey(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func (c *TokenCache) Get(key string) (string, bool) {
	c.mu.RLock()
	entry, ok := c.items[key]
	c.mu.RUnlock()
	if !ok || !time.Now().Before(entry.expiresAt) {
		return "", false
	}
	return entry.value, true
}

func (c *TokenCache) Set(key, token string, ttl time.Duration) {
	if token == "" || ttl <= 0 {
		return
	}
	c.mu.Lock()
	c.items[key] = cachedToken{value: token, expiresAt: time.Now().Add(ttl)}
	c.mu.Unlock()
}

// ExtractTokenAndTTL parses common OAuth2/legacy JSON token responses.
func ExtractTokenAndTTL(raw []byte) (string, time.Duration) {
	var decoded map[string]any
	if json.Unmarshal(raw, &decoded) != nil {
		return "", 0
	}
	token := firstNonEmptyString(decoded, "access_token", "accessToken", "token")
	if token == "" {
		if nested, ok := decoded["data"].(map[string]any); ok {
			token = firstNonEmptyString(nested, "access_token", "accessToken", "token")
		}
	}
	if token == "" {
		return "", 0
	}
	secs := firstPositiveFloat(decoded, "expires_in", "expiresIn", "lifetime")
	if secs <= 0 {
		return token, DefaultTokenTTL
	}
	ttl := time.Duration(secs) * time.Second
	if ttl > 30*time.Second {
		return token, ttl - 30*time.Second
	}
	return token, ttl / 2
}

func firstNonEmptyString(source map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := source[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func firstPositiveFloat(source map[string]any, keys ...string) float64 {
	for _, key := range keys {
		if value, ok := source[key].(float64); ok && value > 0 {
			return value
		}
	}
	if nested, ok := source["data"].(map[string]any); ok {
		for _, key := range keys {
			if value, ok := nested[key].(float64); ok && value > 0 {
				return value
			}
		}
	}
	return 0
}
