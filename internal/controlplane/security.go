package controlplane

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"proxy-sentinel/internal/store"
)

const sessionCookieName = "proxy_sentinel_session"
const DefaultInitialAdminPassword = "Srun@4000"
const (
	postgresSessionCacheTTL        = 8 * time.Second
	postgresSessionCacheMaxEntries = 1024
)

type cachedPostgresSession struct {
	session   authSession
	expiresAt time.Time
}

func validBootstrapPassword(password string) bool {
	// Only the documented first-login credential is exempt from the normal
	// length policy. Passwords changed in the control plane still need 12 chars.
	return password == DefaultInitialAdminPassword || len(password) >= 12
}

type localUser struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	Name         string `json:"name"`
	Role         string `json:"role"`
	PasswordHash string `json:"password_hash"`
	Disabled     bool   `json:"disabled,omitempty"`
}

type localUserFile struct {
	Version int         `json:"version"`
	Users   []localUser `json:"users"`
}

type authSession struct {
	User      localUser
	CSRFToken string
	ExpiresAt time.Time
}

type loginAttempt struct {
	Count       int
	WindowStart time.Time
}

type authManager struct {
	mu              sync.Mutex
	enabled         bool
	users           map[string]localUser
	sessions        map[string]authSession
	attempts        map[string]loginAttempt
	secure          bool
	now             func() time.Time
	db              *sql.DB
	path            string
	activityOnce    sync.Once
	activityWrites  chan struct{}
	sessionCacheTTL time.Duration
	sessionCacheGen uint64
	pgSessionCache  map[string]cachedPostgresSession
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func newAuthManager(path string, secure bool, postgresDSN string) (*authManager, error) {
	return newAuthManagerWithDB(path, secure, postgresDSN, nil)
}

func newAuthManagerWithDB(path string, secure bool, postgresDSN string, sharedDB *sql.DB) (*authManager, error) {
	manager := &authManager{
		enabled:         strings.TrimSpace(path) != "" || strings.TrimSpace(postgresDSN) != "" || sharedDB != nil,
		users:           map[string]localUser{},
		sessions:        map[string]authSession{},
		attempts:        map[string]loginAttempt{},
		secure:          secure,
		now:             time.Now,
		path:            path,
		sessionCacheTTL: postgresSessionCacheTTL,
		pgSessionCache:  map[string]cachedPostgresSession{},
	}
	if !manager.enabled {
		return manager, nil
	}
	if sharedDB != nil {
		manager.db = sharedDB
		return manager, nil
	}
	if strings.TrimSpace(postgresDSN) != "" {
		db, err := sql.Open("pgx", postgresDSN)
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(store.PostgresPoolLimit(4))
		db.SetMaxIdleConns(store.PostgresPoolLimit(2))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := db.PingContext(ctx); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("connect PostgreSQL authentication repository: %w", err)
		}
		manager.db = db
		return manager, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read local auth file: %w", err)
	}
	var file localUserFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("decode local auth file: %w", err)
	}
	for _, user := range file.Users {
		if !validRole(user.Role) || strings.TrimSpace(user.Username) == "" || strings.TrimSpace(user.PasswordHash) == "" {
			return nil, fmt.Errorf("invalid local user %q", user.Username)
		}
		manager.users[strings.ToLower(user.Username)] = user
	}
	return manager, nil
}

func BootstrapAdmin(path, username, name, password string) error {
	username = strings.TrimSpace(username)
	if username == "" || !validBootstrapPassword(password) {
		return errors.New("username is required and the bootstrap password must be the documented initial password or contain at least 12 characters")
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("auth file already exists: %s", path)
	} else if !os.IsNotExist(err) {
		return err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	file := localUserFile{Version: 1, Users: []localUser{{ID: "user-" + shortToken(8), Username: username, Name: firstNonEmptyString(strings.TrimSpace(name), username), Role: "admin", PasswordHash: hash}}}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, append(data, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func BootstrapAdminPostgres(dsn, username, name, password string) error {
	username = strings.TrimSpace(username)
	if username == "" || !validBootstrapPassword(password) {
		return errors.New("username is required and the bootstrap password must be the documented initial password or contain at least 12 characters")
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := db.ExecContext(ctx, `INSERT INTO local_users(user_id,username,display_name,role,password_hash,disabled) VALUES($1,$2,$3,'admin',$4,false) ON CONFLICT(username) DO NOTHING`, "user-"+shortToken(8), username, firstNonEmptyString(strings.TrimSpace(name), username), hash)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return fmt.Errorf("local administrator already exists: %s", username)
	}
	return nil
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, 600000, 32)
	if err != nil {
		return "", err
	}
	return "pbkdf2-sha256$600000$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key), nil
}

func verifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	var iterations int
	if _, err := fmt.Sscanf(parts[1], "%d", &iterations); err != nil || iterations < 100000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	actual, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(expected))
	return err == nil && hmac.Equal(actual, expected)
}

func shortToken(size int) string {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func validRole(role string) bool {
	return role == "viewer" || role == "reviewer" || role == "operator" || role == "admin"
}

func rolePermissions(role string) []string {
	read := []string{"policies:read", "risks:read", "evidence:read", "events:read", "shadow:read", "audit:read", "ingest:read", "dpi:read", "cases:read", "identity:read", "organization:read", "actions:read", "exports:read", "notifications:read", "destination-targets:read", "behavior-reports:read"}
	switch role {
	case "reviewer":
		return append(read, "labels:create", "cases:write", "exports:create")
	case "operator":
		return append(read, "labels:create", "cases:write", "endpoints:write", "actions:execute", "actions:revoke", "exports:create")
	case "admin":
		return append(read, "labels:create", "cases:write", "endpoints:write", "actions:execute", "actions:revoke", "rules:reload", "device-fingerprint-library:update", "organization:write", "integrations:write", "users:manage", "policies:manage", "policies:authorize", "exports:create", "notifications:manage", "destination-targets:manage", "behavior-reports:manage")
	default:
		return read
	}
}

func sessionForUser(user localUser) Session {
	return Session{User: User{ID: user.ID, Name: user.Name}, Role: user.Role, Permissions: rolePermissions(user.Role)}
}

func normalizeLoginRateLimitKey(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}
	return trimmed
}

var (
	dummyPasswordHashOnce sync.Once
	dummyPasswordHashVal  string
	passwordVerifySem     = make(chan struct{}, 8)
)

func verifyPasswordBounded(ctx context.Context, hash, password string) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case passwordVerifySem <- struct{}{}:
		defer func() { <-passwordVerifySem }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	return verifyPassword(hash, password), nil
}

func dummyPasswordHash() string {
	dummyPasswordHashOnce.Do(func() {
		if h, err := hashPassword("proxy-sentinel-dummy-constant-time-probe"); err == nil {
			dummyPasswordHashVal = h
		}
	})
	return dummyPasswordHashVal
}

func loginRateLimitKey(remoteAddr, username string) string {
	host := normalizeLoginRateLimitKey(remoteAddr)
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		user := strings.ToLower(strings.TrimSpace(username))
		if user != "" {
			return host + "|" + user
		}
	}
	return host
}

func (a *authManager) login(remoteAddr, username, password string) (string, authSession, error) {
	rateKey := loginRateLimitKey(remoteAddr, username)
	if a.db != nil {
		return a.loginPostgres(rateKey, username, password)
	}
	now := a.now()
	a.mu.Lock()
	attempt := a.attempts[rateKey]
	if now.Sub(attempt.WindowStart) > 15*time.Minute {
		attempt = loginAttempt{WindowStart: now}
	}
	if attempt.Count >= 10 {
		a.mu.Unlock()
		return "", authSession{}, errors.New("too many login attempts")
	}
	user, ok := a.users[strings.ToLower(strings.TrimSpace(username))]
	a.mu.Unlock()

	// 在锁外执行 PBKDF2，用户不存在或禁用时对固定哑哈希做等时校验，防止阻塞会话校验与时间侧信道枚举。
	hashToCheck := dummyPasswordHash()
	if ok && !user.Disabled && user.PasswordHash != "" {
		hashToCheck = user.PasswordHash
	}
	verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 10*time.Second)
	okPwd, verifyErr := verifyPasswordBounded(verifyCtx, hashToCheck, password)
	verifyCancel()
	if verifyErr != nil {
		return "", authSession{}, errors.New("too many login attempts")
	}
	matched := okPwd && ok && !user.Disabled

	a.mu.Lock()
	defer a.mu.Unlock()
	now = a.now()
	attempt = a.attempts[rateKey]
	if now.Sub(attempt.WindowStart) > 15*time.Minute {
		attempt = loginAttempt{WindowStart: now}
	}
	if attempt.Count >= 10 {
		return "", authSession{}, errors.New("too many login attempts")
	}
	if !matched {
		if len(a.attempts) > 4096 {
			for k, v := range a.attempts {
				if now.Sub(v.WindowStart) > 15*time.Minute {
					delete(a.attempts, k)
				}
			}
		}
		attempt.Count++
		if attempt.WindowStart.IsZero() {
			attempt.WindowStart = now
		}
		a.attempts[rateKey] = attempt
		return "", authSession{}, errors.New("invalid credentials")
	}
	delete(a.attempts, rateKey)
	token := shortToken(32)
	session := authSession{User: user, CSRFToken: shortToken(24), ExpiresAt: now.Add(12 * time.Hour)}
	a.sessions[token] = session
	return token, session, nil
}

func (a *authManager) current(r *http.Request) (authSession, bool) {
	if !a.enabled {
		return authSession{}, false
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return authSession{}, false
	}
	if a.db != nil {
		return a.currentPostgres(cookie.Value)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	session, ok := a.sessions[cookie.Value]
	if !ok || a.now().After(session.ExpiresAt) {
		delete(a.sessions, cookie.Value)
		return authSession{}, false
	}
	return session, true
}

func (a *authManager) currentTime() time.Time {
	if a != nil && a.now != nil {
		return a.now()
	}
	return time.Now()
}

// invalidateSessionHash 在登出或单会话吊销时立即清除进程内短缓存并推进代次，
// 防止并发中的旧 currentPostgres 查询在失效之后把已吊销会话回写进缓存。
func (a *authManager) invalidateSessionHash(hash string) {
	if a == nil || hash == "" {
		return
	}
	a.mu.Lock()
	a.sessionCacheGen++
	delete(a.pgSessionCache, hash)
	a.mu.Unlock()
}

// invalidateUserSessions 在改密、禁用或角色变更时立即清除目标用户的全部缓存会话并推进代次。
func (a *authManager) invalidateUserSessions(userID string) {
	if a == nil || userID == "" {
		return
	}
	a.mu.Lock()
	a.sessionCacheGen++
	for hash, entry := range a.pgSessionCache {
		if entry.session.User.ID == userID {
			delete(a.pgSessionCache, hash)
		}
	}
	a.mu.Unlock()
}

func (a *authManager) logout(r *http.Request) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return
	}
	if a.db != nil {
		hash := tokenHash(cookie.Value)
		a.invalidateSessionHash(hash)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = a.db.ExecContext(ctx, `DELETE FROM local_auth_sessions WHERE session_hash=$1`, hash)
		// DELETE 完成后再次失效并推进代次，彻底阻断并发读在删库前读到旧行后回写缓存。
		a.invalidateSessionHash(hash)
		return
	}
	a.mu.Lock()
	delete(a.sessions, cookie.Value)
	a.mu.Unlock()
}

func (a *authManager) loginPostgres(rateKey, username, password string) (string, authSession, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	now := a.now().UTC()
	// 先无锁只读预检限流与读取用户哈希，在事务外执行 PBKDF2，避免持 PG 行锁期间耗尽连接池。
	var preAttempts int
	var preWindow time.Time
	err := a.db.QueryRowContext(ctx, `SELECT attempt_count, window_started_at FROM login_rate_limits WHERE remote_key=$1`, rateKey).Scan(&preAttempts, &preWindow)
	if err != nil && err != sql.ErrNoRows {
		return "", authSession{}, err
	}
	if err == nil && now.Sub(preWindow) <= 15*time.Minute && preAttempts >= 10 {
		return "", authSession{}, errors.New("too many login attempts")
	}
	var user localUser
	userErr := a.db.QueryRowContext(ctx, `SELECT user_id, username, display_name, role, password_hash, disabled FROM local_users WHERE lower(username)=lower($1)`, strings.TrimSpace(username)).Scan(&user.ID, &user.Username, &user.Name, &user.Role, &user.PasswordHash, &user.Disabled)
	if userErr != nil && userErr != sql.ErrNoRows {
		return "", authSession{}, userErr
	}
	hashToCheck := dummyPasswordHash()
	if userErr == nil && !user.Disabled && user.PasswordHash != "" {
		hashToCheck = user.PasswordHash
	}
	okPwd, verifyErr := verifyPasswordBounded(ctx, hashToCheck, password)
	if verifyErr != nil {
		return "", authSession{}, errors.New("too many login attempts")
	}
	matched := okPwd && userErr == nil && !user.Disabled

	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return "", authSession{}, err
	}
	defer tx.Rollback()
	var attempts int
	var windowStarted time.Time
	err = tx.QueryRowContext(ctx, `SELECT attempt_count, window_started_at FROM login_rate_limits WHERE remote_key=$1 FOR UPDATE`, rateKey).Scan(&attempts, &windowStarted)
	if err != nil && err != sql.ErrNoRows {
		return "", authSession{}, err
	}
	if err == sql.ErrNoRows || now.Sub(windowStarted) > 15*time.Minute {
		attempts = 0
	}
	if attempts >= 10 {
		return "", authSession{}, errors.New("too many login attempts")
	}
	if !matched {
		// 使用原子 ON CONFLICT DO UPDATE 累加计数，避免首错并发时因行尚不存在导致的 Lost Update。
		_, upsertErr := tx.ExecContext(ctx, `INSERT INTO login_rate_limits(remote_key,attempt_count,window_started_at,updated_at)
VALUES($1,1,$2,now())
ON CONFLICT(remote_key) DO UPDATE SET
 attempt_count = CASE
  WHEN ($2::timestamptz - login_rate_limits.window_started_at) > interval '15 minutes' THEN 1
  ELSE login_rate_limits.attempt_count + 1
 END,
 window_started_at = CASE
  WHEN ($2::timestamptz - login_rate_limits.window_started_at) > interval '15 minutes' THEN $2::timestamptz
  ELSE login_rate_limits.window_started_at
 END,
 updated_at = now()`, rateKey, now)
		if upsertErr != nil {
			return "", authSession{}, upsertErr
		}
		if err := tx.Commit(); err != nil {
			return "", authSession{}, err
		}
		return "", authSession{}, errors.New("invalid credentials")
	}
	token := shortToken(32)
	csrf := csrfForToken(token)
	expiresAt := now.Add(12 * time.Hour)
	if _, err := tx.ExecContext(ctx, `DELETE FROM login_rate_limits WHERE remote_key=$1`, rateKey); err != nil {
		return "", authSession{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO local_auth_sessions(session_hash,user_id,csrf_hash,expires_at,last_seen_at) VALUES($1,$2,$3,$4,$5)`, tokenHash(token), user.ID, tokenHash(csrf), expiresAt, now); err != nil {
		return "", authSession{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", authSession{}, err
	}
	return token, authSession{User: user, CSRFToken: csrf, ExpiresAt: expiresAt}, nil
}

func (a *authManager) currentPostgres(token string) (authSession, bool) {
	hash := tokenHash(token)
	var gen uint64
	if a.sessionCacheTTL > 0 {
		now := a.currentTime()
		a.mu.Lock()
		gen = a.sessionCacheGen
		if entry, ok := a.pgSessionCache[hash]; ok {
			if now.Before(entry.expiresAt) && now.Before(entry.session.ExpiresAt) {
				a.mu.Unlock()
				return entry.session, true
			}
			delete(a.pgSessionCache, hash)
		}
		a.mu.Unlock()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var user localUser
	var expiresAt time.Time
	var touchDue bool
	err := a.db.QueryRowContext(ctx, `SELECT u.user_id,u.username,u.display_name,u.role,u.password_hash,u.disabled,s.expires_at,s.last_seen_at < now()-interval '1 minute' FROM local_auth_sessions s JOIN local_users u ON u.user_id=s.user_id WHERE s.session_hash=$1 AND s.expires_at>now() AND u.disabled=false`, hash).Scan(&user.ID, &user.Username, &user.Name, &user.Role, &user.PasswordHash, &user.Disabled, &expiresAt, &touchDue)
	if err != nil {
		return authSession{}, false
	}
	// Activity timestamps are diagnostic, not a sliding expiry or authorization
	// cache. Keep revocation/role checks on every request, without serializing all
	// concurrent reads behind a WAL flush and row lock on the same session.
	if touchDue {
		a.touchSessionActivity(hash)
	}
	session := authSession{User: user, CSRFToken: csrfForToken(token), ExpiresAt: expiresAt}
	if a.sessionCacheTTL > 0 {
		now := a.currentTime()
		cacheUntil := now.Add(a.sessionCacheTTL)
		if expiresAt.Before(cacheUntil) {
			cacheUntil = expiresAt
		}
		if now.Before(cacheUntil) {
			a.mu.Lock()
			// 仅当查询期间未发生任何会话/用户失效操作（代次未变）时才回写缓存，消除并发 TOCTOU。
			if a.sessionCacheGen == gen {
				if a.pgSessionCache == nil {
					a.pgSessionCache = map[string]cachedPostgresSession{}
				}
				if len(a.pgSessionCache) >= postgresSessionCacheMaxEntries {
					for k, v := range a.pgSessionCache {
						if !now.Before(v.expiresAt) || !now.Before(v.session.ExpiresAt) {
							delete(a.pgSessionCache, k)
						}
					}
					for len(a.pgSessionCache) >= postgresSessionCacheMaxEntries {
						var oldestKey string
						var oldest time.Time
						for k, v := range a.pgSessionCache {
							if oldest.IsZero() || v.expiresAt.Before(oldest) {
								oldestKey, oldest = k, v.expiresAt
							}
						}
						if oldestKey == "" {
							break
						}
						delete(a.pgSessionCache, oldestKey)
					}
				}
				a.pgSessionCache[hash] = cachedPostgresSession{session: session, expiresAt: cacheUntil}
			}
			a.mu.Unlock()
		}
	}
	return session, true
}

func (a *authManager) touchSessionActivity(hash string) {
	a.activityOnce.Do(func() { a.activityWrites = make(chan struct{}, 1) })
	select {
	case a.activityWrites <- struct{}{}:
		go func() {
			defer func() { <-a.activityWrites }()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _ = a.db.ExecContext(ctx, `UPDATE local_auth_sessions SET last_seen_at=now() WHERE session_hash=$1 AND expires_at>now() AND last_seen_at < now()-interval '1 minute'`, hash)
		}()
	default:
		// A diagnostic update is already in flight. Retry on a later request;
		// never create an unbounded queue or delay the authorization decision.
	}
}

func tokenHash(value string) string {
	digest := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func csrfForToken(token string) string {
	digest := sha256.Sum256([]byte("proxy-sentinel-csrf:" + token))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func sessionHasPermission(session Session, permission string) bool {
	for _, candidate := range session.Permissions {
		if candidate == permission {
			return true
		}
	}
	return false
}
