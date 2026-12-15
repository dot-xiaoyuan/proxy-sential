package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	apiTokenScopeOpenAPIRead = "open-api:read"
	apiTokenScopeMCPRead     = "mcp:read"
	apiTokenPrefixLive       = "ps_live_"
	apiTokenCacheTTL         = 5 * time.Second
	apiTokenTouchThrottle    = 60 * time.Second
)

// APITokenRecord 表示脱敏后的 API Token 元数据（不含哈希与明文）。
type APITokenRecord struct {
	TokenID     string     `json:"token_id"`
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	TokenPrefix string     `json:"token_prefix"`
	Scopes      []string   `json:"scopes"`
	Status      string     `json:"status"` // active | expired | revoked
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	RevokedBy   string     `json:"revoked_by,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	LastUsedIP  string     `json:"last_used_ip,omitempty"`
}

// APITokenCreateRequest 创建 API Token 的请求载荷。
type APITokenCreateRequest struct {
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays *int     `json:"expires_in_days,omitempty"`
}

// APITokenCreateResponse 创建成功返回一次明文密钥与脱敏记录。
type APITokenCreateResponse struct {
	Token      APITokenRecord `json:"token"`
	PlainToken string         `json:"plain_token"`
}

// APITokenListResponse 列出 API Token 的响应结构。
type APITokenListResponse struct {
	Items []APITokenRecord `json:"items"`
}

type storedAPIToken struct {
	APITokenRecord
	TokenHash string `json:"token_hash"`
}

type apiTokenCacheEntry struct {
	record    storedAPIToken
	valid     bool
	cachedAt  time.Time
	lastTouch time.Time
}

type apiTokenManager struct {
	db    *sql.DB
	path  string
	nowFn func() time.Time

	mu      sync.RWMutex
	records map[string]storedAPIToken // key: token_id（无 PG 时使用）
	byHash  map[string]string         // hash -> token_id（无 PG 时使用）
	cache   map[string]apiTokenCacheEntry
}

func newAPITokenManager(db *sql.DB, path string) *apiTokenManager {
	m := &apiTokenManager{
		db:      db,
		path:    strings.TrimSpace(path),
		nowFn:   func() time.Time { return time.Now().UTC() },
		records: map[string]storedAPIToken{},
		byHash:  map[string]string{},
		cache:   map[string]apiTokenCacheEntry{},
	}
	if db == nil && m.path != "" {
		m.loadFromFile()
	}
	return m
}

func (m *apiTokenManager) now() time.Time {
	if m != nil && m.nowFn != nil {
		return m.nowFn().UTC()
	}
	return time.Now().UTC()
}

func hashAPIToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func normalizeAPITokenScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, errors.New("至少选择一个权限作用域")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		v := strings.TrimSpace(s)
		switch v {
		case apiTokenScopeOpenAPIRead, apiTokenScopeMCPRead:
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		default:
			return nil, errors.New("不支持的作用域: " + v)
		}
	}
	sort.Strings(out)
	return out, nil
}

func computeAPITokenStatus(rec APITokenRecord, now time.Time) string {
	if rec.RevokedAt != nil {
		return "revoked"
	}
	if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
		return "expired"
	}
	return "active"
}

func extractRequestAPIToken(r *http.Request) (token string, presented bool) {
	if r == nil {
		return "", false
	}
	if key := strings.TrimSpace(r.Header.Get("X-API-Key")); key != "" {
		return key, true
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		val := strings.TrimSpace(authz[7:])
		if val != "" {
			return val, true
		}
	}
	return "", false
}

func clientIPFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func generateAPITokenSecret() (tokenID, plainToken, prefix, hash string, err error) {
	idBytes := make([]byte, 8)
	if _, err = rand.Read(idBytes); err != nil {
		return "", "", "", "", err
	}
	secretBytes := make([]byte, 20)
	if _, err = rand.Read(secretBytes); err != nil {
		return "", "", "", "", err
	}
	tokenID = "tok_" + hex.EncodeToString(idBytes)
	secretHex := hex.EncodeToString(secretBytes)
	plainToken = apiTokenPrefixLive + secretHex
	prefix = apiTokenPrefixLive + secretHex[:8] + "..."
	hash = hashAPIToken(plainToken)
	return tokenID, plainToken, prefix, hash, nil
}

func (m *apiTokenManager) invalidateCacheLocked(tokenHash string) {
	if tokenHash == "" {
		m.cache = map[string]apiTokenCacheEntry{}
		return
	}
	delete(m.cache, tokenHash)
}

func (m *apiTokenManager) loadFromFile() {
	raw, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	var list []storedAPIToken
	if json.Unmarshal(raw, &list) != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rec := range list {
		if rec.TokenID == "" || rec.TokenHash == "" {
			continue
		}
		m.records[rec.TokenID] = rec
		m.byHash[rec.TokenHash] = rec.TokenID
	}
}

func (m *apiTokenManager) saveToFileLocked() {
	if m.path == "" {
		return
	}
	list := make([]storedAPIToken, 0, len(m.records))
	for _, rec := range m.records {
		list = append(list, rec)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt.After(list[j].CreatedAt)
	})
	_ = os.MkdirAll(filepath.Dir(m.path), 0o700)
	encoded, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	tmp := m.path + ".tmp"
	if os.WriteFile(tmp, encoded, 0o600) == nil {
		_ = os.Rename(tmp, m.path)
	}
}

// Create 生成并持久化一把新的只读 API Token，明文仅返回一次。
func (m *apiTokenManager) Create(ctx context.Context, req APITokenCreateRequest, actor string) (APITokenCreateResponse, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len([]rune(name)) > 80 {
		return APITokenCreateResponse{}, errors.New("Token 名称不能为空且不超过 80 个字符")
	}
	desc := strings.TrimSpace(req.Description)
	if len([]rune(desc)) > 240 {
		return APITokenCreateResponse{}, errors.New("用途说明不超过 240 个字符")
	}
	scopes, err := normalizeAPITokenScopes(req.Scopes)
	if err != nil {
		return APITokenCreateResponse{}, err
	}
	now := m.now()
	var expiresAt *time.Time
	if req.ExpiresInDays != nil && *req.ExpiresInDays != 0 {
		days := *req.ExpiresInDays
		if days < 1 || days > 3650 {
			return APITokenCreateResponse{}, errors.New("有效期天数必须在 1 到 3650 之间（0 表示长期有效）")
		}
		exp := now.Add(time.Duration(days) * 24 * time.Hour)
		expiresAt = &exp
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	tokenID, plainToken, prefix, hash, err := generateAPITokenSecret()
	if err != nil {
		return APITokenCreateResponse{}, err
	}
	rec := APITokenRecord{
		TokenID:     tokenID,
		Name:        name,
		Description: desc,
		TokenPrefix: prefix,
		Scopes:      scopes,
		Status:      "active",
		CreatedBy:   actor,
		CreatedAt:   now,
		ExpiresAt:   expiresAt,
	}
	stored := storedAPIToken{APITokenRecord: rec, TokenHash: hash}
	if m.db != nil {
		scopesJSON, _ := json.Marshal(scopes)
		_, err = m.db.ExecContext(ctx, `
			INSERT INTO api_tokens (token_id, name, description, token_prefix, token_hash, scopes, created_by, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9)
		`, rec.TokenID, rec.Name, rec.Description, rec.TokenPrefix, hash, string(scopesJSON), rec.CreatedBy, rec.CreatedAt, rec.ExpiresAt)
		if err != nil {
			return APITokenCreateResponse{}, err
		}
		m.mu.Lock()
		m.invalidateCacheLocked(hash)
		m.mu.Unlock()
		return APITokenCreateResponse{Token: rec, PlainToken: plainToken}, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[rec.TokenID] = stored
	m.byHash[hash] = rec.TokenID
	m.invalidateCacheLocked(hash)
	m.saveToFileLocked()
	return APITokenCreateResponse{Token: rec, PlainToken: plainToken}, nil
}

// List 返回所有 API Token 的脱敏列表（按创建时间倒序）。
func (m *apiTokenManager) List(ctx context.Context) ([]APITokenRecord, error) {
	now := m.now()
	if m.db != nil {
		rows, err := m.db.QueryContext(ctx, `
			SELECT token_id, name, description, token_prefix, scopes, created_by, created_at,
			       expires_at, revoked_at, revoked_by, last_used_at, last_used_ip
			FROM api_tokens
			ORDER BY created_at DESC
			LIMIT 200
		`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := []APITokenRecord{}
		for rows.Next() {
			var rec APITokenRecord
			var scopesRaw []byte
			var expiresAt, revokedAt, lastUsedAt sql.NullTime
			if err := rows.Scan(
				&rec.TokenID, &rec.Name, &rec.Description, &rec.TokenPrefix, &scopesRaw,
				&rec.CreatedBy, &rec.CreatedAt, &expiresAt, &revokedAt, &rec.RevokedBy, &lastUsedAt, &rec.LastUsedIP,
			); err != nil {
				return nil, err
			}
			_ = json.Unmarshal(scopesRaw, &rec.Scopes)
			if expiresAt.Valid {
				t := expiresAt.Time.UTC()
				rec.ExpiresAt = &t
			}
			if revokedAt.Valid {
				t := revokedAt.Time.UTC()
				rec.RevokedAt = &t
			}
			if lastUsedAt.Valid {
				t := lastUsedAt.Time.UTC()
				rec.LastUsedAt = &t
			}
			rec.CreatedAt = rec.CreatedAt.UTC()
			rec.Status = computeAPITokenStatus(rec, now)
			out = append(out, rec)
		}
		return out, rows.Err()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]APITokenRecord, 0, len(m.records))
	for _, item := range m.records {
		rec := item.APITokenRecord
		rec.Status = computeAPITokenStatus(rec, now)
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

// Revoke 立即吊销指定 Token 并失效进程内验证缓存。
func (m *apiTokenManager) Revoke(ctx context.Context, tokenID, actor string) (APITokenRecord, bool, error) {
	tokenID = strings.TrimSpace(tokenID)
	if tokenID == "" {
		return APITokenRecord{}, false, nil
	}
	now := m.now()
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	if m.db != nil {
		var rec APITokenRecord
		var hash string
		var scopesRaw []byte
		var expiresAt, revokedAt, lastUsedAt sql.NullTime
		err := m.db.QueryRowContext(ctx, `
			UPDATE api_tokens
			SET revoked_at = COALESCE(revoked_at, $2),
			    revoked_by = CASE WHEN revoked_at IS NULL THEN $3 ELSE revoked_by END
			WHERE token_id = $1
			RETURNING token_id, name, description, token_prefix, token_hash, scopes, created_by, created_at,
			          expires_at, revoked_at, revoked_by, last_used_at, last_used_ip
		`, tokenID, now, actor).Scan(
			&rec.TokenID, &rec.Name, &rec.Description, &rec.TokenPrefix, &hash, &scopesRaw,
			&rec.CreatedBy, &rec.CreatedAt, &expiresAt, &revokedAt, &rec.RevokedBy, &lastUsedAt, &rec.LastUsedIP,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return APITokenRecord{}, false, nil
		}
		if err != nil {
			return APITokenRecord{}, false, err
		}
		_ = json.Unmarshal(scopesRaw, &rec.Scopes)
		if expiresAt.Valid {
			t := expiresAt.Time.UTC()
			rec.ExpiresAt = &t
		}
		if revokedAt.Valid {
			t := revokedAt.Time.UTC()
			rec.RevokedAt = &t
		}
		if lastUsedAt.Valid {
			t := lastUsedAt.Time.UTC()
			rec.LastUsedAt = &t
		}
		rec.CreatedAt = rec.CreatedAt.UTC()
		rec.Status = computeAPITokenStatus(rec, now)
		m.mu.Lock()
		m.invalidateCacheLocked(hash)
		m.mu.Unlock()
		return rec, true, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	stored, ok := m.records[tokenID]
	if !ok {
		return APITokenRecord{}, false, nil
	}
	if stored.RevokedAt == nil {
		t := now
		stored.RevokedAt = &t
		stored.RevokedBy = actor
	}
	stored.Status = computeAPITokenStatus(stored.APITokenRecord, now)
	m.records[tokenID] = stored
	m.invalidateCacheLocked(stored.TokenHash)
	m.saveToFileLocked()
	return stored.APITokenRecord, true, nil
}

// Delete 删除已吊销或已过期的 API Token 记录。
func (m *apiTokenManager) Delete(ctx context.Context, tokenID string) (bool, error) {
	tokenID = strings.TrimSpace(tokenID)
	if tokenID == "" {
		return false, nil
	}
	if m.db != nil {
		var hash string
		err := m.db.QueryRowContext(ctx, `
			DELETE FROM api_tokens WHERE token_id = $1 RETURNING token_hash
		`, tokenID).Scan(&hash)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		m.mu.Lock()
		m.invalidateCacheLocked(hash)
		m.mu.Unlock()
		return true, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	stored, ok := m.records[tokenID]
	if !ok {
		return false, nil
	}
	delete(m.records, tokenID)
	delete(m.byHash, stored.TokenHash)
	m.invalidateCacheLocked(stored.TokenHash)
	m.saveToFileLocked()
	return true, nil
}

// Verify 校验明文 API Token，返回有效记录并按节流周期刷新最后使用时间。
func (m *apiTokenManager) Verify(ctx context.Context, rawToken, remoteIP string) (APITokenRecord, bool) {
	rawToken = strings.TrimSpace(rawToken)
	if m == nil || rawToken == "" {
		return APITokenRecord{}, false
	}
	hash := hashAPIToken(rawToken)
	now := m.now()

	m.mu.RLock()
	cached, hasCache := m.cache[hash]
	m.mu.RUnlock()
	if hasCache && now.Sub(cached.cachedAt) < apiTokenCacheTTL {
		if !cached.valid {
			return APITokenRecord{}, false
		}
		if computeAPITokenStatus(cached.record.APITokenRecord, now) != "active" {
			return APITokenRecord{}, false
		}
		if now.Sub(cached.lastTouch) >= apiTokenTouchThrottle {
			m.touchLastUsed(cached.record.TokenID, hash, remoteIP, now)
		}
		rec := cached.record.APITokenRecord
		rec.Status = "active"
		return rec, true
	}

	var stored storedAPIToken
	var found bool
	if m.db != nil {
		qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		var scopesRaw []byte
		var expiresAt, revokedAt, lastUsedAt sql.NullTime
		err := m.db.QueryRowContext(qCtx, `
			SELECT token_id, name, description, token_prefix, token_hash, scopes, created_by, created_at,
			       expires_at, revoked_at, revoked_by, last_used_at, last_used_ip
			FROM api_tokens
			WHERE token_hash = $1
		`, hash).Scan(
			&stored.TokenID, &stored.Name, &stored.Description, &stored.TokenPrefix, &stored.TokenHash, &scopesRaw,
			&stored.CreatedBy, &stored.CreatedAt, &expiresAt, &revokedAt, &stored.RevokedBy, &lastUsedAt, &stored.LastUsedIP,
		)
		if err == nil {
			_ = json.Unmarshal(scopesRaw, &stored.Scopes)
			if expiresAt.Valid {
				t := expiresAt.Time.UTC()
				stored.ExpiresAt = &t
			}
			if revokedAt.Valid {
				t := revokedAt.Time.UTC()
				stored.RevokedAt = &t
			}
			if lastUsedAt.Valid {
				t := lastUsedAt.Time.UTC()
				stored.LastUsedAt = &t
			}
			stored.CreatedAt = stored.CreatedAt.UTC()
			found = true
		}
	} else {
		m.mu.RLock()
		if id, ok := m.byHash[hash]; ok {
			stored, found = m.records[id]
		}
		m.mu.RUnlock()
	}

	valid := found && computeAPITokenStatus(stored.APITokenRecord, now) == "active"
	entry := apiTokenCacheEntry{
		record:   stored,
		valid:    valid,
		cachedAt: now,
	}
	if valid {
		entry.lastTouch = now
	}
	m.mu.Lock()
	m.cache[hash] = entry
	m.mu.Unlock()

	if !valid {
		return APITokenRecord{}, false
	}
	m.touchLastUsed(stored.TokenID, hash, remoteIP, now)
	rec := stored.APITokenRecord
	rec.Status = "active"
	return rec, true
}

func (m *apiTokenManager) touchLastUsed(tokenID, hash, remoteIP string, now time.Time) {
	remoteIP = strings.TrimSpace(remoteIP)
	if len(remoteIP) > 64 {
		remoteIP = remoteIP[:64]
	}
	m.mu.Lock()
	if entry, ok := m.cache[hash]; ok {
		entry.lastTouch = now
		t := now
		entry.record.LastUsedAt = &t
		entry.record.LastUsedIP = remoteIP
		m.cache[hash] = entry
	}
	if m.db == nil {
		if rec, ok := m.records[tokenID]; ok {
			t := now
			rec.LastUsedAt = &t
			rec.LastUsedIP = remoteIP
			m.records[tokenID] = rec
			m.saveToFileLocked()
		}
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = m.db.ExecContext(ctx, `
			UPDATE api_tokens SET last_used_at = $2, last_used_ip = $3 WHERE token_id = $1
		`, tokenID, now, remoteIP)
	}()
}

// apiTokenMutationAllowedInReadOnly 允许在只读观察模式下签发或吊销只读 API Token，
// 不触发任何外部下线、封禁或通知动作。
func apiTokenMutationAllowedInReadOnly(method, path string) bool {
	if path == "/api-tokens" && method == http.MethodPost {
		return true
	}
	if strings.HasPrefix(path, "/api-tokens/") && (method == http.MethodPost || method == http.MethodDelete) {
		return true
	}
	return false
}

// handleAPITokens 处理 /api/v1/api-tokens 与 /api/v1/api-tokens/{id}[/revoke]。
func (s *Server) handleAPITokens(w http.ResponseWriter, r *http.Request, path string) {
	if s.apiTokens == nil {
		writeError(w, http.StatusServiceUnavailable, "api_tokens_unavailable", "API Token 服务未就绪")
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	actor := sessionFromContext(r.Context()).User.ID

	if path == "/api-tokens" {
		switch r.Method {
		case http.MethodGet:
			items, err := s.apiTokens.List(ctx)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "list_api_tokens_failed", "读取 API Token 列表失败")
				return
			}
			writeJSON(w, http.StatusOK, APITokenListResponse{Items: items})
		case http.MethodPost:
			var req APITokenCreateRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "bad_api_token_request", "请求体格式无效")
				return
			}
			resp, err := s.apiTokens.Create(ctx, req, actor)
			if err != nil {
				writeError(w, http.StatusBadRequest, "create_api_token_failed", err.Error())
				return
			}
			s.appendAudit(r.Context(), "api_token.create", resp.Token.TokenID, "name="+resp.Token.Name+";scopes="+strings.Join(resp.Token.Scopes, ","))
			writeJSON(w, http.StatusCreated, resp)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "不支持的请求方法")
		}
		return
	}

	rest := strings.TrimPrefix(path, "/api-tokens/")
	if strings.HasSuffix(rest, "/revoke") && r.Method == http.MethodPost {
		tokenID := strings.TrimSuffix(rest, "/revoke")
		if tokenID == "" || strings.Contains(tokenID, "/") {
			writeError(w, http.StatusBadRequest, "invalid_api_token_id", "Token 标识无效")
			return
		}
		rec, found, err := s.apiTokens.Revoke(ctx, tokenID, actor)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "revoke_api_token_failed", "吊销 API Token 失败")
			return
		}
		if !found {
			writeError(w, http.StatusNotFound, "api_token_not_found", "API Token 不存在")
			return
		}
		s.appendAudit(r.Context(), "api_token.revoke", rec.TokenID, "name="+rec.Name)
		writeJSON(w, http.StatusOK, rec)
		return
	}

	if !strings.Contains(rest, "/") && r.Method == http.MethodDelete {
		deleted, err := s.apiTokens.Delete(ctx, rest)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "delete_api_token_failed", "删除 API Token 失败")
			return
		}
		if !deleted {
			writeError(w, http.StatusNotFound, "api_token_not_found", "API Token 不存在")
			return
		}
		s.appendAudit(r.Context(), "api_token.delete", rest, "deleted")
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "token_id": rest})
		return
	}

	writeError(w, http.StatusNotFound, "not_found", "api endpoint not found")
}
