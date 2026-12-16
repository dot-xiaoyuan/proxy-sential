package controlplane

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"proxy-sentinel/internal/appdomain"
	"proxy-sentinel/internal/discovery"
	"proxy-sentinel/internal/fingerprint"
	"proxy-sentinel/internal/ingest"
	"proxy-sentinel/internal/license"
	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/pagination"
	"proxy-sentinel/internal/proxyprotocol"
	"proxy-sentinel/internal/risk"
	"proxy-sentinel/internal/sharedaccess"
	"proxy-sentinel/internal/store"
)

const (
	defaultDPIQueryLimit        = 100
	maxDPIQueryLimit            = 5000
	maxProxyReviewAggregateRows = 5000
)

type Options struct {
	SharedObservationEnabled bool
	NativeActions            map[string]NativeActionRuntime
	SharedAccessConfig       string
	IdentitySourcesConfig    string
	ProxyProtocolConfig      string
	ApplicationsEnabled      bool
	ApplicationsDir          string
	Addr                     string
	ShadowDir                string
	SensorID                 string
	FrontendDir              string
	HideDiscoveryMenu        bool
	ReadOnly                 bool
	AllowIdentityIngest      bool
	StorageMode              string
	PostgresDSN              string
	ClickHouseDSN            string
	CollectorKind            string
	CollectorVer             string
	InterfaceName            string
	FingerprintDir           string
	FingerprintAutoUpdate    bool
	AuthFile                 string
	AuthCookieSecure         bool
	OIDC                     OIDCOptions
	ExportDir                string
	IdentityIngestKey        string
	ProductPolicyIngestKey   string
	SRun4K                   SRun4KDefaults
	IdentityBridge           IdentityBridgeDefaults
	OperationsFile           string
	ActionMasterKey          string
	PostgresMigrationsDir    string
	SignalFreshness          []SignalExpectation
	License                  LicenseOptions
}

type Server struct {
	sharedObservationEnabled bool
	sharedObservationStart   time.Time
	managedIdentityFailures  *managedIdentityFailureCache
	sharedReviews            *sharedReviewRuntime
	deviceInventory          *deviceInventoryPageCache
	deviceInventoryMetadata  *deviceInventoryPageCache
	startedAt                time.Time
	runtimeSampler           *runtimeSampler
	signalFreshness          *signalFreshnessMonitor
	bgCtx                    context.Context
	bgCancel                 context.CancelFunc
	bgWG                     *sync.WaitGroup
	metricsCache             *metricsSnapshotCache

	actionDeliveries    *actionDeliveryQueue
	statistics          *statisticsCache
	tasks               *taskRuntime
	nativeActions       map[string]NativeActionRuntime
	nativeActionsMu     *sync.RWMutex
	nativeActionEpochs  map[string]uint64
	identitySources     []identitySourceRegistration
	sharedConfig        sharedaccess.Config
	proxyConfig         proxyprotocol.Config
	proxyResults        *proxyprotocol.Repository
	applications        *appdomain.Service
	shadowDir           string
	sensorID            string
	frontendDir         string
	hideDiscoveryMenu   bool
	readOnly            bool
	allowIdentityIngest bool
	reader              store.Reader
	readDB              *sql.DB
	fingerprints        *fingerprint.Manager
	fingerprintOffline  bool
	auth                *authManager
	apiTokens           *apiTokenManager
	license             *license.Manager
	oidc                *oidcManager
	oidcError           string
	exports             *exportManager
	identityIngest      *identityIngestState
	productPolicies     *productPolicyState
	srun4KDefaults      SRun4KDefaults
	identityBridge      IdentityBridgeDefaults
	operations          *operationsState
	actionMasterKey     []byte
	exceptions          *exceptionManager
	whitelist           *whitelistManager
	blacklist           *whitelistManager
	notifications       *notificationManager
	behaviorAnomalies   *behaviorAnomalyManager
	discoveryDevices    *discovery.DeviceCache
	trendBuckets        *sharedDecisionTrendBuffer
	aiRelay             *aiRelayState
	passiveHealthCache  *passiveStreamHealthCache
}

type Session struct {
	User              User     `json:"user"`
	Role              string   `json:"role"`
	Permissions       []string `json:"permissions"`
	CSRFToken         string   `json:"csrf_token,omitempty"`
	HideDiscoveryMenu bool     `json:"device_discovery_menu_hidden,omitempty"`
	isAPIToken        bool
}

type User struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type RiskListResponse struct {
	Items []risk.Snapshot `json:"items"`
	Page  Page            `json:"page"`
}

type DeviceListResponse struct {
	DeviceNamesDisabled bool                            `json:"device_names_disabled,omitempty"`
	FacetsAsOf          string                          `json:"facets_as_of,omitempty"`
	Items               []store.EndpointDeviceInventory `json:"items"`
	Page                Page                            `json:"page"`
	Facets              store.DeviceFilterFacets        `json:"facets"`
}

type DeviceInventoryListResponse struct {
	ReadModelState      *store.InventoryProjectionState `json:"read_model_state,omitempty"`
	DeviceNamesDisabled bool                            `json:"device_names_disabled,omitempty"`
	ReadModelUpdating   bool                            `json:"read_model_updating"`
	AsOf                string                          `json:"as_of,omitempty"`
	Items               []store.DeviceInventoryListItem `json:"items"`
	Page                Page                            `json:"page"`
	Facets              store.DeviceFilterFacets        `json:"facets"`
}

type DeviceInventoryLightPagination struct {
	Limit      int     `json:"limit"`
	NextCursor *string `json:"next_cursor"`
}

type DeviceInventoryLightResponse struct {
	DeviceInventoryListResponse
	Page DeviceInventoryLightPagination `json:"page"`
}

type DeviceInventoryMetadataResponse struct {
	ReadModelState *store.InventoryProjectionState `json:"read_model_state,omitempty"`
	Total          int                             `json:"total"`
	Facets         store.DeviceFilterFacets        `json:"facets"`
	AsOf           string                          `json:"as_of,omitempty"`
}

type EventListResponse struct {
	Events []normalized.Event    `json:"events"`
	Page   store.EventCursorPage `json:"page"`
}

type EventCountResponse struct {
	Total     int    `json:"total"`
	QueriedAt string `json:"queried_at"`
}

type Page struct {
	Limit      int     `json:"limit"`
	NextCursor *string `json:"next_cursor"`
	Total      int     `json:"total"`
}

type ShadowRun struct {
	RunID          string `json:"run_id"`
	StartedAt      string `json:"started_at"`
	FinishedAt     string `json:"finished_at"`
	SensorID       string `json:"sensor_id"`
	PreviousOffset int64  `json:"previous_offset"`
	NewOffset      int64  `json:"new_offset"`
	Truncated      bool   `json:"truncated"`
	Normalized     any    `json:"normalized"`
	ZeekNormalized any    `json:"zeek_normalized,omitempty"`
	ZeekStatus     string `json:"zeek_status,omitempty"`
	ZeekReason     string `json:"zeek_reason,omitempty"`
	ZeekPrevOffset int64  `json:"zeek_previous_offset,omitempty"`
	ZeekNewOffset  int64  `json:"zeek_new_offset,omitempty"`
	ZeekTruncated  bool   `json:"zeek_truncated,omitempty"`
	EvidenceCount  int    `json:"evidence_count"`
	RiskCount      int    `json:"risk_count"`
	RiskListCount  int    `json:"risk_list_count"`
}

type Overview struct {
	StatisticsAsOf   string               `json:"statistics_as_of,omitempty"`
	DataFreshness    *store.DataFreshness `json:"data_freshness,omitempty"`
	LevelCounts      LevelCounts          `json:"level_counts"`
	PendingReviews   int                  `json:"pending_reviews"`
	LatestShadowRun  ShadowRun            `json:"latest_shadow_run"`
	Throughput       Throughput           `json:"throughput"`
	TopEvidence      []EvidenceTypeStat   `json:"top_evidence"`
	Window           string               `json:"window"`
	SensorID         string               `json:"sensor_id"`
	AsOf             string               `json:"as_of"`
	FirstSeen        string               `json:"first_seen,omitempty"`
	LastSeen         string               `json:"last_seen,omitempty"`
	DataSource       string               `json:"data_source"`
	ActiveIPCount    int                  `json:"active_ip_count"`
	OpenCaseCount    int                  `json:"open_case_count"`
	OverdueCaseCount int                  `json:"overdue_case_count"`
}

type LevelCounts struct {
	Normal     int `json:"normal"`
	Suspicious int `json:"suspicious"`
	High       int `json:"high"`
	Confirmed  int `json:"confirmed"`
}

type Throughput struct {
	Events   int `json:"events"`
	Evidence int `json:"evidence"`
	Risks    int `json:"risks"`
}

type EvidenceTypeStat struct {
	Type  string `json:"type"`
	Count int    `json:"count"`
}

type AuditLog struct {
	AuditID   string `json:"audit_id"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Outcome   string `json:"outcome"`
	CreatedAt string `json:"created_at"`
}

type RuleReloadResult struct {
	Status      string `json:"status"`
	Mode        string `json:"mode"`
	RequestedAt string `json:"requested_at"`
}

type CreateLabelRequest struct {
	TargetType  string   `json:"target_type"`
	TargetID    string   `json:"target_id"`
	Label       string   `json:"label"`
	Reason      string   `json:"reason"`
	EvidenceIDs []string `json:"evidence_ids"`
}

type UpdateEndpointRegistrationRequest struct {
	RegistrationStatus   string                             `json:"registration_status"`
	OwnerAccount         string                             `json:"owner_account"`
	OwnerName            string                             `json:"owner_name"`
	OwnerDepartment      string                             `json:"owner_department"`
	AssetTag             string                             `json:"asset_tag"`
	OwnershipClass       string                             `json:"ownership_class"`
	RegistrationNote     string                             `json:"registration_note"`
	MergeStatus          string                             `json:"merge_status"`
	MergedIntoEndpointID string                             `json:"merged_into_endpoint_id"`
	SplitFromEndpointID  string                             `json:"split_from_endpoint_id"`
	RegistrationDetails  *store.EndpointRegistrationDetails `json:"registration_details,omitempty"`
}

type ErrorResponse struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func Serve(opts Options) error {
	if err := ValidateNativeTestListener(opts.NativeActions, opts.Addr); err != nil {
		return err
	}
	addr := opts.Addr
	if addr == "" {
		addr = ":8080"
	}
	server, err := NewServerWithError(opts)
	if err != nil {
		return err
	}
	defer server.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Read-only mode blocks operator mutations and enforcement. Derived read
	// models still need their cursors advanced so statistics remain queryable.
	if strings.EqualFold(strings.TrimSpace(os.Getenv("PROXY_SENTINEL_EMBEDDED_READ_MODELS")), "true") {
		if models, ok := server.reader.(store.ApplicationReadModelRunner); ok {
			go models.RunApplicationReadModels(ctx)
		}
	}
	if warmer, ok := server.reader.(store.EndpointRecognitionCatalogWarmer); ok {
		go server.runRecognitionCatalogWarmer(ctx, warmer)
	}
	if !opts.ReadOnly {
		go server.runProxyProtocol(ctx)
		if embeddedSRun4KPollDisabled() {
			log.Printf("control-plane embedded srun4k scheduler disabled via PROXY_SENTINEL_DISABLE_EMBEDDED_SRUN4K_POLL; identity polling delegated to external bridge")
		} else {
			go server.runSRun4KScheduler(ctx)
		}
	}
	if server.operations != nil && server.operations.db != nil {
		go server.runCompletedIdentitySnapshotChunkCleanup(ctx)
		// Observation processing only writes local proposed decisions. It must
		// continue on the read-only field control plane, which disables dispatch.
		server.startViolationWorker(ctx)
		// The read-only control plane may refresh reference directories from the
		// committed 4K identity host. This only performs read-only northbound
		// requests and writes a local directory snapshot plus audit record.
		go server.runManagedSRunGroupScheduler(ctx)
	}
	if server.applications != nil && !opts.ReadOnly {
		go server.applications.Run(ctx)
	}
	if server.signalFreshness != nil {
		go server.signalFreshness.run(ctx)
	}
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- httpServer.ListenAndServe()
	}()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer shutdownCancel()
		_ = httpServer.Shutdown(shutdownCtx)
		server.Close()
		return nil
	}
}

func (s *Server) Close() {
	if s == nil {
		return
	}
	if s.bgCancel != nil {
		s.bgCancel()
	}
	if s.tasks != nil {
		s.tasks.wg.Wait()
	}
	if s.bgWG != nil {
		s.bgWG.Wait()
	}
	if s.productPolicies != nil {
		s.productPolicies.close()
	}
	if s.actionDeliveries != nil {
		s.actionDeliveries.close()
	}
	if s.trendBuckets != nil {
		s.trendBuckets.close()
	}
	if s.exports != nil {
		s.exports.close()
	}
	if s.apiTokens != nil {
		s.apiTokens.close()
	}
}

// withOperationsView creates a request-scoped shallow Server view that swaps
// only the operations state (e.g. transaction-bound read/write view).
// All synchronization primitives on Server must remain pointer fields.
func (s *Server) withOperationsView(state *operationsState) *Server {
	view := *s
	view.operations = state
	return &view
}

func NewServer(opts Options) *Server {
	server, err := NewServerWithError(opts)
	if err == nil {
		return server
	}
	log.Printf("control-plane startup degraded to file mode after error: %v", err)
	fallback := opts
	fallback.StorageMode = string(store.ModeFile)
	server, fallbackErr := NewServerWithError(fallback)
	if fallbackErr != nil {
		log.Printf("control-plane file-mode fallback failed: %v", fallbackErr)
	}
	return server
}

func NewServerWithError(opts Options) (*Server, error) {
	registeredSources, sourceErr := loadIdentitySources(opts.IdentitySourcesConfig)
	if sourceErr != nil {
		return nil, fmt.Errorf("load identity sources: %w", sourceErr)
	}
	shadowDir := opts.ShadowDir
	if shadowDir == "" {
		shadowDir = "data/shadow"
	}
	sensorID := opts.SensorID
	if sensorID == "" {
		sensorID = "office-30"
	}
	mode := store.Mode(opts.StorageMode)
	if mode == "" {
		mode = store.ModeFile
	}
	if mode != store.ModeFile {
		if strings.TrimSpace(opts.PostgresDSN) == "" || strings.TrimSpace(opts.ClickHouseDSN) == "" {
			return nil, fmt.Errorf("storage mode %s requires both PostgreSQL and ClickHouse DSNs", mode)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if opts.PostgresMigrationsDir != "" {
			if _, err := store.ApplyPostgresMigrations(ctx, opts.PostgresDSN, opts.PostgresMigrationsDir); err != nil {
				return nil, fmt.Errorf("apply PostgreSQL migrations: %w", err)
			}
		} else if err := store.VerifyPostgresSchema(ctx, opts.PostgresDSN, "schema_migrations", "risk_cases", "control_plane_settings"); err != nil {
			return nil, fmt.Errorf("verify PostgreSQL schema: %w", err)
		}
	}
	storeOpts := store.Options{
		Mode:          mode,
		ShadowDir:     shadowDir,
		SensorID:      sensorID,
		CollectorKind: opts.CollectorKind,
		CollectorVer:  opts.CollectorVer,
		InterfaceName: opts.InterfaceName,
		PostgresDSN:   opts.PostgresDSN,
		ClickHouseDSN: opts.ClickHouseDSN,
	}
	if mode != store.ModeFile {
		// 控制面将 PG 连接池拆分为交互读/鉴权池（14）与后台/写入隔离池（10），
		// 总连接 24 在生产 max_connections=200 安全预算内，防止后台积压饿死 UI 读与鉴权。
		storeOpts.InteractiveMaxOpenConns = 14
		storeOpts.BackgroundMaxOpenConns = 10
	}
	reader, err := store.NewReader(storeOpts)
	if err != nil {
		return nil, err
	}
	var readPG *sql.DB
	if provider, ok := reader.(store.PostgresDBProvider); ok {
		readPG = provider.PostgresDB()
	}
	bgPG := readPG
	if bgProvider, ok := reader.(store.PostgresBackgroundDBProvider); ok {
		if isolated := bgProvider.PostgresBackgroundDB(); isolated != nil {
			bgPG = isolated
		}
	}
	fingerprints := fingerprint.NewManager(opts.FingerprintDir)
	fingerprints.SetOffline(!opts.FingerprintAutoUpdate)
	authDSN := ""
	if mode != store.ModeFile {
		authDSN = opts.PostgresDSN
	}
	// 鉴权使用交互读/鉴权池，彻底避开后台写入池争抢。
	auth, err := newAuthManagerWithDB(opts.AuthFile, opts.AuthCookieSecure, authDSN, readPG)
	if err != nil {
		return nil, err
	}
	oidcContext, cancelOIDC := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelOIDC()
	oidcAuth, err := newOIDCManager(oidcContext, opts.OIDC, auth)
	oidcError := ""
	if err != nil {
		oidcError = err.Error()
		oidcAuth = nil
	}
	exportDir := opts.ExportDir
	if exportDir == "" {
		exportDir = filepath.Join(shadowDir, "exports")
	}
	exports, err := newExportManager(exportDir)
	if err != nil {
		return nil, err
	}
	operationsFile := opts.OperationsFile
	operationsDSN := ""
	if mode == store.ModeFile && operationsFile == "" {
		operationsFile = filepath.Join(shadowDir, "control-plane-operations.json")
	}
	if mode != store.ModeFile {
		operationsDSN = opts.PostgresDSN
	}
	// 运维/共享观察/处置等后台 worker 与写入路径统一隔离至后台/写入池。
	operations, err := newOperationsStateWithDB(operationsFile, operationsDSN, bgPG)
	if err != nil {
		return nil, fmt.Errorf("load operations state: %w", err)
	}
	if evidenceReader, ok := reader.(interface {
		ReadDiscoveryCaseEvidence(context.Context, []store.DiscoveryCaseEvidenceRef) (map[store.DiscoveryCaseEvidenceRef]store.DiscoveryCaseEvidence, error)
	}); ok {
		operations.discoveryEvidenceLoader = evidenceReader.ReadDiscoveryCaseEvidence
	}
	if evidenceReader, ok := reader.(interface {
		ReadStreamCaseEvidence(context.Context, []store.StreamBodyRef) (map[store.StreamBodyRef]store.StreamCaseEvidence, error)
	}); ok {
		operations.streamEvidenceLoader = evidenceReader.ReadStreamCaseEvidence
	}
	if evidenceReader, ok := reader.(interface {
		ReadStreamSharedCaseEvidence(context.Context, []store.StreamBodyRef) (map[store.StreamBodyRef]store.StreamCaseEvidence, error)
	}); ok {
		operations.streamSharedEvidenceLoader = evidenceReader.ReadStreamSharedCaseEvidence
	}
	// 高频 POST /integrations/identity/* 写入隔离至后台/写入池。
	identityIngest, err := newIdentityIngestStateWithDB(opts.IdentityIngestKey, operationsDSN, bgPG)
	if err != nil {
		return nil, err
	}
	nativeActions := opts.NativeActions
	if nativeActions == nil {
		nativeActions = map[string]NativeActionRuntime{}
	}
	server := &Server{
		managedIdentityFailures: &managedIdentityFailureCache{},
		sharedReviews:           &sharedReviewRuntime{},
		// 主列表采用 5s 短 TTL 缓存 + 单飞合并（refresh=true 穿透，绝不缓存错误），
		// 吸收前端连点、切页与多客户端并发重复查询，同时满足 5 秒可见性 SLA。
		deviceInventory:         newDeviceInventoryPageCache(5 * time.Second),
		deviceInventoryMetadata: newDeviceInventoryPageCache(30 * time.Second),
		startedAt:               time.Now(),
		runtimeSampler:          &runtimeSampler{},
		discoveryDevices:        discovery.NewDeviceCache(time.Minute),
		statistics:              newStatisticsCache(),
		tasks:                   &taskRuntime{dir: filepath.Join(exportDir, "task-input"), wake: make(chan struct{}, 2)},
		nativeActions:           nativeActions,
		nativeActionsMu:         &sync.RWMutex{},
		nativeActionEpochs:      map[string]uint64{},
		identitySources:         registeredSources,
		shadowDir:               shadowDir,
		sensorID:                sensorID,
		frontendDir:             opts.FrontendDir,
		hideDiscoveryMenu:       opts.HideDiscoveryMenu,
		readOnly:                opts.ReadOnly,
		allowIdentityIngest:     opts.AllowIdentityIngest,
		reader:                  reader,
		readDB:                  readPG,
		fingerprints:            fingerprints,
		fingerprintOffline:      !opts.FingerprintAutoUpdate,
		auth:                    auth,
		apiTokens:               newAPITokenManagerWithReadDB(operations.db, readPG, filepath.Join(shadowDir, "api-tokens.json")),
		oidc:                    oidcAuth,
		oidcError:               oidcError,
		exports:                 exports,
		identityIngest:          identityIngest,
		productPolicies:         newProductPolicyState(opts.ProductPolicyIngestKey, operations.db),
		srun4KDefaults:          opts.SRun4K.normalized(),
		identityBridge:          opts.IdentityBridge.normalized(),
		operations:              operations,
		actionMasterKey:         []byte(opts.ActionMasterKey),
		exceptions:              newExceptionManager(operations.db),
		whitelist:               newWhitelistManager(operations.db, filepath.Join(shadowDir, "whitelist.json")),
		blacklist:               newBlacklistManager(operations.db),
		notifications:           newNotificationManager(operations.db),
		behaviorAnomalies:       newBehaviorAnomalyManager(operations.db, filepath.Join(shadowDir, "behavior-anomalies.json")),
		metricsCache:            &metricsSnapshotCache{ttl: 5 * time.Second},
		aiRelay:                 &aiRelayState{},
		passiveHealthCache:      &passiveStreamHealthCache{},
	}
	server.bgCtx, server.bgCancel = context.WithCancel(context.Background())
	server.bgWG = &sync.WaitGroup{}
	server.bind4KCredentialProviders()
	server.actionDeliveries = newActionDeliveryQueue(server.deliverAction)
	server.sharedObservationEnabled = opts.SharedObservationEnabled
	if opts.SharedObservationEnabled {
		if enabled, ok := reader.(store.SharedObservationEnabler); ok {
			enabled.EnableSharedObservation()
		}
	}
	server.sharedConfig, err = sharedaccess.Load(opts.SharedAccessConfig)
	if err != nil {
		return nil, fmt.Errorf("load shared access config: %w", err)
	}
	if setter, ok := reader.(store.SharedBehaviorOptionsSetter); ok {
		setter.SetSharedBehaviorOptions(server.sharedConfig.SkipCaptureVerification, server.sharedConfig.MinDeviceBound)
	}
	server.proxyConfig, err = proxyprotocol.Load(opts.ProxyProtocolConfig)
	if err != nil {
		return nil, fmt.Errorf("load proxy protocol config: %w", err)
	}
	server.proxyResults = proxyprotocol.OpenRepository(operations.db, filepath.Join(shadowDir, "proxy-protocol"))
	if _, supported := reader.(appdomain.EventSource); supported {
		source, ok := reader.(appdomain.EventSource)
		if !ok {
			return nil, fmt.Errorf("store does not support application observations")
		}
		dir := opts.ApplicationsDir
		if dir == "" {
			dir = filepath.Join(shadowDir, "applications")
		}
		server.applications, err = appdomain.OpenServiceWithDefault(dir, source, opts.ApplicationsEnabled)
		if err != nil {
			return nil, fmt.Errorf("open application observations: %w", err)
		}
	}
	persistContext, cancelPersist := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelPersist()
	if err := server.persistFingerprintStatus(persistContext, fingerprints.Status()); err != nil {
		return nil, fmt.Errorf("persist device fingerprint version: %w", err)
	}
	if opts.FingerprintAutoUpdate {
		fingerprints.Start(server.bgCtx, 7*24*time.Hour)
	}
	if !opts.ReadOnly {
		if worker, ok := server.reader.(store.DomainRecognitionStarter); ok {
			worker.StartDomainRecognition()
		}
	}
	fingerprintStatus := fingerprints.Status()
	if !opts.ReadOnly && fingerprintStatus.Source == "offline-bundle" && (fingerprintStatus.BackfillStatus != "completed" || fingerprintStatus.DomainBackfillStatus == "pending" || fingerprintStatus.DomainBackfillStatus == "running" || fingerprintStatus.DomainBackfillStatus == "failed") {
		server.startFingerprintBackfill(fingerprintStatus.Version)
	}
	if opts.SharedObservationEnabled {
		if err := server.startSharedObservationWorker(server.bgCtx); err != nil {
			server.Close()
			return nil, err
		}
	}
	if err := server.initLicense(opts.License, shadowDir); err != nil {
		server.Close()
		return nil, fmt.Errorf("init license manager: %w", err)
	}
	if !opts.ReadOnly && operations.db != nil {
		server.startActionWorker()
		server.startCaseSynchronizer()
		go func() {
			if m := server.activeAIRelayMatcher(server.bgCtx); m.CustomCount() > 0 {
				server.syncAIRelayClickHouse(server.bgCtx, m, nil)
			}
		}()
	}
	if !opts.ReadOnly && len(server.exports.jobs) > 0 {
		server.exports.startWorkers(server)
	}
	if !opts.ReadOnly && operations.db != nil {
		server.startOperationWorkers()
		server.startManagedIdentityWorker()
		server.startSharedReviewWorker()
		server.startNotificationWorker()
		server.startDestinationTargetWorker()
		server.startBehaviorReportWorker()
	}
	server.startLicenseWorker(server.bgCtx)
	server.startBehaviorAnomalyWorker(server.bgCtx)
	if arrivals, ok := reader.(store.SignalArrivalReader); ok {
		server.signalFreshness = newSignalFreshnessMonitor(arrivals, opts.SignalFreshness)
	}
	return server, nil
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		writeJSON(w, http.StatusOK, map[string]any{"status": "alive", "checked_at": time.Now().UTC().Format(time.RFC3339Nano)})
		return
	}
	if r.URL.Path == "/readyz" {
		s.handleReadiness(w, r)
		return
	}
	if r.URL.Path == "/metrics" {
		s.handleMetrics(w, r)
		return
	}
	if s.handleCORS(w, r) {
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/") || r.URL.Path == "/api/v1" {
		s.serveAPI(w, r)
		return
	}
	s.serveFrontend(w, r)
}

func (s *Server) handleCORS(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/api/v1/") && r.URL.Path != "/api/v1" {
		return false
	}
	addVary(w.Header(), "Origin")
	addVary(w.Header(), "Access-Control-Request-Method")
	addVary(w.Header(), "Access-Control-Request-Headers")
	origin := r.Header.Get("Origin")
	allowed := origin != "" && corsOriginAllowed(origin)
	if allowed {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, X-CSRF-Token, Idempotency-Key, Mcp-Session-Id")
		w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id")
		w.Header().Set("Access-Control-Max-Age", "600")
	}
	if r.Method != http.MethodOptions {
		return false
	}
	if !allowed {
		writeError(w, http.StatusForbidden, "cors_forbidden", "cors origin is not allowed")
		return true
	}
	w.WriteHeader(http.StatusNoContent)
	return true
}

func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	observed := &apiRequestStatusWriter{ResponseWriter: w}
	defer func() {
		logSlowAPIRequest(r, observed.statusCode(), time.Since(started))
	}()
	w = observed
	path := strings.TrimPrefix(r.URL.Path, "/api/v1")
	if r.Body != nil && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete) &&
		!strings.HasPrefix(path, "/integrations/identity/snapshot") &&
		!strings.HasPrefix(path, "/integrations/identity/bridge/") &&
		!strings.HasPrefix(path, "/integrations/product-policy/") {
		var bodyLimit int64 = 4 << 20
		switch path {
		case "/device-fingerprint-library/import", "/device-fingerprint-library/validate", "/application-library/import":
			bodyLimit = 32 << 20
		case "/integrations/identity/events", "/integrations/identity/event-batches":
			bodyLimit = 8 << 20
		}
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
	}
	if path == "/integrations/identity/bridge/catalog-snapshots" && r.Method == http.MethodPost {
		s.handleIdentityBridgeCatalogSnapshot(w, r)
		return
	}
	if path == "/integrations/product-policy/snapshots" && r.Method == http.MethodPost {
		s.handleProductPolicySnapshot(w, r)
		return
	}
	if path == "/integrations/identity/snapshot-publication" && r.Method == http.MethodGet {
		s.handleIdentityPublication(w, r)
		return
	}
	if path == "/integrations/identity/snapshots" && r.Method == http.MethodPost {
		s.handleIdentitySnapshot(w, r)
		return
	}
	if path == "/integrations/identity/snapshot-uploads" && r.Method == http.MethodPost {
		s.handleIdentitySnapshotUploadCreate(w, r)
		return
	}
	if strings.HasPrefix(path, "/integrations/identity/snapshot-uploads/") {
		s.handleIdentitySnapshotUpload(w, r, path)
		return
	}
	if (path == "/integrations/identity/events" || path == "/integrations/identity/event-batches") && r.Method == http.MethodPost {
		if s.readOnly && !s.allowIdentityIngest {
			writeError(w, http.StatusForbidden, "read_only", "identity ingestion is disabled by the global read-only switch")
			return
		}
		if path == "/integrations/identity/event-batches" {
			s.handleDurableIdentityBatch(w, r)
		} else {
			s.handleIdentityIngest(w, r)
		}
		return
	}
	if strings.HasPrefix(path, "/integrations/identity/event-batches/") && r.Method == http.MethodGet {
		s.handleDurableIdentityBatchStatus(w, r, strings.TrimPrefix(path, "/integrations/identity/event-batches/"))
		return
	}
	if path == "/integrations/identity/bridge/runtime-config" && r.Method == http.MethodGet {
		s.handleIdentityBridgeRuntimeConfig(w, r)
		return
	}
	if path == "/integrations/identity/bridge/heartbeat" && r.Method == http.MethodPost {
		s.handleIdentityBridgeHeartbeat(w, r)
		return
	}
	if path == "/integrations/identity/bridge/runs" && r.Method == http.MethodPost {
		s.handleIdentityBridgeRunReport(w, r)
		return
	}
	if path == "/actions/callback" && r.Method == http.MethodPost {
		s.handleActionCallback(w, r)
		return
	}
	if path == "/auth/login" && r.Method == http.MethodPost {
		s.handleLogin(w, r)
		return
	}
	if path == "/auth/logout" && r.Method == http.MethodPost {
		s.handleLogout(w, r)
		return
	}
	if path == "/auth/oidc/start" && r.Method == http.MethodGet {
		if s.oidc == nil {
			writeError(w, http.StatusNotFound, "oidc_disabled", "OIDC authentication is not enabled")
			return
		}
		s.oidc.start(w, r)
		return
	}
	if path == "/auth/oidc/callback" && r.Method == http.MethodGet {
		if s.oidc == nil {
			writeError(w, http.StatusNotFound, "oidc_disabled", "OIDC authentication is not enabled")
			return
		}
		if err := s.oidc.callback(w, r); err != nil {
			s.appendAudit(r.Context(), "security.oidc_login", "unknown", "failed")
			writeError(w, http.StatusUnauthorized, "oidc_login_failed", err.Error())
		}
		return
	}
	authStarted := time.Now()
	session, ok := s.authenticate(r)
	if strings.HasPrefix(path, "/device-inventory") {
		w.Header().Add("Server-Timing", fmt.Sprintf("auth;dur=%.2f", float64(time.Since(authStarted).Microseconds())/1000))
	}
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication_required", "login is required")
		return
	}
	if session.isAPIToken && s.apiTokens != nil {
		tokenID := strings.TrimPrefix(session.User.ID, "api-token:")
		trace := &apiTokenCallTrace{}
		r = r.WithContext(withAPITokenCallTrace(r.Context(), trace))
		defer func() {
			s.apiTokens.RecordCall(APITokenCallLog{
				TokenID:    tokenID,
				TokenName:  session.User.Name,
				Method:     r.Method,
				Endpoint:   path,
				ToolName:   trace.ToolName,
				Target:     trace.Target,
				StatusCode: observed.statusCode(),
				DurationMS: int(time.Since(started).Milliseconds()),
				ClientIP:   clientIPFromRequest(r),
				CreatedAt:  time.Now().UTC(),
			})
		}()
	}
	if permission := requiredPermission(r.Method, path); permission != "" && !sessionAllowsRoutePermission(session, r.Method, path, permission) {
		writeError(w, http.StatusForbidden, "permission_denied", "required permission: "+permission)
		return
	}
	if session.isAPIToken && path != "/mcp" && !strings.HasPrefix(path, "/open/") {
		writeError(w, http.StatusForbidden, "permission_denied", "API token is restricted to open-api and mcp endpoints")
		return
	}
	if session.isAPIToken && s.apiTokens != nil {
		tokenID := strings.TrimPrefix(session.User.ID, "api-token:")
		if allowed, retryAfter := s.apiTokens.AllowRate(tokenID); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeError(w, http.StatusTooManyRequests, "rate_limited", "请求频率超出限制，请稍后重试")
			return
		}
	}
	localObservationPost := r.Method == http.MethodPost && strings.HasPrefix(path, "/violation-cases/") && strings.HasSuffix(path, "/release-preview")
	openReadOnlyPost := r.Method == http.MethodPost && path == "/open/router-status/batch"
	if r.Method != http.MethodGet && r.Method != http.MethodHead && s.readOnly && !(r.Method == http.MethodPut && path == "/integrations/identity/bridge") && !(r.Method == http.MethodPost && path == "/integrations/identity/bridge/quarantine/clear") && !srun4KReadOnlyMutationAllowed(r.Method, path) && !organizationConfigurationAllowed(r.Method, path) && !endpointRegistrationAllowed(r.Method, path) && !licenseMutationAllowedInReadOnly(r.Method, path) && !apiTokenMutationAllowedInReadOnly(r.Method, path) && !behaviorAnomalyMutationAllowedInReadOnly(r.Method, path) && !sharedScoringConfigMutationAllowedInReadOnly(r.Method, path) && !localObservationPost && !openReadOnlyPost && !(path == "/mcp" && (r.Method == http.MethodPost || r.Method == http.MethodDelete)) {
		writeError(w, http.StatusForbidden, "read_only", "mutating operations are disabled by the global read-only switch")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && s.auth.enabled && !session.isAPIToken {
		// Reuse the CSRF token already loaded by s.authenticate(r) to avoid a second DB lookup.
		// Cookie-authenticated POST /mcp requests must also pass CSRF validation.
		csrfToken := session.CSRFToken
		if csrfToken != "" && (r.Header.Get("X-CSRF-Token") == "" || !hmac.Equal([]byte(r.Header.Get("X-CSRF-Token")), []byte(csrfToken))) {
			writeError(w, http.StatusForbidden, "csrf_failed", "valid CSRF token is required")
			return
		}
		if csrfToken == "" && path != "/mcp" {
			writeError(w, http.StatusForbidden, "csrf_failed", "valid CSRF token is required")
			return
		}
	}
	r = r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, session))
	if s.isLicenseBlocked() && !licenseGateAllowedPath(r.Method, path) {
		s.writeLicenseBlockedError(w)
		return
	}
	if r.Method == http.MethodGet && s.statistics != nil && isStatisticsRoute(path) {
		s.statistics.serve(w, r, path, s.dispatchAPI)
		return
	}
	s.dispatchAPI(w, r, path)
}

func (s *Server) dispatchAPI(w http.ResponseWriter, r *http.Request, path string) {
	if s.operations.db != nil && asynchronousOperation(r.Method, path) && r.Context().Value(operationTaskContextKey{}) != true {
		s.submitOperationTask(w, r, path)
		return
	}
	if s.dispatchGovernanceAPI(w, r, path) {
		return
	}
	if s.dispatchAssetsAndDiscoveryAPI(w, r, path) {
		return
	}
	if s.dispatchTelemetryAndRiskAPI(w, r, path) {
		return
	}
	if s.dispatchSystemAndOpsAPI(w, r, path) {
		return
	}
	writeError(w, http.StatusNotFound, "not_found", "api endpoint not found")
}

func (s *Server) handleDeviceRecognitionSummary(w http.ResponseWriter, r *http.Request) {
	window, _, err := store.NormalizeRecognitionSummaryWindow(r.URL.Query().Get("window"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_window", err.Error())
		return
	}
	windowReader, hasWindowReader := s.reader.(store.DeviceRecognitionSummaryWindowReader)
	reader, ok := s.reader.(store.DeviceRecognitionSummaryReader)
	if !hasWindowReader && !ok {
		writeJSON(w, http.StatusOK, store.DeviceRecognitionSummary{Coverage: map[string]store.RecognitionCoverage{}, DomainRuleVersion: s.fingerprints.Status().Version, Window: "24h", AsOf: time.Now().UTC().Format(time.RFC3339Nano)})
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	var result store.DeviceRecognitionSummary
	if hasWindowReader {
		result, err = windowReader.GetDeviceRecognitionSummaryWindow(ctx, s.fingerprints.Status().Version, window)
	} else {
		result, err = reader.GetDeviceRecognitionSummary(ctx, s.fingerprints.Status().Version)
	}
	if err != nil {
		log.Printf("device_recognition_summary_failed window=%s err=%v", window, err)
		writeError(w, http.StatusInternalServerError, "read_device_recognition_summary_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) runRecognitionCatalogWarmer(ctx context.Context, warmer store.EndpointRecognitionCatalogWarmer) {
	windowWarmer, hasWindowWarmer := warmer.(store.EndpointRecognitionSummaryWindowWarmer)
	onlineWarmer, hasOnlineWarmer := s.reader.(store.OnlineAccountSnapshotWarmer)
	// 常规预热覆盖认证在线基准 auth_online 及 15m/1h/24h；全量与长周期窗口按低频周期（每 3 轮即 60s）刷新，
	// 全部通过 WithBackgroundPool 走后台隔离连接池，绝不挤占交互读池。
	warmWindows := []string{"auth_online", "15m", "1h", "24h"}
	warmCatalogOnce := func(logSuccess, includeAll bool) {
		started := time.Now()
		warmCtx, cancel := context.WithTimeout(store.WithBackgroundPool(ctx), 25*time.Second)
		defer cancel()
		if hasOnlineWarmer {
			if err := onlineWarmer.WarmOnlineAccountSnapshot(warmCtx); err != nil {
				log.Printf("online_accounts_snapshot_warm_failed duration_ms=%d err=%v", time.Since(started).Milliseconds(), err)
			}
		}
		if err := warmer.WarmEndpointRecognitionCatalog(warmCtx); err != nil {
			log.Printf("endpoint_recognition_catalog_warm_failed duration_ms=%d err=%v", time.Since(started).Milliseconds(), err)
			return
		}
		if hasWindowWarmer {
			extra := []string{"1h", "24h"}
			if includeAll {
				extra = append(extra, "7d", "30d", "all")
			}
			for _, win := range extra {
				if warmCtx.Err() != nil {
					break
				}
				if err := windowWarmer.WarmEndpointRecognitionSummaryWindow(warmCtx, win); err != nil {
					log.Printf("endpoint_recognition_catalog_warm_window_failed window=%s duration_ms=%d err=%v", win, time.Since(started).Milliseconds(), err)
				}
			}
		}
		if logSuccess {
			log.Printf("endpoint_recognition_catalog_warmed duration_ms=%d", time.Since(started).Milliseconds())
		}
	}
	warmSummaryCaches := func(includeAll bool) {
		if s == nil || s.statistics == nil {
			return
		}
		targets := warmWindows
		if includeAll {
			targets = append(append([]string{}, warmWindows...), "7d", "30d", "all")
		}
		for _, window := range targets {
			if ctx.Err() != nil {
				return
			}
			warmCtx, cancel := context.WithTimeout(store.WithBackgroundPool(ctx), statisticsLoadLimit)
			s.statistics.warmRecognitionSummary(warmCtx, window, s.dispatchAPI)
			cancel()
		}
	}
	warmCatalogOnce(true, true)
	warmSummaryCaches(true)
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	round := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			round++
			includeAll := round%3 == 0
			warmCatalogOnce(false, includeAll)
			warmSummaryCaches(includeAll)
		}
	}
}

func (s *Server) handleActivityReport(w http.ResponseWriter, r *http.Request) {
	dimension := strings.TrimSpace(r.URL.Query().Get("dimension"))
	if dimension == "" {
		dimension = "domain"
	}
	if !store.ValidActivityReportDimension(dimension) {
		writeError(w, http.StatusBadRequest, "bad_activity_report", "unsupported report dimension")
		return
	}
	reader, ok := s.reader.(store.ActivityReportReader)
	if !ok {
		writeJSON(w, http.StatusOK, store.ActivityReport{Dimension: dimension, Items: []store.ActivityReportItem{}})
		return
	}
	activityQuery, err := s.activityQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_activity_report", err.Error())
		return
	}
	limit, err := boundedInt(r.URL.Query().Get("limit"), 10, 1, 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_activity_report", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	result, err := reader.GetActivityReport(ctx, store.ActivityReportQuery{ActivityQuery: activityQuery, Dimension: dimension, Limit: limit})
	if err != nil {
		writeQueryOrStorageError(w, "bad_activity_report", "activity_report_failed", err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleProxyReviews(w http.ResponseWriter, r *http.Request) {
	window := strings.TrimSpace(r.URL.Query().Get("window"))
	if window == "" {
		window = "7d"
	}
	if _, _, err := store.NormalizeActivityWindow(window); err != nil {
		writeError(w, http.StatusBadRequest, "bad_proxy_review_window", err.Error())
		return
	}
	if window != "24h" && window != "7d" {
		writeError(w, http.StatusBadRequest, "bad_proxy_review_window", "proxy review window must be one of 24h, 7d")
		return
	}
	limit, err := boundedInt(r.URL.Query().Get("limit"), 20, 1, 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_limit", err.Error())
		return
	}
	cursor, err := cursorOffset(r.URL.Query().Get("cursor"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_cursor", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	result, err := s.reader.GetProxyReviews(ctx, store.ActivityQuery{
		SensorID:    r.URL.Query().Get("sensor_id"),
		Window:      window,
		Limit:       limit,
		Cursor:      cursor,
		Q:           strings.TrimSpace(r.URL.Query().Get("q")),
		View:        strings.TrimSpace(r.URL.Query().Get("view")),
		SampleLimit: max(3000, limit*60),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_proxy_reviews_failed", err.Error())
		return
	}
	result.Items = filterProxyReviews(result.Items, r.URL.Query().Get("q"))
	result.CaseCount = len(result.Items)
	result.Items, result.Page = paginate(result.Items, cursor, limit)
	if r.URL.Query().Get("view") == "summary" {
		for index := range result.Items {
			result.Items[index] = proxyReviewSummary(result.Items[index])
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleProxyReview(w http.ResponseWriter, r *http.Request, rawCaseID string) {
	caseID, err := store.DecodePathIP(rawCaseID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_case_id", err.Error())
		return
	}
	window := firstNonEmptyString(strings.TrimSpace(r.URL.Query().Get("window")), "7d")
	if _, _, err := store.NormalizeActivityWindow(window); err != nil {
		writeError(w, http.StatusBadRequest, "bad_proxy_review_window", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	result, err := s.reader.GetProxyReviews(ctx, store.ActivityQuery{SensorID: r.URL.Query().Get("sensor_id"), Window: window, Q: caseID, SampleLimit: maxProxyReviewAggregateRows})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_proxy_review_failed", err.Error())
		return
	}
	for _, item := range result.Items {
		if item.CaseID == caseID {
			writeJSON(w, http.StatusOK, item)
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "proxy review case not found")
}

func proxyReviewSummary(item store.ProxyReviewCase) store.ProxyReviewCase {
	item.Destinations = nil
	item.DestinationIPs = nil
	item.DestinationDomains = nil
	item.TLSFingerprints = nil
	item.Protocols = nil
	item.RuleMatches = nil
	item.EvidenceIDs = nil
	return item
}

func filterProxyReviews(items []store.ProxyReviewCase, rawQuery string) []store.ProxyReviewCase {
	query := strings.ToLower(strings.TrimSpace(rawQuery))
	if query == "" {
		return items
	}
	filtered := make([]store.ProxyReviewCase, 0, len(items))
	for _, item := range items {
		if strings.Contains(strings.ToLower(strings.Join([]string{item.CaseID, item.IP, item.AccountID, item.EndpointID, item.ReviewStatus, item.RiskLevel}, " ")), query) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func (s *Server) serveFrontend(w http.ResponseWriter, r *http.Request) {
	if s.frontendDir == "" {
		writeError(w, http.StatusNotFound, "not_found", "frontend directory is not configured")
		return
	}
	clean := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
	for _, part := range strings.Split(r.URL.Path, "/") {
		if part == ".." {
			http.NotFound(w, r)
			return
		}
	}
	if clean == "." {
		clean = "index.html"
	}
	if target, ok := frontendRegularFile(s.frontendDir, clean); ok {
		serveFrontendFile(w, r, s.frontendDir, clean, target)
		return
	}
	if strings.HasPrefix(clean, "assets/") {
		if previous, ok := previousReleaseFrontend(s.frontendDir); ok && filepath.Dir(clean) == "assets" {
			if target, exists := frontendRegularFile(previous, clean); exists {
				serveFrontendFile(w, r, previous, clean, target)
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeFile(w, r, filepath.Join(s.frontendDir, "index.html"))
}

func (s *Server) session() Session {
	permissions := []string{"risks:read", "evidence:read", "events:read", "shadow:read", "audit:read", "ingest:read", "dpi:read", "cases:read", "identity:read", "organization:read", "actions:read", "exports:read"}
	user := User{ID: "shadow-viewer", Name: "影子观测只读用户"}
	role := "viewer"
	if !s.readOnly {
		permissions = append(rolePermissions("operator"), "rules:reload", "device-fingerprint-library:update")
		user = User{ID: "shadow-operator", Name: "影子运营复核员"}
		role = "operator"
	}
	return Session{
		User:              user,
		Role:              role,
		Permissions:       permissions,
		HideDiscoveryMenu: s.hideDiscoveryMenu,
	}
}

type sessionContextKey struct{}

func (s *Server) authenticate(r *http.Request) (Session, bool) {
	if rawToken, presented := extractRequestAPIToken(r); presented && s.apiTokens != nil {
		if rec, ok := s.apiTokens.Verify(r.Context(), rawToken, clientIPFromRequest(r)); ok {
			return Session{
				User:        User{ID: "api-token:" + rec.TokenID, Name: rec.Name},
				Role:        "api_token",
				Permissions: append([]string(nil), rec.Scopes...),
				isAPIToken:  true,
			}, true
		}
		// 显式携带 API Token 前缀或启用认证时，不静默回退为匿名/默认会话。
		if strings.HasPrefix(rawToken, apiTokenPrefixLive) || (s.auth != nil && s.auth.enabled) {
			return Session{}, false
		}
	}
	if s.auth == nil || !s.auth.enabled {
		return s.session(), true
	}
	current, ok := s.auth.current(r)
	if !ok {
		return Session{}, false
	}
	session := sessionForUser(current.User)
	session.CSRFToken = current.CSRFToken
	session.HideDiscoveryMenu = s.hideDiscoveryMenu
	return session, true
}

func sessionFromContext(ctx context.Context) Session {
	if session, ok := ctx.Value(sessionContextKey{}).(Session); ok {
		return session
	}
	return Session{User: User{ID: "system", Name: "系统"}, Role: "viewer"}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil || !s.auth.enabled {
		writeError(w, http.StatusConflict, "local_auth_disabled", "local authentication is not enabled")
		return
	}
	var request loginRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "bad_login_request", "username and password are required")
		return
	}
	token, current, err := s.auth.login(r.RemoteAddr, request.Username, request.Password)
	if err != nil {
		loginActor := strings.TrimSpace(request.Username)
		if loginActor == "" {
			loginActor = "anonymous"
		}
		failedCtx := context.WithValue(r.Context(), sessionContextKey{}, Session{User: User{ID: loginActor}})
		s.appendAudit(failedCtx, "security.login", loginActor, "failed")
		msg := "invalid credentials"
		if err.Error() == "too many login attempts" {
			msg = "too many login attempts"
		}
		writeError(w, http.StatusUnauthorized, "login_failed", msg)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: token, Path: "/", HttpOnly: true, Secure: s.auth.secure, SameSite: http.SameSiteStrictMode, MaxAge: int((12 * time.Hour).Seconds())})
	session := sessionForUser(current.User)
	session.CSRFToken = current.CSRFToken
	session.HideDiscoveryMenu = s.hideDiscoveryMenu
	s.appendAudit(context.WithValue(r.Context(), sessionContextKey{}, session), "security.login", current.User.ID, "succeeded")
	writeJSON(w, http.StatusOK, session)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil || !s.auth.enabled {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	current, ok := s.auth.current(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication_required", "login is required")
		return
	}
	if !hmac.Equal([]byte(r.Header.Get("X-CSRF-Token")), []byte(current.CSRFToken)) {
		writeError(w, http.StatusForbidden, "csrf_failed", "valid CSRF token is required")
		return
	}
	s.auth.logout(r)
	s.appendAudit(context.WithValue(r.Context(), sessionContextKey{}, sessionForUser(current.User)), "security.logout", current.User.ID, "succeeded")
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "", Path: "/", HttpOnly: true, Secure: s.auth.secure, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}

func requiredPermission(method, path string) string {
	if strings.HasPrefix(path, "/integrations/identity/bridge") {
		if method == http.MethodGet {
			return "actions:read"
		}
		return "integrations:write"
	}
	if path == "/whitelist" || strings.HasPrefix(path, "/whitelist/") {
		if method == http.MethodGet {
			return "policies:read"
		}
		return "policies:manage"
	}
	if path == "/blacklist" || strings.HasPrefix(path, "/blacklist/") {
		if method == http.MethodGet {
			return "policies:read"
		}
		return "policies:manage"
	}
	if path == "/destination-targets" || strings.HasPrefix(path, "/destination-targets/") {
		if method == http.MethodGet {
			return "destination-targets:read"
		}
		return "destination-targets:manage"
	}
	if path == "/behavior-reports" || strings.HasPrefix(path, "/behavior-reports/") {
		if method == http.MethodGet {
			return "behavior-reports:read"
		}
		return "behavior-reports:manage"
	}
	if path == "/notifications" || strings.HasPrefix(path, "/notifications/") {
		if method == http.MethodGet {
			return "notifications:read"
		}
		return "notifications:manage"
	}
	if method == http.MethodGet && (path == "/rules/status" || strings.HasPrefix(path, "/campus-exceptions")) {
		return "risks:read"
	}
	if _, _, _, ok := srun4KPath(path); ok {
		return "integrations:write"
	}
	if method == http.MethodPost && sharedDisconnectPath(path) {
		return "actions:execute"
	}
	if path == "/shared-access/scoring-config" || path == "/shared-access/scoring-config/reset" {
		if method == http.MethodGet {
			return "risks:read"
		}
		return "policies:manage"
	}
	if path == "/shared-access/reviews" || strings.HasPrefix(path, "/shared-access/reviews/") {
		if method == http.MethodGet {
			return "cases:read"
		}
		return "cases:write"
	}
	if method == http.MethodGet && (path == "/shared-access/devices" || strings.HasPrefix(path, "/shared-access/devices/")) {
		return "cases:read"
	}
	if method == http.MethodGet && (path == "/shared-access/observations" || strings.HasPrefix(path, "/shared-access/observations/")) {
		return "cases:read"
	}
	if method == http.MethodGet && (path == "/online-ips" || path == "/online-accounts" || path == "/shared-access/status") {
		return "identity:read"
	}
	if _, ok := managedIdentityPath("/api/v1" + path); ok {
		return "integrations:write"
	}
	if is4KDatabasePath(path) {
		return "integrations:write"
	}
	if _, ok := fourKSyncPath(path); ok {
		return "integrations:write"
	}
	if strings.HasPrefix(path, "/policy-executions/") && method == http.MethodPost {
		if strings.HasSuffix(path, "/approve") {
			return "policies:authorize"
		}
		if strings.HasSuffix(path, "/revoke") {
			return "actions:revoke"
		}
		return "actions:execute"
	}
	if strings.HasPrefix(path, "/policies") || strings.HasPrefix(path, "/policy-executions") {
		if method == http.MethodGet || strings.HasSuffix(path, "/simulate") {
			return "policies:read"
		}
		return "policies:manage"
	}
	if strings.HasPrefix(path, "/policy-imports") {
		if method == http.MethodGet {
			return "policies:read"
		}
		return "policies:manage"
	}
	if path == "/policy-decisions" || strings.HasPrefix(path, "/policy-decisions/") || path == "/integrations/4k-directory" || strings.HasPrefix(path, "/integrations/product-policy/") {
		return "policies:read"
	}
	if strings.HasPrefix(path, "/application-library") || strings.HasPrefix(path, "/application-activity") {
		if strings.HasSuffix(path, "/unknown-domains") {
			return "exports:create"
		}
		if method != http.MethodGet && method != http.MethodHead {
			return "device-fingerprint-library:update"
		}
		return "dpi:read"
	}

	if strings.HasPrefix(path, "/discovery/") {
		if method == http.MethodGet {
			return "identity:read"
		}
		return "integrations:write"
	}

	if strings.HasPrefix(path, "/exports") {
		if method == http.MethodPost {
			return "exports:create"
		}
		return "exports:read"
	}
	if strings.HasPrefix(path, "/users") {
		return "users:manage"
	}
	if path == "/api-tokens" || strings.HasPrefix(path, "/api-tokens/") {
		return "users:manage"
	}
	if strings.HasPrefix(path, "/open/") {
		return apiTokenScopeOpenAPIRead
	}
	if path == "/license" && (method == http.MethodGet || method == http.MethodHead) {
		return "risks:read"
	}
	if strings.HasPrefix(path, "/license") {
		return "users:manage"
	}
	if strings.HasPrefix(path, "/behavior-anomalies") {
		if method == http.MethodGet {
			return "events:read"
		}
		return "cases:write"
	}
	if method == http.MethodPost && strings.HasPrefix(path, "/campus-exceptions") {
		return "rules:reload"
	}
	if method == http.MethodPost {
		switch {
		case path == "/labels":
			return "labels:create"
		case strings.HasPrefix(path, "/endpoints/"):
			return "endpoints:write"
		case path == "/rules/reload":
			return "rules:reload"
		case strings.HasPrefix(path, "/device-fingerprint-library/"):
			return "device-fingerprint-library:update"
		case strings.HasPrefix(path, "/violation-cases/") && strings.HasSuffix(path, "/release-preview"):
			return "cases:write"
		case strings.HasPrefix(path, "/cases"):
			return "cases:write"
		case strings.HasPrefix(path, "/actions"):
			if strings.HasSuffix(path, "/revoke") {
				return "actions:revoke"
			}
			if strings.Contains(path, "/connectors") || strings.HasSuffix(path, "/emergency-stop") {
				return "integrations:write"
			}
			return "actions:execute"
		case strings.HasPrefix(path, "/organization"):
			return "organization:write"
		case strings.HasPrefix(path, "/integrations"):
			return "integrations:write"
		}
	}
	switch {
	case strings.HasPrefix(path, "/audit"):
		return "audit:read"
	case strings.HasPrefix(path, "/events"):
		return "events:read"
	case strings.HasPrefix(path, "/ips/") && (strings.HasSuffix(path, "/traffic-observations") || strings.Contains(path, "/traffic-observations/")):
		return "events:read"
	case path == "/ai-relay/indicators":
		if method == http.MethodPost {
			return "device-fingerprint-library:update"
		}
		return "risks:read"
	case strings.HasPrefix(path, "/ai-relay/indicators/"):
		if method == http.MethodDelete {
			return "device-fingerprint-library:update"
		}
		return "risks:read"
	case strings.HasPrefix(path, "/ai-relay/"):
		return "events:read"
	case strings.HasPrefix(path, "/endpoints/") && strings.Contains(path, "/observations/") && strings.HasSuffix(path, "/evidence"):
		return "events:read"
	case strings.HasPrefix(path, "/ingest"):
		return "ingest:read"
	case strings.HasPrefix(path, "/shadow"):
		return "shadow:read"
	case strings.HasPrefix(path, "/dpi") || strings.HasPrefix(path, "/activity"):
		return "dpi:read"
	case strings.HasPrefix(path, "/cases"):
		return "cases:read"
	case strings.HasPrefix(path, "/violation-"):
		return "cases:read"
	case path == "/mcp":
		return "cases:read"
	case strings.HasPrefix(path, "/tasks/"):
		if method == http.MethodPost && strings.HasSuffix(path, "/cancel") {
			return "actions:execute"
		}
		return "risks:read"
	case strings.HasPrefix(path, "/organization"):
		return "organization:read"
	case strings.HasPrefix(path, "/actions"):
		if strings.HasSuffix(path, "/account-preview") {
			return "integrations:write"
		}
		return "actions:read"
	case strings.HasPrefix(path, "/integrations"):
		return "integrations:write"
	case strings.HasPrefix(path, "/device-fingerprint-library") || (method == http.MethodGet && strings.HasPrefix(path, "/accounts")) || strings.HasPrefix(path, "/devices") || strings.HasPrefix(path, "/device-inventory") || strings.HasPrefix(path, "/endpoints") || strings.HasPrefix(path, "/router-observations"):
		return "identity:read"
	default:
		return "risks:read"
	}
}

func (s *Server) handleFingerprintLibraryUpdate(w http.ResponseWriter, r *http.Request) {
	if s.readOnly {
		writeError(w, http.StatusForbidden, "read_only", "device fingerprint updates are disabled in read-only control plane mode")
		return
	}
	if s.fingerprintOffline {
		writeError(w, http.StatusConflict, "offline_update_required", "control plane is offline; import a verified device fingerprint bundle")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	status, err := s.fingerprints.UpdateWithGuard(ctx, s.operationCommitGuard(r.Context()))
	if err != nil {
		s.appendFingerprintAudit(r.Context(), "device-fingerprint-library.update", "failed")
		writeJSON(w, http.StatusBadGateway, status)
		return
	}
	if err := s.persistFingerprintStatus(ctx, status); err != nil {
		writeError(w, http.StatusInternalServerError, "persist_fingerprint_version_failed", err.Error())
		return
	}
	s.appendFingerprintAudit(r.Context(), "device-fingerprint-library.update", "updated:"+status.Version)
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleFingerprintLibraryImport(w http.ResponseWriter, r *http.Request) {
	if s.readOnly {
		writeError(w, http.StatusForbidden, "read_only", "device fingerprint imports are disabled in read-only control plane mode")
		return
	}
	data, err := readFingerprintBundle(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_fingerprint_bundle", err.Error())
		return
	}
	previousLibrary := fingerprint.Default()
	status, err := s.fingerprints.ImportWithGuard(data, s.operationCommitGuard(r.Context()))
	if err != nil {
		s.appendFingerprintAudit(r.Context(), "device-fingerprint-library.import", "failed")
		writeError(w, http.StatusUnprocessableEntity, "invalid_fingerprint_bundle", err.Error())
		return
	}
	if err := s.persistFingerprintStatus(r.Context(), status); err != nil {
		writeError(w, http.StatusInternalServerError, "persist_fingerprint_version_failed", err.Error())
		return
	}
	s.appendFingerprintAudit(r.Context(), "device-fingerprint-library.import", "imported:"+status.Version)
	if len(fingerprint.Default().Catalog().Rules) > 0 && previousLibrary.LegacySignature() == fingerprint.Default().LegacySignature() {
		// The recognition worker detects changed field hashes and enqueues bounded
		// historical jobs. Do not start the legacy full backfill for catalog-only data.
		s.fingerprints.SetBackfill("pending", 0)
		s.fingerprints.SetDomainBackfill("not_required", 0)
		status = s.fingerprints.Status()
	} else {
		s.startFingerprintBackfill(status.Version)
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) startFingerprintBackfill(version string) {
	if !fingerprint.HistoryBackfillEnabled() {
		return
	}
	if domainBackfiller, ok := s.reader.(store.DomainEvidenceVersionBackfiller); ok {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
			defer cancel()
			domainResult, err := domainBackfiller.RebuildDomainEvidenceVersion(ctx, version, 7*24*time.Hour, store.MaxDomainBatchSize, func(item store.DomainBackfillProgress) {
				if s.fingerprints.Status().Version == version {
					s.fingerprints.SetDomainBackfill(item.Status, item.Processed)
				}
			})
			if err != nil {
				if s.fingerprints.Status().Version == version {
					s.fingerprints.SetDomainBackfillFailure(domainResult.Processed, err)
				}
				_ = s.persistFingerprintStatus(context.Background(), s.fingerprints.Status())
				return
			}
			if s.fingerprints.Status().Version == version {
				s.startDeviceProfileBackfill(version)
			}
		}()
		return
	}
	if s.fingerprints.Status().DomainRuleCount == 0 {
		s.fingerprints.SetDomainBackfill("not_required", 0)
	}
	s.startDeviceProfileBackfill(version)
}

func (s *Server) startDeviceProfileBackfill(version string) {
	if !fingerprint.HistoryBackfillEnabled() {
		return
	}
	if backfiller, ok := s.reader.(store.DeviceProfileVersionBackfiller); ok {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			defer cancel()
			result, err := backfiller.RebuildDeviceProfilesVersion(ctx, version, 500, func(item store.DeviceProfileBackfillProgress) {
				s.fingerprints.SetBackfill(item.Status, item.Processed)
			})
			if err != nil {
				s.fingerprints.SetBackfill("failed", result.Processed)
				_ = s.persistFingerprintStatus(context.Background(), s.fingerprints.Status())
				return
			}
			_ = s.persistFingerprintStatus(context.Background(), s.fingerprints.Status())
		}()
		return
	}
	if backfiller, ok := s.reader.(store.DeviceProfileBackfiller); ok {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			defer cancel()
			s.fingerprints.SetBackfill("running", 0)
			processed, err := backfiller.RebuildDeviceProfiles(ctx, 500)
			if err != nil {
				s.fingerprints.SetBackfill("failed", processed)
				_ = s.persistFingerprintStatus(context.Background(), s.fingerprints.Status())
				return
			}
			s.fingerprints.SetBackfill("completed", processed)
			_ = s.persistFingerprintStatus(context.Background(), s.fingerprints.Status())
		}()
		return
	}
	s.fingerprints.SetBackfill("not_required", 0)
	_ = s.persistFingerprintStatus(context.Background(), s.fingerprints.Status())
}

func (s *Server) persistFingerprintStatus(ctx context.Context, status fingerprint.Status) error {
	if s.operations == nil || s.operations.db == nil || strings.TrimSpace(status.Version) == "" {
		return nil
	}
	details, err := json.Marshal(status)
	if err != nil {
		return err
	}
	_, err = s.operations.db.ExecContext(ctx, `
INSERT INTO device_fingerprint_versions(version,source,checksum,status,details,activated_at)
VALUES($1,$2,$3,$4,$5,CASE WHEN $4='ready' THEN COALESCE(NULLIF($6,'')::timestamptz,now()) ELSE NULL END)
ON CONFLICT(version) DO UPDATE SET source=EXCLUDED.source,checksum=EXCLUDED.checksum,status=EXCLUDED.status,details=EXCLUDED.details,activated_at=COALESCE(device_fingerprint_versions.activated_at,EXCLUDED.activated_at)`,
		status.Version, status.Source, status.Checksum, status.Status, details, status.UpdatedAt)
	return err
}

func (s *Server) handleFingerprintLibraryValidate(w http.ResponseWriter, r *http.Request) {
	if s.readOnly {
		writeError(w, http.StatusForbidden, "read_only", "device fingerprint validation is disabled in read-only control plane mode")
		return
	}
	data, err := readFingerprintBundle(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_fingerprint_bundle", err.Error())
		return
	}
	bundle, err := fingerprint.VerifyBundleBytes(data)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "invalid_fingerprint_bundle", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, bundle.Manifest)
}

func readFingerprintBundle(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, fingerprint.MaxBundleBytes)
	if err := r.ParseMultipartForm(fingerprint.MaxBundleBytes); err != nil {
		return nil, err
	}
	file, _, err := r.FormFile("bundle")
	if err != nil {
		return nil, fmt.Errorf("multipart field bundle is required")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, fingerprint.MaxBundleBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > fingerprint.MaxBundleBytes {
		return nil, fmt.Errorf("bundle exceeds size limit")
	}
	return data, nil
}

func (s *Server) appendAudit(ctx context.Context, action, target, outcome string) {
	_ = s.writeAudit(ctx, action, target, outcome)
}

func (s *Server) writeAudit(ctx context.Context, action, target, outcome string) error {
	appender, ok := s.reader.(store.AuditAppender)
	if !ok {
		return nil
	}
	now := time.Now().UTC()
	return appender.AppendAuditLog(ctx, store.AuditLog{
		AuditID:   "audit-" + strconv.FormatInt(now.UnixNano(), 10),
		Actor:     sessionFromContext(ctx).User.ID,
		Action:    action,
		Target:    target,
		Outcome:   outcome,
		CreatedAt: now.Format(time.RFC3339Nano),
	})
}

func (s *Server) appendFingerprintAudit(ctx context.Context, action, outcome string) {
	s.appendAudit(ctx, action, "device-fingerprint-library", outcome)
}

func (s *Server) handleCreateLabel(w http.ResponseWriter, r *http.Request) {
	if s.readOnly {
		writeError(w, http.StatusForbidden, "read_only", "labels are disabled in read-only control plane mode")
		return
	}
	var request CreateLabelRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "bad_label_request", err.Error())
		return
	}
	if err := validateLabelRequest(request); err != nil {
		writeError(w, http.StatusBadRequest, "bad_label_request", err.Error())
		return
	}
	label := store.Label{
		TargetType:  request.TargetType,
		TargetID:    request.TargetID,
		Label:       request.Label,
		Reason:      strings.TrimSpace(request.Reason),
		EvidenceIDs: request.EvidenceIDs,
		CreatedBy:   sessionFromContext(r.Context()).User.ID,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	created, err := s.reader.CreateLabel(ctx, label)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "create_label_failed", err.Error())
		return
	}
	s.applyCaseDispositionByTarget(request.TargetID, request.Label, label.CreatedBy)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request, rest string) {
	if !strings.HasSuffix(rest, "/identity") {
		writeError(w, http.StatusNotFound, "not_found", "account endpoint not found")
		return
	}
	rawAccountID := strings.TrimSuffix(rest, "/identity")
	accountID, err := store.DecodePathIP(rawAccountID)
	if err != nil || strings.TrimSpace(accountID) == "" {
		writeError(w, http.StatusBadRequest, "bad_account_id", "account id is required")
		return
	}
	query, err := identityQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_identity_query", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	var profile store.AccountIdentityProfile
	var ok bool
	if store.LoadRuntimeFlags().IdentityEventBusRead {
		started := time.Now()
		log.Printf("control-plane: identity shadow account start account=%s", accountID)
		if shadow, supported := s.reader.(accountIdentityShadowReader); supported {
			profile, ok, err = shadow.GetAccountIdentityShadow(ctx, accountID, query)
		} else {
			log.Printf("control-plane: identity shadow reader unsupported account=%s type=%T", accountID, s.reader)
			profile, ok, err = s.reader.GetAccountIdentity(ctx, accountID, query)
		}
		log.Printf("control-plane: identity shadow account done account=%s ok=%t err=%v elapsed=%s", accountID, ok, err, time.Since(started))
	} else {
		profile, ok, err = s.reader.GetAccountIdentity(ctx, accountID, query)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_account_identity_failed", err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "account_identity_not_found", "account identity profile not found")
		return
	}
	writeJSON(w, http.StatusOK, profile)
}

func (s *Server) handleEndpoint(w http.ResponseWriter, r *http.Request, rest string) {
	for _, suffix := range []string{"/observations/metadata", "/observations/position"} {
		if strings.HasSuffix(rest, suffix) {
			s.handleEndpointObservationPagination(w, r, strings.TrimSuffix(rest, suffix))
			return
		}
	}
	if strings.Contains(rest, "/observations/") && strings.HasSuffix(rest, "/evidence") {
		s.handleInventorySnapshotEvidence(w, r, rest)
		return
	}
	if strings.HasSuffix(rest, "/observations") {
		s.handleInventoryObservations(w, r, strings.TrimSuffix(rest, "/observations"))
		return
	}
	if strings.HasSuffix(rest, "/name-evidence") {
		s.handleDeviceNameEvidence(w, r, rest)
		return
	}
	if !strings.HasSuffix(rest, "/identity") {
		writeError(w, http.StatusNotFound, "not_found", "endpoint endpoint not found")
		return
	}
	rawEndpointID := strings.TrimSuffix(rest, "/identity")
	endpointID, err := store.DecodePathIP(rawEndpointID)
	if err != nil || strings.TrimSpace(endpointID) == "" {
		writeError(w, http.StatusBadRequest, "bad_endpoint_id", "endpoint id is required")
		return
	}
	query, err := identityQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_identity_query", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	var profile store.EndpointIdentityProfile
	var ok bool
	if store.LoadRuntimeFlags().IdentityEventBusRead {
		if shadow, supported := s.reader.(endpointIdentityShadowReader); supported {
			profile, ok, err = shadow.GetEndpointIdentityShadow(ctx, endpointID, query)
		} else {
			profile, ok, err = s.reader.GetEndpointIdentity(ctx, endpointID, query)
		}
	} else {
		profile, ok, err = s.reader.GetEndpointIdentity(ctx, endpointID, query)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_endpoint_identity_failed", err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "endpoint_identity_not_found", "endpoint identity profile not found")
		return
	}
	if store.LoadRuntimeFlags().IdentityEventBusRead {
		if err := s.overlayEndpointRegistration(ctx, &profile, endpointID); err != nil {
			log.Printf("control-plane: identity shadow registration overlay failed endpoint=%s: %v", endpointID, err)
		}
	}
	if evidenceReader, supported := s.reader.(store.DomainEvidenceReader); supported && profile.EcosystemEvidence == nil {
		evidence, evidenceErr := evidenceReader.ListEndpointDomainEvidence(ctx, endpointID, 200)
		if evidenceErr != nil {
			writeError(w, http.StatusInternalServerError, "read_endpoint_ecosystem_evidence_failed", evidenceErr.Error())
			return
		}
		profile.EcosystemEvidence = evidence
	}
	if store.LoadRuntimeFlags().IdentityEventBusRead {
		s.applyShadowBrandEvidence(&profile)
	}
	enrichEndpointProfileWithRouterEvidence(ctx, s.reader, endpointID, &profile)
	profile.DeviceNamesDisabled = os.Getenv("PROXY_SENTINEL_DEVICE_NAMES_DISABLED") == "true"
	if s.operations != nil && s.operations.db != nil {
		if summaries, err := (discovery.Repository{DB: s.operations.db}).Summaries(ctx, []string{endpointID}); err == nil {
			profile.Discovery = summaries[endpointID]
		}
	}
	writeJSON(w, http.StatusOK, profile)
}

// Registration edits local inventory metadata. They do not execute policy actions.
// Keep the exception exact; authentication, endpoints:write and CSRF still apply.
func endpointRegistrationAllowed(method, path string) bool {
	if method != http.MethodPost || !strings.HasPrefix(path, "/endpoints/") || !strings.HasSuffix(path, "/registration") {
		return false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(path, "/endpoints/"), "/registration")
	return strings.TrimSpace(id) != "" && !strings.Contains(id, "/")
}

func (s *Server) handleEndpointRegistration(w http.ResponseWriter, r *http.Request, rest string) {
	if strings.HasSuffix(rest, "/name-note") {
		s.handleDeviceNameNote(w, r, rest)
		return
	}
	if s.readOnly && !endpointRegistrationAllowed(r.Method, "/endpoints/"+rest) {
		writeError(w, http.StatusForbidden, "read_only", "endpoint registration is disabled in read-only control plane mode")
		return
	}
	if !strings.HasSuffix(rest, "/registration") {
		writeError(w, http.StatusNotFound, "not_found", "endpoint endpoint not found")
		return
	}
	endpointID, err := store.DecodePathIP(strings.TrimSuffix(rest, "/registration"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_endpoint_id", err.Error())
		return
	}
	var request UpdateEndpointRegistrationRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "bad_endpoint_registration_request", err.Error())
		return
	}
	if err := validateEndpointRegistrationRequest(endpointID, request); err != nil {
		writeError(w, http.StatusBadRequest, "bad_endpoint_registration_request", err.Error())
		return
	}
	update := store.EndpointRegistrationUpdate{
		EndpointID:            endpointID,
		RegistrationStatus:    strings.TrimSpace(request.RegistrationStatus),
		OwnerAccount:          strings.TrimSpace(request.OwnerAccount),
		OwnerName:             strings.TrimSpace(request.OwnerName),
		OwnerDepartment:       strings.TrimSpace(request.OwnerDepartment),
		AssetTag:              strings.TrimSpace(request.AssetTag),
		OwnershipClass:        strings.TrimSpace(request.OwnershipClass),
		RegistrationNote:      strings.TrimSpace(request.RegistrationNote),
		MergeStatus:           strings.TrimSpace(request.MergeStatus),
		MergedIntoEndpointID:  strings.TrimSpace(request.MergedIntoEndpointID),
		SplitFromEndpointID:   strings.TrimSpace(request.SplitFromEndpointID),
		RegistrationUpdatedBy: sessionFromContext(r.Context()).User.ID,
		RegistrationUpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		RegistrationDetails:   request.RegistrationDetails,
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	endpoint, err := s.reader.UpdateEndpointRegistration(ctx, update)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_endpoint_registration_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, endpoint)
}

func validateLabelRequest(request CreateLabelRequest) error {
	switch request.TargetType {
	case "ip", "risk_snapshot", "evidence", "account", "endpoint":
	default:
		return fmt.Errorf("unsupported target_type: %s", request.TargetType)
	}
	if strings.TrimSpace(request.TargetID) == "" {
		return fmt.Errorf("target_id is required")
	}
	if request.TargetType == "risk_snapshot" && strings.HasPrefix(strings.TrimSpace(request.TargetID), "sample-") {
		return fmt.Errorf("historical sample reviews are retired")
	}
	switch request.Label {
	case "confirmed_proxy", "false_positive", "benign", "needs_more_data":
	default:
		return fmt.Errorf("unsupported label: %s", request.Label)
	}
	if len(strings.TrimSpace(request.Reason)) < 2 {
		return fmt.Errorf("reason must contain at least 2 characters")
	}
	if len(request.EvidenceIDs) == 0 {
		return fmt.Errorf("evidence_ids must contain at least one evidence id")
	}
	return nil
}

func validateEndpointRegistrationRequest(endpointID string, request UpdateEndpointRegistrationRequest) error {
	if strings.TrimSpace(endpointID) == "" {
		return fmt.Errorf("endpoint_id is required")
	}
	if strings.HasPrefix(endpointID, "mac:") {
		mac, err := net.ParseMAC(strings.TrimPrefix(endpointID, "mac:"))
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || endpointID != "mac:"+mac.String() || mac.String() == "00:00:00:00:00:00" {
			return fmt.Errorf("endpoint_id contains an invalid device MAC")
		}
	}
	switch request.RegistrationStatus {
	case "unregistered", "registered", "ignored", "retired":
	default:
		return fmt.Errorf("unsupported registration_status: %s", request.RegistrationStatus)
	}
	switch request.MergeStatus {
	case "", "active", "merged", "split":
	default:
		return fmt.Errorf("unsupported merge_status: %s", request.MergeStatus)
	}
	switch request.OwnershipClass {
	case "", "unknown", "byod", "school_asset", "public_terminal", "infrastructure":
	default:
		return fmt.Errorf("unsupported ownership_class: %s", request.OwnershipClass)
	}
	if request.RegistrationStatus == "registered" && strings.TrimSpace(request.OwnerAccount) == "" && strings.TrimSpace(request.OwnerName) == "" && strings.TrimSpace(request.AssetTag) == "" {
		return fmt.Errorf("registered endpoint requires owner_account, owner_name or asset_tag")
	}
	if request.MergeStatus == "merged" && strings.TrimSpace(request.MergedIntoEndpointID) == "" {
		return fmt.Errorf("merged endpoint requires merged_into_endpoint_id")
	}
	if strings.TrimSpace(request.MergedIntoEndpointID) == strings.TrimSpace(endpointID) {
		return fmt.Errorf("merged_into_endpoint_id cannot equal endpoint_id")
	}
	if details := request.RegistrationDetails; details != nil {
		for field, value := range map[string]string{
			"name": details.Name, "device_type": details.DeviceType,
			"manufacturer": details.Manufacturer, "model": details.Model,
			"serial_number": details.SerialNumber, "location": details.Location,
		} {
			if len([]rune(strings.TrimSpace(value))) > 200 {
				return fmt.Errorf("registration_details.%s exceeds 200 characters", field)
			}
		}
		if ip := strings.TrimSpace(details.RegisteredIP); ip != "" {
			if _, err := netip.ParseAddr(ip); err != nil {
				return fmt.Errorf("registration_details.registered_ip is invalid")
			}
		}
	}
	return nil
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	window := firstNonEmptyString(strings.TrimSpace(r.URL.Query().Get("window")), "1h")
	if _, _, err := store.NormalizeActivityWindow(window); err != nil {
		writeError(w, http.StatusBadRequest, "bad_overview_window", err.Error())
		return
	}
	sensorID := firstNonEmptyString(strings.TrimSpace(r.URL.Query().Get("sensor_id")), s.sensorID)
	campusID := strings.TrimSpace(r.URL.Query().Get("campus_id"))
	asOfParam := strings.TrimSpace(r.URL.Query().Get("as_of"))
	if asOfParam != "" {
		if _, err := time.Parse(time.RFC3339, asOfParam); err != nil {
			writeError(w, http.StatusBadRequest, "bad_overview_as_of", "as_of must be an RFC3339 timestamp")
			return
		}
	}
	overview, err := s.reader.Overview(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_overview_failed", err.Error())
		return
	}
	activity, err := s.reader.GetActivityOverview(ctx, store.ActivityQuery{SensorID: sensorID, CampusID: campusID, AsOf: asOfParam, Window: window, Limit: 50})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_overview_activity_failed", err.Error())
		return
	}
	counts := activity.RiskLevelCounts
	useLegacyOverview := activity.EventCount == 0 && overview.Throughput["events"] > 0
	if counts == nil || useLegacyOverview {
		counts = overview.LevelCounts
	}
	pending := counts["high"] + counts["confirmed"]
	if overview.PendingReviews < pending {
		pending = overview.PendingReviews
	}
	if useLegacyOverview {
		pending = overview.PendingReviews
	}
	eventCount := activity.EventCount
	activeRiskCount := activity.ActiveRiskIPCount
	if useLegacyOverview {
		eventCount = overview.Throughput["events"]
		activeRiskCount = overview.Throughput["risks"]
	}
	asOf := firstNonEmptyString(asOfParam, time.Now().UTC().Format(time.RFC3339Nano))
	caseSummary, err := s.operationsSummary(ctx)
	if err != nil {
		writeError(w, 503, "case_summary_unavailable", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, Overview{
		LevelCounts: LevelCounts{
			Normal:     counts["normal"],
			Suspicious: counts["suspicious"],
			High:       counts["high"],
			Confirmed:  counts["confirmed"],
		},
		PendingReviews:  pending,
		LatestShadowRun: toShadowRun(overview.LatestRun),
		Throughput: Throughput{
			Events:   eventCount,
			Evidence: overview.Throughput["evidence"],
			Risks:    activeRiskCount,
		},
		TopEvidence:      toEvidenceTypeStats(overview.TopEvidence),
		Window:           window,
		SensorID:         sensorID,
		AsOf:             asOf,
		StatisticsAsOf:   activity.StatisticsAsOf,
		DataFreshness:    activity.DataFreshness,
		FirstSeen:        activity.FirstSeen,
		LastSeen:         activity.LastSeen,
		DataSource:       "normalized_events+risk_snapshots",
		ActiveIPCount:    activity.ActiveIPCount,
		OpenCaseCount:    caseSummary["open"],
		OverdueCaseCount: caseSummary["overdue"],
	})
}

func (s *Server) handleRisks(w http.ResponseWriter, r *http.Request) {
	limit, err := boundedInt(r.URL.Query().Get("limit"), 20, 1, 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_limit", err.Error())
		return
	}
	cursor, err := cursorOffset(r.URL.Query().Get("cursor"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_cursor", err.Error())
		return
	}
	from := r.URL.Query().Get("from")
	to := r.URL.Query().Get("to")
	if to == "" {
		to = r.URL.Query().Get("as_of")
	}
	if from == "" && to == "" && strings.TrimSpace(r.URL.Query().Get("window")) != "" {
		_, duration, windowErr := store.NormalizeActivityWindow(r.URL.Query().Get("window"))
		if windowErr != nil {
			writeError(w, http.StatusBadRequest, "bad_risk_window", windowErr.Error())
			return
		}
		now := time.Now().UTC()
		from = now.Add(-duration).Format(time.RFC3339Nano)
		to = now.Format(time.RFC3339Nano)
	}
	page, err := s.reader.ListRisks(r.Context(), store.Query{
		Level:      r.URL.Query().Get("level"),
		Q:          r.URL.Query().Get("q"),
		SensorID:   r.URL.Query().Get("sensor_id"),
		CampusID:   r.URL.Query().Get("campus_id"),
		Department: r.URL.Query().Get("department"),
		PersonType: r.URL.Query().Get("person_type"),
		SSID:       r.URL.Query().Get("ssid"),
		VLAN:       r.URL.Query().Get("vlan"),
		AP:         r.URL.Query().Get("ap"),
		NASIP:      r.URL.Query().Get("nas_ip"),
		From:       from,
		To:         to,
		Limit:      limit,
		Cursor:     cursor,
	})
	if err != nil {
		writeQueryOrStorageError(w, "bad_risk_query", "read_risks_failed", err)
		return
	}
	s.enrichRiskDevices(r.Context(), page.Items)
	for index := range page.Items {
		if _, err := s.exceptions.apply(r.Context(), &page.Items[index], r.URL.Query().Get("campus_id")); err != nil {
			writeError(w, http.StatusInternalServerError, "apply_risk_exceptions_failed", err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, RiskListResponse{Items: page.Items, Page: Page{Limit: page.Page.Limit, NextCursor: page.Page.NextCursor, Total: page.Page.Total}})
}

func (s *Server) handleIP(w http.ResponseWriter, r *http.Request, rest string) {
	for _, suffix := range []string{"/traffic-observations/metadata", "/traffic-observations/position"} {
		if strings.HasSuffix(rest, suffix) {
			ip, err := pathIP(strings.TrimSuffix(rest, suffix))
			if err != nil {
				writeError(w, 400, "bad_ip", err.Error())
				return
			}
			s.handleIPTrafficObservationPagination(w, r, ip)
			return
		}
	}
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(rest, "/traffic-observations"):
		ip, err := pathIP(strings.TrimSuffix(rest, "/traffic-observations"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_ip", err.Error())
			return
		}
		s.handleIPTrafficObservations(w, r, ip)
	case r.Method == http.MethodGet && strings.HasSuffix(rest, "/risk"):
		ip, err := pathIP(strings.TrimSuffix(rest, "/risk"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_ip", err.Error())
			return
		}
		s.handleIPRisk(w, r, ip)
	case r.Method == http.MethodGet && strings.HasSuffix(rest, "/evidence"):
		ip, err := pathIP(strings.TrimSuffix(rest, "/evidence"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_ip", err.Error())
			return
		}
		s.handleIPEvidence(w, r, ip)
	case r.Method == http.MethodGet && strings.HasSuffix(rest, "/activity"):
		ip, err := pathIP(strings.TrimSuffix(rest, "/activity"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_ip", err.Error())
			return
		}
		s.handleIPActivity(w, r, ip)
	case r.Method == http.MethodGet && strings.HasSuffix(rest, "/devices"):
		ip, err := pathIP(strings.TrimSuffix(rest, "/devices"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_ip", err.Error())
			return
		}
		s.handleIPDevices(w, r, ip)
	case r.Method == http.MethodGet && strings.HasSuffix(rest, "/events"):
		ip, err := pathIP(strings.TrimSuffix(rest, "/events"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_ip", err.Error())
			return
		}
		s.handleIPEvents(w, r, ip)
	default:
		writeError(w, http.StatusNotFound, "not_found", "ip endpoint not found")
	}
}

func (s *Server) handleIPRisk(w http.ResponseWriter, r *http.Request, ip string) {
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	snapshot, err := s.reader.GetIPRisk(ctx, ip)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_risks_failed", err.Error())
		return
	}
	// 当旧版 risk_snapshots 无有效记录时，回退读取最新共享行为观测或有效路由器评估，
	// 避免列表提示「确认路由器共享 / 挂接路由器」而 IP 详情却显示「未发现有效风险证据」。
	if snapshot.Window == "" || snapshot.Window == "none" {
		if fbReader, ok := s.reader.(store.IPSharedRiskFallbackReader); ok {
			if fb, found, fbErr := fbReader.GetIPSharedRiskFallback(ctx, ip); fbErr == nil && found {
				fb.ReviewStatus = snapshot.ReviewStatus
				fb.ReviewLabelID = snapshot.ReviewLabelID
				fb.ReviewReason = snapshot.ReviewReason
				fb.ReviewedBy = snapshot.ReviewedBy
				fb.ReviewedAt = snapshot.ReviewedAt
				snapshot = fb
			}
		}
	}
	s.enrichRiskDevice(ctx, &snapshot)
	if _, err := s.exceptions.apply(ctx, &snapshot, r.URL.Query().Get("campus_id")); err != nil {
		writeError(w, http.StatusInternalServerError, "apply_risk_exceptions_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}

func (s *Server) handleIPEvidence(w http.ResponseWriter, r *http.Request, ip string) {
	limit, err := boundedInt(r.URL.Query().Get("limit"), 20, 1, 100)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_limit", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	items, err := s.reader.GetIPEvidence(ctx, ip, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_evidence_failed", err.Error())
		return
	}
	proxyItems, err := s.proxyEvidence(ctx, ip, limit)
	if err != nil {
		writeError(w, 503, "proxy_evidence_unavailable", err.Error())
		return
	}
	items = append(proxyItems, items...)
	// 当旧版 evidence 表无记录时，回退读取新链路共享行为观测与路由器协议证据。
	if len(items) == 0 {
		if fbReader, ok := s.reader.(store.IPEvidenceFallbackReader); ok {
			if fbItems, fbErr := fbReader.GetIPEvidenceFallback(ctx, ip, limit); fbErr == nil && len(fbItems) > 0 {
				items = fbItems
			}
		}
	}
	if len(items) > limit {
		items = items[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{"evidence": items})
}

func (s *Server) handleIPActivity(w http.ResponseWriter, r *http.Request, ip string) {
	limit, err := boundedInt(r.URL.Query().Get("limit"), 50, 1, 200)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_limit", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	profile, err := s.reader.GetIPActivity(ctx, ip, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_activity_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, profile)
}

func (s *Server) handleIPDevices(w http.ResponseWriter, r *http.Request, ip string) {
	query, err := s.deviceActivityQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_device_query", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	inventory, err := s.reader.GetIPDeviceInventory(ctx, ip, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_ip_devices_failed", err.Error())
		return
	}
	// 当旧版 device_inventory_current 表无记录时，回退读取认证在线快照 / 终端台账融合结果。
	if inventory.Status == "insufficient_signal" && len(inventory.Devices) == 0 && len(inventory.Signals) == 0 {
		if fbReader, ok := s.reader.(store.IPDeviceInventoryFallbackReader); ok {
			if fbInv, found, fbErr := fbReader.GetIPDeviceInventoryFallback(ctx, ip, query.Window); fbErr == nil && found {
				inventory = fbInv
			}
		}
	}
	writeJSON(w, http.StatusOK, inventory)
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	view := r.URL.Query().Get("view")
	if view != "" && view != "recent" && view != "history" {
		writeError(w, http.StatusBadRequest, "bad_device_query", "invalid view")
		return
	}
	query, err := deviceQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_device_query", err.Error())
		return
	}
	query.View = view
	if query.SensorID == "" {
		query.SensorID = s.sensorID
	}
	if r.URL.Query().Get("window") == "" {
		query.Window = ""
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	page, err := s.reader.ListEndpointDevices(ctx, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_devices_failed", err.Error())
		return
	}
	if s.operations != nil && s.operations.db != nil {
		ids := make([]string, 0, len(page.Items))
		for _, d := range page.Items {
			ids = append(ids, d.EndpointID)
		}
		if summaries, err := (discovery.Repository{DB: s.operations.db}).Summaries(ctx, ids); err == nil {
			for i := range page.Items {
				page.Items[i].Discovery = summaries[page.Items[i].EndpointID]
			}
		}
	}
	if reader, ok := s.reader.(store.RouterObservationSummaryReader); ok {
		ids := make([]string, 0, len(page.Items))
		for _, item := range page.Items {
			ids = append(ids, item.EndpointID)
		}
		if summaries, summaryErr := reader.RouterObservationSummaries(ctx, ids); summaryErr == nil {
			for index := range page.Items {
				if summary, found := summaries[page.Items[index].EndpointID]; found {
					page.Items[index].RouterObservation = &summary
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, DeviceListResponse{DeviceNamesDisabled: os.Getenv("PROXY_SENTINEL_DEVICE_NAMES_DISABLED") == "true", Items: page.Items, Facets: page.Facets, FacetsAsOf: page.FacetsAsOf, Page: Page{Limit: page.Page.Limit, NextCursor: page.Page.NextCursor, Total: page.Page.Total}})
}

func (s *Server) handleDeviceInventory(w http.ResponseWriter, r *http.Request) {
	s.handleDeviceInventoryRequest(w, r, false)
}

func (s *Server) handleDeviceInventoryRequest(w http.ResponseWriter, r *http.Request, metadataOnly bool) {
	s.handleDeviceInventoryMode(w, r, metadataOnly, false)
}

func (s *Server) handleDeviceInventoryMode(w http.ResponseWriter, r *http.Request, metadataOnly, positionOnly bool) {
	started := time.Now()
	view := r.URL.Query().Get("view")
	if view != "" && view != "recent" && view != "history" {
		writeError(w, http.StatusBadRequest, "bad_device_query", "invalid view")
		return
	}
	// Device inventory uses a filter-bound keyset cursor. Parse the shared
	// filters without allowing the legacy numeric offset parser to accept it.
	values := r.URL.Query()
	rawInventoryCursor := values.Get("cursor")
	legacyValues := make(url.Values, len(values))
	for key, values := range values {
		legacyValues[key] = append([]string(nil), values...)
	}
	legacyValues.Del("cursor")
	query, err := deviceQuery(legacyValues)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_device_query", err.Error())
		return
	}
	query.View = view
	if !metadataOnly && !positionOnly {
		query.InventoryCursor = rawInventoryCursor
	}
	query.InventorySearchType = r.URL.Query().Get("search_type")
	query.DeviceType = r.URL.Query().Get("device_type")
	query.ConfidenceLevel = r.URL.Query().Get("confidence_level")
	if rawAuthOnline := r.URL.Query().Get("auth_online"); rawAuthOnline != "" {
		if rawAuthOnline != "true" && rawAuthOnline != "false" {
			writeError(w, 400, "bad_device_query", "invalid auth_online")
			return
		}
		query.AuthOnline = rawAuthOnline == "true"
	}
	if err := store.NormalizeInventorySearch(&query); err != nil {
		writeError(w, 400, "bad_device_query", err.Error())
		return
	}
	if query.SensorID == "" {
		query.SensorID = s.sensorID
	}
	if r.URL.Query().Get("window") == "" {
		query.Window = ""
	}
	if query.View == "recent" && query.Window == "" {
		query.Window = "24h"
	}
	if query.View != "recent" {
		query.Window = ""
	}
	query.Q = strings.TrimSpace(query.Q)
	query.Brand = strings.ToLower(query.Brand)
	query.OSFamily = strings.ToLower(query.OSFamily)
	query.Ecosystem = strings.ToLower(strings.TrimSpace(query.Ecosystem))
	query.InventorySkipMetadata = r.URL.Query().Get("include_metadata") == "false" && !metadataOnly
	query.InventoryMetadataOnly = metadataOnly
	if positionOnly {
		page, size, parseErr := pagePositionParameters(r)
		if parseErr != nil {
			writeError(w, 400, "bad_page", "页码或页长无效")
			return
		}
		query.InventoryPositionPage = page
		query.Limit = size
		query.InventorySkipMetadata = true
	}
	if rawInventoryCursor != "" && !metadataOnly && !positionOnly {
		if _, decodeErr := store.DecodeInventoryCursorForRequest(query, rawInventoryCursor); decodeErr != nil {
			writeError(w, http.StatusBadRequest, "bad_cursor", decodeErr.Error())
			return
		}
	}
	if value := r.URL.Query().Get("include_metadata"); value != "" && value != "true" && value != "false" {
		writeError(w, 400, "bad_device_query", "invalid include_metadata")
		return
	}
	if value := r.URL.Query().Get("refresh"); value != "" && value != "true" && value != "false" {
		writeError(w, 400, "bad_device_query", "invalid refresh")
		return
	}
	if metadataOnly {
		query.Limit = 0
		query.Cursor = 0
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	ctx = store.WithDeviceInventoryTiming(ctx, func(stage string, d time.Duration) {
		w.Header().Add("Server-Timing", fmt.Sprintf("%s;dur=%.2f", stage, float64(d.Microseconds())/1000))
	})

	loaded := false
	load := func(loadCtx context.Context) (store.DeviceInventoryListPage, error) {
		loaded = true
		var result store.DeviceInventoryListPage
		var loadErr error
		if reader, ok := s.reader.(store.DeviceInventoryReader); ok {
			result, loadErr = reader.ListDeviceInventory(loadCtx, query)
		} else if positionOnly || query.Q != "" || query.SrcIP != "" || query.InventorySearchType != "all" {
			// Legacy offline readers cannot promise current-only search semantics.
			loadErr = store.ErrInventoryNotReady
		} else {
			legacy, err := s.reader.ListEndpointDevices(loadCtx, query)
			loadErr = err
			if loadErr == nil {
				result.Page, result.Facets, result.AsOf = legacy.Page, legacy.Facets, legacy.FacetsAsOf
				result.Items = make([]store.DeviceInventoryListItem, 0, len(legacy.Items))
				for _, item := range legacy.Items {
					result.Items = append(result.Items, store.ProjectDeviceInventoryListItem(item))
				}
			}
		}
		if loadErr == nil && !metadataOnly && !positionOnly {
			enrichmentStarted := time.Now()
			s.enrichDeviceInventory(loadCtx, &result)
			w.Header().Add("Server-Timing", fmt.Sprintf("enrichment;dur=%.2f", float64(time.Since(enrichmentStarted).Microseconds())/1000))
		}
		return result, loadErr
	}
	keyJSON, _ := json.Marshal(query)
	cacheKey := string(keyJSON)
	var page store.DeviceInventoryListPage
	cache := s.deviceInventory
	if metadataOnly {
		cache = s.deviceInventoryMetadata
	}
	if cache != nil {
		page, err = cache.getMode(ctx, cacheKey, r.URL.Query().Get("refresh") == "true", load)
	} else {
		page, err = load(ctx)
	}
	if err != nil {
		if errors.Is(err, pagination.ErrPageOutOfRange) {
			writeError(w, 400, "page_out_of_range", "目标页已不存在，请刷新列表")
			return
		}
		if errors.Is(err, store.ErrInventoryNotReady) {
			writeError(w, 503, "inventory_projection_not_ready", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "read_device_inventory_failed", err.Error())
		return
	}
	cacheState := "reused"
	if loaded {
		cacheState = "miss"
	}
	w.Header().Add("Server-Timing", fmt.Sprintf("cache;desc=%q", cacheState))
	if page.Items == nil {
		page.Items = []store.DeviceInventoryListItem{}
	}
	if page.Facets.Brands == nil {
		page.Facets.Brands = []string{}
	}
	if page.Facets.OSFamilies == nil {
		page.Facets.OSFamilies = []string{}
	}
	var response any
	if positionOnly {
		if page.Page.NextCursor == nil {
			writeError(w, 503, "inventory_position_unavailable", "终端页码定位尚不可用")
			return
		}
		at, parseErr := time.Parse(time.RFC3339Nano, page.AsOf)
		if parseErr != nil {
			at = time.Now().UTC()
		}
		response = pagination.Position{Page: query.InventoryPositionPage, Limit: query.Limit, Cursor: *page.Page.NextCursor, AsOf: at}
	} else if metadataOnly {
		response = DeviceInventoryMetadataResponse{ReadModelState: page.ReadModelState, Total: page.Page.Total, Facets: page.Facets, AsOf: page.AsOf}
	} else {
		full := DeviceInventoryListResponse{
			ReadModelState:      page.ReadModelState,
			DeviceNamesDisabled: os.Getenv("PROXY_SENTINEL_DEVICE_NAMES_DISABLED") == "true",
			ReadModelUpdating:   page.ReadModelUpdating, AsOf: page.AsOf, Items: page.Items, Facets: page.Facets,
			Page: Page{Limit: page.Page.Limit, NextCursor: page.Page.NextCursor, Total: page.Page.Total},
		}
		response = full
		if query.InventorySkipMetadata {
			response = DeviceInventoryLightResponse{DeviceInventoryListResponse: full, Page: DeviceInventoryLightPagination{Limit: page.Page.Limit, NextCursor: page.Page.NextCursor}}
		}
	}
	encodeStarted := time.Now()
	raw, encodeErr := json.Marshal(response)
	if encodeErr != nil {
		writeError(w, 500, "encode_device_inventory_failed", "inventory encoding failed")
		return
	}
	w.Header().Add("Server-Timing", fmt.Sprintf("encode;dur=%.2f, inventory;dur=%.2f", float64(time.Since(encodeStarted).Microseconds())/1000, float64(time.Since(started).Microseconds())/1000))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}

// interactiveDB 返回用于前台交互只读查询的 PG 连接池；未拆池时回退至 operations.db。
func (s *Server) interactiveDB() *sql.DB {
	if s == nil {
		return nil
	}
	if s.readDB != nil {
		return s.readDB
	}
	if s.operations != nil {
		return s.operations.db
	}
	return nil
}

func (s *Server) enrichDeviceInventory(ctx context.Context, page *store.DeviceInventoryListPage) {
	if page == nil || len(page.Items) == 0 {
		return
	}
	ids := make([]string, 0, len(page.Items))
	targets := make([]store.RouterEndpointLookup, 0, len(page.Items))
	for _, item := range page.Items {
		ids = append(ids, item.EndpointID)
		targets = append(targets, store.RouterEndpointLookup{
			EndpointID: item.EndpointID,
			MAC:        item.PrimaryMAC,
		})
	}
	// stream 模式下旧被动发现摘要表已停写为空，直接跳过无意义查库。
	if !discoveryStreamCurrentReadEnabled() {
		if db := s.interactiveDB(); db != nil {
			started := time.Now()
			if summaries, summaryErr := (discovery.Repository{DB: db}).Summaries(ctx, ids); summaryErr == nil {
				for index := range page.Items {
					page.Items[index].Discovery = summaries[page.Items[index].EndpointID]
				}
			}
			store.RecordDeviceInventoryTiming(ctx, "discovery", time.Since(started))
		}
	}
	if reader, ok := s.reader.(store.RouterObservationSummaryReader); ok {
		started := time.Now()
		if summaries, summaryErr := reader.RouterObservationSummaries(ctx, ids); summaryErr == nil {
			for index := range page.Items {
				if summary, found := summaries[page.Items[index].EndpointID]; found {
					page.Items[index].RouterObservation = &summary
				}
			}
		}
		store.RecordDeviceInventoryTiming(ctx, "router", time.Since(started))
	}
	if reader, ok := s.reader.(store.EndpointRouterEvidenceReader); ok {
		started := time.Now()
		if evidenceMap, evidenceErr := reader.EndpointRouterEvidence(ctx, targets); evidenceErr == nil {
			for index := range page.Items {
				if ev, found := evidenceMap[page.Items[index].EndpointID]; found {
					applyRouterProtocolEvidenceToListItem(&page.Items[index], ev)
				}
			}
		}
		store.RecordDeviceInventoryTiming(ctx, "router_evidence", time.Since(started))
	}
}

func (s *Server) handleDevice(w http.ResponseWriter, r *http.Request, rawDeviceID string) {
	deviceID, err := store.DecodePathIP(rawDeviceID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_device_id", err.Error())
		return
	}
	query, err := deviceQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_device_query", err.Error())
		return
	}
	if query.SensorID == "" {
		query.SensorID = s.sensorID
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	device, ok, err := s.reader.GetDevice(ctx, deviceID, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_device_failed", err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "device_not_found", "device candidate not found")
		return
	}
	writeJSON(w, http.StatusOK, device)
}

func (s *Server) handleDeviceSignals(w http.ResponseWriter, r *http.Request) {
	query, err := deviceQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_device_query", err.Error())
		return
	}
	if query.SensorID == "" {
		query.SensorID = s.sensorID
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	items, err := s.reader.ListDeviceSignals(ctx, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_device_signals_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleDeviceFingerprintConflicts(w http.ResponseWriter, r *http.Request) {
	query, err := deviceQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_device_query", err.Error())
		return
	}
	if query.SensorID == "" {
		query.SensorID = s.sensorID
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	items, err := s.reader.ListDeviceFingerprintConflicts(ctx, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_device_conflicts_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleActivityOverview(w http.ResponseWriter, r *http.Request) {
	sensorID := r.URL.Query().Get("sensor_id")
	if sensorID == "" {
		sensorID = s.sensorID
	}
	window := r.URL.Query().Get("window")
	if _, _, err := store.NormalizeActivityWindow(window); err != nil {
		writeError(w, http.StatusBadRequest, "bad_activity_window", err.Error())
		return
	}
	if asOf := r.URL.Query().Get("as_of"); asOf != "" {
		if _, err := time.Parse(time.RFC3339, asOf); err != nil {
			writeError(w, http.StatusBadRequest, "bad_activity_as_of", "as_of must be an RFC3339 timestamp")
			return
		}
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	overview, err := s.reader.GetActivityOverview(ctx, store.ActivityQuery{
		SensorID: sensorID,
		CampusID: r.URL.Query().Get("campus_id"),
		AsOf:     r.URL.Query().Get("as_of"),
		Window:   window,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_activity_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, overview)
}

func (s *Server) handleDPIOverview(w http.ResponseWriter, r *http.Request) {
	query, err := s.activityQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_dpi_query", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	overview, err := s.reader.GetDPIOverview(ctx, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_dpi_overview_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, overview)
}

func (s *Server) handleDPITrends(w http.ResponseWriter, r *http.Request) {
	query, err := s.activityQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_dpi_query", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	items, err := s.reader.ListDPITrends(ctx, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_dpi_trends_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"points": items})
}

func (s *Server) handleDPIProtocolFlows(w http.ResponseWriter, r *http.Request) {
	query, err := s.activityQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_dpi_query", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	items, err := s.reader.ListDPIProtocolFlows(ctx, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_dpi_protocol_flows_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleDPIFingerprintConflicts(w http.ResponseWriter, r *http.Request) {
	query, err := s.activityQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_dpi_query", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	items, err := s.reader.ListDPIFingerprintConflicts(ctx, query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_dpi_fingerprint_conflicts_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleDPIFlows(w http.ResponseWriter, r *http.Request) {
	query, err := eventQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_dpi_flow_query", err.Error())
		return
	}
	if query.SensorID == "" {
		query.SensorID = s.sensorID
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	page, err := s.reader.ListDPIFlows(ctx, query)
	if err != nil {
		writeQueryOrStorageError(w, "bad_dpi_flow_query", "read_dpi_flows_failed", err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleDPIFlow(w http.ResponseWriter, r *http.Request, rawFlowID string) {
	flowID, err := store.DecodePathIP(rawFlowID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_flow_id", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	detail, ok, err := s.reader.GetDPIFlow(ctx, flowID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_dpi_flow_failed", err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "dpi flow not found")
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleDPIIP(w http.ResponseWriter, r *http.Request, rest string) {
	if !strings.HasSuffix(rest, "/flows") {
		writeError(w, http.StatusNotFound, "not_found", "dpi ip endpoint not found")
		return
	}
	ip, err := pathIP(strings.TrimSuffix(rest, "/flows"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_ip", err.Error())
		return
	}
	query, err := eventQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_dpi_flow_query", err.Error())
		return
	}
	if query.SensorID == "" {
		query.SensorID = s.sensorID
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	page, err := s.reader.ListIPDPIFlows(ctx, ip, query)
	if err != nil {
		writeQueryOrStorageError(w, "bad_dpi_flow_query", "read_dpi_flows_failed", err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleIPEvents(w http.ResponseWriter, r *http.Request, ip string) {
	limit, err := boundedInt(r.URL.Query().Get("limit"), 50, 1, 200)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_limit", err.Error())
		return
	}
	events, err := s.reader.ListEventSamples(r.Context(), store.Query{SrcIP: ip, Limit: limit})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_events_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleShadowRuns(w http.ResponseWriter, r *http.Request) {
	limit, err := boundedInt(r.URL.Query().Get("limit"), 20, 1, 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_limit", err.Error())
		return
	}
	cursor, err := cursorOffset(r.URL.Query().Get("cursor"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_cursor", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	if paged, ok := s.reader.(interface {
		ListRunsPage(context.Context, store.Query) ([]store.Run, store.Page, error)
	}); ok {
		runs, page, err := paged.ListRunsPage(ctx, store.Query{Limit: limit, Cursor: cursor, Q: strings.TrimSpace(r.URL.Query().Get("q"))})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "read_shadow_runs_failed", err.Error())
			return
		}
		items := make([]ShadowRun, 0, len(runs))
		for _, run := range runs {
			items = append(items, toShadowRun(run))
		}
		writeJSON(w, http.StatusOK, map[string]any{"runs": items, "page": page})
		return
	}
	runs, err := s.reader.ListRuns(ctx, 10000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_shadow_runs_failed", err.Error())
		return
	}
	items := make([]ShadowRun, 0, len(runs))
	for _, run := range runs {
		item := toShadowRun(run)
		query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
		if query == "" || strings.Contains(strings.ToLower(item.RunID+" "+item.SensorID+" "+item.ZeekStatus), query) {
			items = append(items, item)
		}
	}
	items, page := paginate(items, cursor, limit)
	writeJSON(w, http.StatusOK, map[string]any{"runs": items, "page": page})
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("seek") == "1" {
		if reader, ok := s.reader.(auditSeekReader); ok {
			s.handleAuditLogsSeek(w, r, reader)
			return
		}
	}
	limit, err := boundedInt(r.URL.Query().Get("limit"), 20, 1, 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_limit", err.Error())
		return
	}
	cursor, err := cursorOffset(r.URL.Query().Get("cursor"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_cursor", err.Error())
		return
	}
	if paged, ok := s.reader.(interface {
		ListAuditLogsPage(context.Context, store.Query) ([]store.AuditLog, store.Page, error)
	}); ok {
		logs, page, err := paged.ListAuditLogsPage(r.Context(), store.Query{Limit: limit, Cursor: cursor, Q: strings.TrimSpace(r.URL.Query().Get("q"))})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "read_audit_logs_failed", err.Error())
			return
		}
		userLabels := s.auditUserDisplayMap(r.Context())
		items := make([]AuditLog, 0, len(logs))
		for _, log := range logs {
			items = append(items, resolveAuditLogUserLabels(AuditLog{AuditID: log.AuditID, Actor: log.Actor, Action: log.Action, Target: log.Target, Outcome: log.Outcome, CreatedAt: log.CreatedAt}, userLabels))
		}
		writeJSON(w, http.StatusOK, map[string]any{"logs": items, "page": page})
		return
	}
	logs, err := s.reader.ListAuditLogs(r.Context(), 10000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_audit_logs_failed", err.Error())
		return
	}
	userLabels := s.auditUserDisplayMap(r.Context())
	items := make([]AuditLog, 0, len(logs))
	for _, log := range logs {
		item := resolveAuditLogUserLabels(AuditLog{
			AuditID:   log.AuditID,
			Actor:     log.Actor,
			Action:    log.Action,
			Target:    log.Target,
			Outcome:   log.Outcome,
			CreatedAt: log.CreatedAt,
		}, userLabels)
		query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
		if query == "" || strings.Contains(strings.ToLower(item.Actor+" "+item.Action+" "+item.Target+" "+item.Outcome), query) {
			items = append(items, item)
		}
	}
	items, page := paginate(items, cursor, limit)
	writeJSON(w, http.StatusOK, map[string]any{"logs": items, "page": page})
}

func (s *Server) handleAuditLog(w http.ResponseWriter, r *http.Request, rawAuditID string) {
	if reader, ok := s.reader.(auditDetailReader); ok {
		s.handleAuditLogDirect(w, r, rawAuditID, reader)
		return
	}
	auditID, err := store.DecodePathIP(rawAuditID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_audit_id", err.Error())
		return
	}
	logs, err := s.reader.ListAuditLogs(r.Context(), 10000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_audit_logs_failed", err.Error())
		return
	}
	for _, item := range logs {
		if item.AuditID == auditID {
			writeJSON(w, http.StatusOK, AuditLog{AuditID: item.AuditID, Actor: item.Actor, Action: item.Action, Target: item.Target, Outcome: item.Outcome, CreatedAt: item.CreatedAt})
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "audit log not found")
}

func (s *Server) handleIngestStatus(w http.ResponseWriter, r *http.Request) {
	status, err := s.reader.IngestStatus(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_ingest_status_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleIngestDiagnostics(w http.ResponseWriter, r *http.Request) {
	limit, err := boundedInt(r.URL.Query().Get("limit"), 20, 1, 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_limit", err.Error())
		return
	}
	cursor, err := cursorOffset(r.URL.Query().Get("cursor"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_cursor", err.Error())
		return
	}
	if paged, ok := s.reader.(interface {
		ListIngestDiagnosticsPage(context.Context, store.Query, bool) ([]ingest.Diagnostic, store.Page, error)
	}); ok {
		items, page, err := paged.ListIngestDiagnosticsPage(r.Context(), store.Query{Limit: limit, Cursor: cursor, Q: strings.TrimSpace(r.URL.Query().Get("q"))}, false)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "read_ingest_diagnostics_failed", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"diagnostics": items, "page": page})
		return
	}
	items, err := s.reader.ListIngestDiagnostics(r.Context(), store.Query{Limit: 10000})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_ingest_diagnostics_failed", err.Error())
		return
	}
	items = filterDiagnostics(items, r.URL.Query().Get("q"))
	items, page := paginate(items, cursor, limit)
	writeJSON(w, http.StatusOK, map[string]any{"diagnostics": items, "page": page})
}

func (s *Server) handleIngestDiagnostic(w http.ResponseWriter, r *http.Request, rawDiagnosticID string) {
	diagnosticID, err := store.DecodePathIP(rawDiagnosticID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_diagnostic_id", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	if direct, ok := s.reader.(store.IngestDiagnosticGetter); ok {
		item, found, err := direct.GetIngestDiagnostic(ctx, diagnosticID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "read_ingest_diagnostics_failed", err.Error())
			return
		}
		if !found {
			writeError(w, http.StatusNotFound, "not_found", "ingest diagnostic not found")
			return
		}
		writeJSON(w, http.StatusOK, item)
		return
	}
	items, err := s.reader.ListIngestDiagnostics(ctx, store.Query{Limit: 10000})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_ingest_diagnostics_failed", err.Error())
		return
	}
	for _, item := range items {
		if item.DiagnosticID == diagnosticID {
			writeJSON(w, http.StatusOK, item)
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "ingest diagnostic not found")
}

func (s *Server) handleIngestEventTypes(w http.ResponseWriter, r *http.Request) {
	items, err := s.reader.ListIngestEventTypes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_ingest_event_types_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"event_types": items})
}

func (s *Server) handleIngestErrors(w http.ResponseWriter, r *http.Request) {
	limit, err := boundedInt(r.URL.Query().Get("limit"), 20, 1, 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_limit", err.Error())
		return
	}
	cursor, err := cursorOffset(r.URL.Query().Get("cursor"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_cursor", err.Error())
		return
	}
	if paged, ok := s.reader.(interface {
		ListIngestDiagnosticsPage(context.Context, store.Query, bool) ([]ingest.Diagnostic, store.Page, error)
	}); ok {
		items, page, err := paged.ListIngestDiagnosticsPage(r.Context(), store.Query{Limit: limit, Cursor: cursor, Q: strings.TrimSpace(r.URL.Query().Get("q"))}, true)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "read_ingest_errors_failed", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"diagnostics": items, "page": page})
		return
	}
	items, err := s.reader.ListIngestErrors(r.Context(), 10000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_ingest_errors_failed", err.Error())
		return
	}
	items = filterDiagnostics(items, r.URL.Query().Get("q"))
	items, page := paginate(items, cursor, limit)
	writeJSON(w, http.StatusOK, map[string]any{"diagnostics": items, "page": page})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	query, err := eventQuery(r.URL.Query())
	if err != nil {
		writeEventQueryError(w, err)
		return
	}
	page, err := s.reader.ListEvents(r.Context(), query)
	if err != nil {
		writeEventQueryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, EventListResponse{
		Events: page.Items,
		Page:   page.Page,
	})
}

func (s *Server) handleEventCount(w http.ResponseWriter, r *http.Request, dpi bool) {
	query, err := eventQuery(r.URL.Query())
	if err != nil {
		writeEventQueryError(w, err)
		return
	}
	if dpi && query.SensorID == "" {
		query.SensorID = s.sensorID
	}
	counter, ok := s.reader.(interface {
		CountEvents(context.Context, store.Query) (int, error)
	})
	if !ok {
		writeError(w, http.StatusNotImplemented, "event_count_unavailable", "event count is unavailable")
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	queriedAt := time.Now().UTC().Format(time.RFC3339Nano)
	total, err := counter.CountEvents(ctx, query)
	if err != nil {
		writeQueryOrStorageError(w, "bad_event_count_query", "event_count_failed", err)
		return
	}
	writeJSON(w, http.StatusOK, EventCountResponse{Total: total, QueriedAt: queriedAt})
}

// Stream log listing is intentionally separate from the legacy offset page.
// Its time and scope bound are part of the API contract; details use the exact
// verified body locator returned by the narrow ClickHouse index.
func (s *Server) handleStreamEventIndex(w http.ResponseWriter, r *http.Request) {
	reader, ok := s.reader.(store.StreamEventIndexReader)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "stream_index_unavailable", "stream event index is unavailable")
		return
	}
	values := r.URL.Query()
	from, fromErr := time.Parse(time.RFC3339Nano, values.Get("from"))
	to, toErr := time.Parse(time.RFC3339Nano, values.Get("to"))
	limit, limitErr := boundedInt(values.Get("limit"), 50, 1, 100)
	if fromErr != nil || toErr != nil || limitErr != nil {
		writeError(w, http.StatusBadRequest, "bad_stream_query", "valid from, to and limit are required")
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	page, err := reader.ListStreamEventIndex(ctx, store.StreamEventIndexQuery{
		ScopeID: values.Get("scope_id"), Protocol: values.Get("protocol"), From: from, To: to,
		Limit: limit, Cursor: values.Get("cursor"),
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidStreamEventIndexQuery) {
			writeError(w, http.StatusBadRequest, "bad_stream_query", err.Error())
		} else {
			writeError(w, http.StatusServiceUnavailable, "stream_index_error", "stream event index is temporarily unavailable")
		}
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleStreamEventBody(w http.ResponseWriter, r *http.Request) {
	reader, ok := s.reader.(store.StreamEventIndexReader)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "stream_index_unavailable", "stream event index is unavailable")
		return
	}
	ref, err := store.ParseStreamBodyRef(r.URL.Query().Get("ref"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_stream_ref", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	event, found, err := reader.GetStreamEventByRef(ctx, ref)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "stream_body_error", err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "not_found", "stream event body not found")
		return
	}
	writeJSON(w, http.StatusOK, event)
}

func (s *Server) handleEvent(w http.ResponseWriter, r *http.Request, rawEventID string) {
	eventID, err := store.DecodePathIP(rawEventID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_event_id", err.Error())
		return
	}
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	event, ok, err := s.reader.GetEvent(ctx, eventID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_event_failed", err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "event not found")
		return
	}
	if event.Type == "proxy_transaction" {
		result := proxyprotocol.Evaluate(event, s.proxyConfig)
		if reader, ok := s.reader.(store.PolicyIdentityReader); ok {
			sessions, err := s.policySessions(ctx, reader, time.Now().UTC())
			if err != nil {
				writeError(w, 503, "identity_unavailable", err.Error())
				return
			}
			result = proxyprotocol.Attribute(result, sessions)
		}
		writeJSON(w, http.StatusOK, struct {
			normalized.Event
			ProxyProtocol proxyprotocol.Result `json:"proxy_protocol"`
		}{event, result})
		return
	}
	writeJSON(w, http.StatusOK, event)
}

func (s *Server) activityQuery(values url.Values) (store.ActivityQuery, error) {
	sensorID := values.Get("sensor_id")
	if sensorID == "" {
		sensorID = s.sensorID
	}
	window := values.Get("window")
	if _, _, err := store.NormalizeActivityWindow(window); err != nil {
		return store.ActivityQuery{}, err
	}
	limit, err := boundedInt(values.Get("limit"), defaultDPIQueryLimit, 1, maxDPIQueryLimit)
	if err != nil {
		return store.ActivityQuery{}, err
	}
	if asOf := values.Get("as_of"); asOf != "" {
		if _, err := time.Parse(time.RFC3339, asOf); err != nil {
			return store.ActivityQuery{}, fmt.Errorf("as_of must be an RFC3339 timestamp")
		}
	}
	return store.ActivityQuery{SensorID: sensorID, CampusID: values.Get("campus_id"), AsOf: values.Get("as_of"), Window: window, Limit: limit}, nil
}

func (s *Server) deviceActivityQuery(values url.Values) (store.ActivityQuery, error) {
	sensorID := values.Get("sensor_id")
	if sensorID == "" {
		sensorID = s.sensorID
	}
	window := values.Get("window")
	if window == "" {
		window = "1h"
	}
	if _, _, err := store.NormalizeActivityWindow(window); err != nil {
		return store.ActivityQuery{}, err
	}
	return store.ActivityQuery{SensorID: sensorID, Window: window, Limit: defaultDPIQueryLimit}, nil
}

func deviceQuery(values url.Values) (store.Query, error) {
	limit, err := boundedInt(values.Get("limit"), 20, 1, 50)
	if err != nil {
		return store.Query{}, fmt.Errorf("bad limit: %w", err)
	}
	cursor, err := cursorOffset(values.Get("cursor"))
	if err != nil {
		return store.Query{}, fmt.Errorf("bad cursor: %w", err)
	}
	window := values.Get("window")
	if window == "" {
		window = "1h"
	}
	if _, _, err := store.NormalizeActivityWindow(window); err != nil {
		return store.Query{}, fmt.Errorf("bad window: %w", err)
	}
	return store.Query{
		Q:           values.Get("q"),
		SensorID:    values.Get("sensor_id"),
		CampusID:    values.Get("campus_id"),
		Department:  values.Get("department"),
		PersonType:  values.Get("person_type"),
		SSID:        values.Get("ssid"),
		VLAN:        values.Get("vlan"),
		AP:          values.Get("ap"),
		NASIP:       values.Get("nas_ip"),
		Ecosystem:   values.Get("ecosystem"),
		Brand:       strings.TrimSpace(values.Get("brand")),
		OSFamily:    strings.TrimSpace(values.Get("os_family")),
		Window:      window,
		SrcIP:       values.Get("ip"),
		Limit:       limit,
		Cursor:      cursor,
		IncludeWeak: values.Get("include_weak") == "true" || values.Get("include_weak") == "1",
	}, nil
}

func identityQuery(values url.Values) (store.Query, error) {
	limit, err := boundedInt(values.Get("limit"), 200, 1, 1000)
	if err != nil {
		return store.Query{}, fmt.Errorf("bad limit: %w", err)
	}
	window := values.Get("window")
	if window != "" {
		if _, _, err := store.NormalizeActivityWindow(window); err != nil {
			return store.Query{}, fmt.Errorf("bad window: %w", err)
		}
	}
	return store.Query{
		SensorID: values.Get("sensor_id"),
		From:     values.Get("from"),
		To:       values.Get("to"),
		Window:   window,
		Limit:    limit,
	}, nil
}

func (s *Server) enrichRiskDevices(ctx context.Context, items []risk.Snapshot) {
	if len(items) == 0 {
		return
	}
	page, err := s.reader.ListDeviceInventories(ctx, store.Query{SensorID: s.sensorID, Window: "1h", Limit: -1, IncludeWeak: true})
	if err == nil {
		byIP := make(map[string]store.IPDeviceInventory, len(page.Items))
		for _, inventory := range page.Items {
			byIP[inventory.IP] = inventory
		}
		for index := range items {
			if inventory, ok := byIP[items[index].IP]; ok {
				applyRiskDeviceInventory(&items[index], inventory)
			}
		}
		return
	}
	for index := range items {
		s.enrichRiskDevice(ctx, &items[index])
	}
}

func (s *Server) enrichRiskDevice(ctx context.Context, snapshot *risk.Snapshot) {
	if snapshot == nil || snapshot.IP == "" {
		return
	}
	inventory, err := s.reader.GetIPDeviceInventory(ctx, snapshot.IP, store.ActivityQuery{SensorID: s.sensorID, Window: "1h", Limit: defaultDPIQueryLimit})
	if err != nil {
		return
	}
	applyRiskDeviceInventory(snapshot, inventory)
}

func applyRiskDeviceInventory(snapshot *risk.Snapshot, inventory store.IPDeviceInventory) {
	snapshot.SuspectedDeviceCount = inventory.SuspectedDeviceCount
	snapshot.DeviceSummary = inventory.Summary
	snapshot.DeviceConfidence = inventory.Confidence
}

func eventQuery(values url.Values) (store.Query, error) {
	limit, err := boundedInt(values.Get("limit"), 20, 1, 50)
	if err != nil {
		return store.Query{}, fmt.Errorf("bad limit: %w", err)
	}
	port, err := optionalBoundedInt(values.Get("port"), 1, 65535)
	if err != nil {
		return store.Query{}, fmt.Errorf("bad port: %w", err)
	}
	return store.Query{
		Q:           values.Get("q"),
		Level:       values.Get("type"),
		SensorID:    values.Get("sensor_id"),
		CampusID:    values.Get("campus_id"),
		Department:  values.Get("department"),
		PersonType:  values.Get("person_type"),
		SSID:        values.Get("ssid"),
		VLAN:        values.Get("vlan"),
		AP:          values.Get("ap"),
		NASIP:       values.Get("nas_ip"),
		From:        values.Get("from"),
		To:          values.Get("to"),
		Window:      values.Get("window"),
		SrcIP:       values.Get("src_ip"),
		DstIP:       values.Get("dst_ip"),
		Domain:      values.Get("domain"),
		UserAgent:   values.Get("user_agent"),
		Fingerprint: values.Get("fingerprint"),
		Port:        port,
		Proto:       values.Get("proto"),
		AppProtocol: values.Get("app_protocol"),
		Limit:       limit,
		EventCursor: values.Get("cursor"),
	}, nil
}

func contextWithRequestTimeout(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, 10*time.Second)
}

func toShadowRun(run store.Run) ShadowRun {
	return ShadowRun{
		RunID:          run.RunID,
		StartedAt:      run.StartedAt,
		FinishedAt:     run.FinishedAt,
		SensorID:       run.SensorID,
		PreviousOffset: run.PreviousOffset,
		NewOffset:      run.NewOffset,
		Truncated:      run.Truncated,
		Normalized:     normalizedCounts{Read: run.Normalized.Read, Emitted: run.Normalized.Emitted, Skipped: run.Normalized.Skipped, Malformed: run.Normalized.Malformed, ByType: run.Normalized.ByType},
		ZeekNormalized: optionalNormalizedCounts(run.ZeekNormalized),
		ZeekStatus:     run.ZeekStatus,
		ZeekReason:     run.ZeekReason,
		ZeekPrevOffset: run.ZeekPrevOffset,
		ZeekNewOffset:  run.ZeekNewOffset,
		ZeekTruncated:  run.ZeekTruncated,
		EvidenceCount:  run.EvidenceCount,
		RiskCount:      run.RiskCount,
		RiskListCount:  run.RiskListCount,
	}
}

type normalizedCounts struct {
	Read      int            `json:"read"`
	Emitted   int            `json:"emitted"`
	Skipped   int            `json:"skipped"`
	Malformed int            `json:"malformed"`
	ByType    map[string]int `json:"by_type,omitempty"`
}

func optionalNormalizedCounts(counts store.NormalizedCounts) any {
	if counts.Read == 0 && counts.Emitted == 0 && counts.Skipped == 0 && counts.Malformed == 0 && len(counts.ByType) == 0 {
		return nil
	}
	return normalizedCounts{Read: counts.Read, Emitted: counts.Emitted, Skipped: counts.Skipped, Malformed: counts.Malformed, ByType: counts.ByType}
}

func toEvidenceTypeStats(items []ingest.EventTypeCount) []EvidenceTypeStat {
	result := make([]EvidenceTypeStat, 0, len(items))
	for _, item := range items {
		result = append(result, EvidenceTypeStat{Type: item.Type, Count: item.Count})
	}
	return result
}

func boundedInt(raw string, defaultValue, minValue, maxValue int) (int, error) {
	if raw == "" {
		return defaultValue, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("must be an integer")
	}
	if value < minValue || value > maxValue {
		return 0, fmt.Errorf("must be between %d and %d", minValue, maxValue)
	}
	return value, nil
}

func optionalBoundedInt(raw string, minValue, maxValue int) (int, error) {
	if raw == "" {
		return 0, nil
	}
	return boundedInt(raw, 0, minValue, maxValue)
}

func cursorOffset(raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, fmt.Errorf("cursor must be a non-negative integer offset")
	}
	return value, nil
}

func paginate[T any](items []T, cursor, limit int) ([]T, store.Page) {
	total := len(items)
	if cursor > total {
		cursor = total
	}
	end := cursor + limit
	if end > total {
		end = total
	}
	var next *string
	if end < total {
		value := strconv.Itoa(end)
		next = &value
	}
	return items[cursor:end], store.Page{Limit: limit, NextCursor: next, Total: total}
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func filterDiagnostics(items []ingest.Diagnostic, rawQuery string) []ingest.Diagnostic {
	query := strings.ToLower(strings.TrimSpace(rawQuery))
	if query == "" {
		return items
	}
	filtered := make([]ingest.Diagnostic, 0, len(items))
	for _, item := range items {
		value := strings.Join([]string{item.DiagnosticID, item.SensorID, item.Collector.Kind, item.Stage, item.Type, item.Severity, item.Summary}, " ")
		if strings.Contains(strings.ToLower(value), query) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func pathIP(raw string) (string, error) {
	return store.DecodePathIP(raw)
}

func corsOriginAllowed(origin string) bool {
	if configuredCORSOriginAllowed(origin) {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return false
	}
	switch parsed.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return parsed.Scheme == "http" || parsed.Scheme == "https"
	default:
		return false
	}
}

func configuredCORSOriginAllowed(origin string) bool {
	for _, item := range strings.Split(os.Getenv("PROXY_SENTINEL_CORS_ORIGINS"), ",") {
		item = strings.TrimSpace(item)
		if item == "" || item == "*" {
			// Never reflect arbitrary origins when Access-Control-Allow-Credentials is true.
			continue
		}
		if strings.TrimRight(item, "/") == origin {
			return true
		}
	}
	return false
}

func addVary(header http.Header, value string) {
	existing := header.Values("Vary")
	for _, line := range existing {
		for _, item := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(item), value) {
				return
			}
		}
	}
	header.Add("Vary", value)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("content-type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
}

func writeError(w http.ResponseWriter, status int, code string, message string) {
	if status >= http.StatusInternalServerError && (containsInternalStorageDetail(message) || containsInternalServerDetail(message)) {
		log.Printf("control-plane %d %s: %s", status, code, message)
		message = "internal storage or service error"
	} else if status >= http.StatusBadRequest && status < http.StatusInternalServerError && containsInternalStorageDetail(message) {
		log.Printf("control-plane %d %s: %s", status, code, message)
		message = "internal storage or service error"
	}
	writeJSON(w, status, ErrorResponse{Code: code, Message: message})
}

func writeQueryOrStorageError(w http.ResponseWriter, badCode, storageCode string, err error) {
	if err == nil {
		return
	}
	lower := strings.ToLower(err.Error())
	for _, clientHint := range []string{"unknown level", "invalid ", "bad ", "must be ", "unsupported "} {
		if strings.Contains(lower, clientHint) && !containsInternalStorageDetail(err.Error()) {
			writeError(w, http.StatusBadRequest, badCode, err.Error())
			return
		}
	}
	writeError(w, http.StatusServiceUnavailable, storageCode, err.Error())
}

func containsInternalStorageDetail(message string) bool {
	lower := strings.ToLower(message)
	for _, token := range []string{"sqlstate", "pq:", "pgx:", "relation \"", "column \"", "syntax error at or near", "insert into ", "clickhouse", "db::exception", "dial tcp ", "connection refused", "context deadline exceeded"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func containsInternalServerDetail(message string) bool {
	lower := strings.ToLower(message)
	for _, token := range []string{"no such file or directory", "permission denied", "read tcp ", "write tcp ", "driver: bad connection", "too many connections", "x509:", "tls:", "select ", "update ", "delete from "} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func writeEventQueryError(w http.ResponseWriter, err error) {
	message := err.Error()
	switch {
	case strings.HasPrefix(message, "bad limit:"):
		writeError(w, http.StatusBadRequest, "bad_limit", strings.TrimSpace(strings.TrimPrefix(message, "bad limit:")))
	case strings.HasPrefix(message, "bad cursor:"):
		writeError(w, http.StatusBadRequest, "bad_cursor", strings.TrimSpace(strings.TrimPrefix(message, "bad cursor:")))
	case strings.Contains(message, "event cursor"):
		writeError(w, http.StatusBadRequest, "bad_cursor", message)
	case strings.HasPrefix(message, "bad port:"):
		writeError(w, http.StatusBadRequest, "bad_port", strings.TrimSpace(strings.TrimPrefix(message, "bad port:")))
	default:
		writeError(w, http.StatusBadRequest, "bad_event_query", message)
	}
}
