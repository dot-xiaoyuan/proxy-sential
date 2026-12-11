package store

import (
	"context"
	"database/sql"
	"time"

	"proxy-sentinel/internal/ingest"
	"proxy-sentinel/internal/sharedaccess"
)

// Explicit narrow capability interfaces implemented by DBStore so controlplane
// and workers avoid brittle ad-hoc anonymous interface{...} runtime assertions.

type PostgresDBProvider interface {
	PostgresDB() *sql.DB
}

// PostgresBackgroundDBProvider 暴露控制面专用的后台/写入隔离连接池，
// 与交互读/鉴权连接池彻底隔离，防止后台任务积压饿死前台接口。
type PostgresBackgroundDBProvider interface {
	PostgresBackgroundDB() *sql.DB
}

type IngestDiagnosticGetter interface {
	GetIngestDiagnostic(ctx context.Context, diagnosticID string) (ingest.Diagnostic, bool, error)
}

type ReadModelStatusReader interface {
	ReadModelStatus(ctx context.Context) (map[string]any, error)
}

type ApplicationReadModelRunner interface {
	RunApplicationReadModels(ctx context.Context)
}

// EndpointRecognitionCatalogWarmer 用于在控制面启动及后台周期内预热终端识别目录汇总快照。
type EndpointRecognitionCatalogWarmer interface {
	WarmEndpointRecognitionCatalog(ctx context.Context) error
}

// EndpointRecognitionSummaryWindowWarmer 用于按指定活跃时间窗口预热终端识别汇总快照。
type EndpointRecognitionSummaryWindowWarmer interface {
	WarmEndpointRecognitionSummaryWindow(ctx context.Context, window string) error
}

type DomainRecognitionStarter interface {
	StartDomainRecognition()
}

type SharedObservationEnabler interface {
	EnableSharedObservation()
}

type SharedBehaviorOptionsSetter interface {
	SetSharedBehaviorOptions(skipCaptureVerification bool, minDeviceBound int)
}

type StorageHealthChecker interface {
	Health(ctx context.Context) error
}

type StatisticsReadModelHealthChecker interface {
	StatisticsReadModelHealth(ctx context.Context) error
}

type ApplicationReadModelHealthChecker interface {
	ApplicationReadModelHealth(ctx context.Context) error
}

type StatisticsReadModelPreparer interface {
	PrepareStatisticsReadModel(ctx context.Context) error
}

type SharedGatewayResolver interface {
	ResolveSharedGateway(ctx context.Context, cfg sharedaccess.Config, now time.Time) (bool, error)
}

type SharedObservationArchiver interface {
	ArchiveSharedObservation(ctx context.Context) (bool, error)
}

// Compile-time assertions that *DBStore satisfies every exported capability.
var (
	_ PostgresDBProvider                = (*DBStore)(nil)
	_ PostgresBackgroundDBProvider      = (*DBStore)(nil)
	_ IngestDiagnosticGetter            = (*DBStore)(nil)
	_ ReadModelStatusReader             = (*DBStore)(nil)
	_ ApplicationReadModelRunner        = (*DBStore)(nil)
	_ DomainRecognitionStarter          = (*DBStore)(nil)
	_ SharedObservationEnabler          = (*DBStore)(nil)
	_ SharedBehaviorOptionsSetter       = (*DBStore)(nil)
	_ StorageHealthChecker              = (*DBStore)(nil)
	_ StatisticsReadModelHealthChecker  = (*DBStore)(nil)
	_ ApplicationReadModelHealthChecker = (*DBStore)(nil)
	_ StatisticsReadModelPreparer       = (*DBStore)(nil)
)
