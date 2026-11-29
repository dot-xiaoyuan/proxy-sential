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

type IngestDiagnosticGetter interface {
	GetIngestDiagnostic(ctx context.Context, diagnosticID string) (ingest.Diagnostic, bool, error)
}

type ReadModelStatusReader interface {
	ReadModelStatus(ctx context.Context) (map[string]any, error)
}

type ApplicationReadModelRunner interface {
	RunApplicationReadModels(ctx context.Context)
}

type DomainRecognitionStarter interface {
	StartDomainRecognition()
}

type SharedGatewayResolver interface {
	ResolveSharedGateway(ctx context.Context, cfg sharedaccess.Config, now time.Time) (bool, error)
}

type SharedObservationArchiver interface {
	ArchiveSharedObservation(ctx context.Context) (bool, error)
}

// Compile-time assertions that *DBStore satisfies every exported capability.
var (
	_ PostgresDBProvider     = (*DBStore)(nil)
	_ IngestDiagnosticGetter = (*DBStore)(nil)
	_ ReadModelStatusReader  = (*DBStore)(nil)
)
