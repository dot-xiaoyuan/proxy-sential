package store

import (
	"context"

	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/ingest"
	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/risk"
)

// Domain-scoped reader interfaces decomposed from the historical monolithic Reader.
// Callers and services should depend on the narrowest domain interface they require;
// Reader composes all six so existing implementations remain 100% compatible.

type RiskStoreReader interface {
	Overview(ctx context.Context) (Overview, error)
	ListRisks(ctx context.Context, query Query) (RiskPage, error)
	GetIPRisk(ctx context.Context, ip string) (risk.Snapshot, error)
	GetIPEvidence(ctx context.Context, ip string, limit int) ([]evidence.Evidence, error)
	GetProxyReviews(ctx context.Context, query ActivityQuery) (ProxyReviewResponse, error)
}

type IdentityStoreReader interface {
	GetAccountIdentity(ctx context.Context, accountID string, query Query) (AccountIdentityProfile, bool, error)
	GetEndpointIdentity(ctx context.Context, endpointID string, query Query) (EndpointIdentityProfile, bool, error)
	UpdateEndpointRegistration(ctx context.Context, update EndpointRegistrationUpdate) (EndpointEntity, error)
}

type DeviceStoreReader interface {
	ListEndpointDevices(ctx context.Context, query Query) (EndpointDevicePage, error)
	GetIPDeviceInventory(ctx context.Context, ip string, query ActivityQuery) (IPDeviceInventory, error)
	ListDeviceInventories(ctx context.Context, query Query) (DevicePage, error)
	GetDevice(ctx context.Context, deviceID string, query Query) (ObservedDevice, bool, error)
	ListDeviceSignals(ctx context.Context, query Query) ([]DeviceSignal, error)
	ListDeviceFingerprintConflicts(ctx context.Context, query Query) ([]DeviceConflict, error)
}

type TelemetryStoreReader interface {
	GetIPActivity(ctx context.Context, ip string, limit int) (ActivityProfile, error)
	GetActivityOverview(ctx context.Context, query ActivityQuery) (ActivityOverview, error)
	GetDPIOverview(ctx context.Context, query ActivityQuery) (DPIOverview, error)
	ListDPITrends(ctx context.Context, query ActivityQuery) ([]DPITrendPoint, error)
	ListDPIProtocolFlows(ctx context.Context, query ActivityQuery) ([]DPIProtocolFlow, error)
	ListDPIFingerprintConflicts(ctx context.Context, query ActivityQuery) ([]DPIFingerprintConflict, error)
	ListDPIFlows(ctx context.Context, query Query) (DPIFlowPage, error)
	GetDPIFlow(ctx context.Context, flowID string) (DPIFlowDetail, bool, error)
	ListIPDPIFlows(ctx context.Context, ip string, query Query) (DPIFlowPage, error)
	ListEvents(ctx context.Context, query Query) (EventPage, error)
	ListEventSamples(ctx context.Context, query Query) ([]normalized.Event, error)
	GetEvent(ctx context.Context, eventID string) (normalized.Event, bool, error)
}

type IngestStoreReader interface {
	ListRuns(ctx context.Context, limit int) ([]Run, error)
	IngestStatus(ctx context.Context) (ingest.Status, error)
	ListIngestDiagnostics(ctx context.Context, query Query) ([]ingest.Diagnostic, error)
	ListIngestEventTypes(ctx context.Context) ([]ingest.EventTypeCount, error)
	ListIngestErrors(ctx context.Context, limit int) ([]ingest.Diagnostic, error)
}

type GovernanceStoreReader interface {
	ListAuditLogs(ctx context.Context, limit int) ([]AuditLog, error)
	CreateLabel(ctx context.Context, label Label) (Label, error)
}

// Compile-time checks guaranteeing *DBStore satisfies every domain sub-interface.
var (
	_ RiskStoreReader       = (*DBStore)(nil)
	_ IdentityStoreReader   = (*DBStore)(nil)
	_ DeviceStoreReader     = (*DBStore)(nil)
	_ TelemetryStoreReader  = (*DBStore)(nil)
	_ IngestStoreReader     = (*DBStore)(nil)
	_ GovernanceStoreReader = (*DBStore)(nil)
)
