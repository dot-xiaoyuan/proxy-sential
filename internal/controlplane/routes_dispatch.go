package controlplane

import (
	"net/http"
	"strings"
	"time"

	"proxy-sentinel/internal/store"
)

// dispatchGovernanceAPI handles shared-access assessment/reviews, policies,
// cases, enforcement actions, violation read/MCP, notifications, reports, and exports.
func (s *Server) dispatchGovernanceAPI(w http.ResponseWriter, r *http.Request, path string) bool {
	switch {
	case func() bool { _, _, _, ok := srun4KPath(path); return ok }():
		s.handleSRun4K(w, r, path)
	case r.Method == http.MethodGet && (path == "/shared-access/devices" || strings.HasPrefix(path, "/shared-access/devices/")):
		s.handleSharedDeviceProfiles(w, r, path)
	case r.Method == http.MethodGet && path == "/shared-access/observations/summary":
		s.handleSharedBehaviorReport(w, r)
	case r.Method == http.MethodGet && (path == "/shared-access/observations" || strings.HasPrefix(path, "/shared-access/observations/")):
		s.handleSharedBehavior(w, r, path)
	case path == "/shared-access/scoring-config" || path == "/shared-access/scoring-config/reset":
		s.handleSharedScoringConfig(w, r, path)
	case path == "/shared-access/reviews" || strings.HasPrefix(path, "/shared-access/reviews/"):
		s.handleSharedReviews(w, r, path)
	case r.Method == http.MethodGet && path == "/shared-access/status":
		s.handleSharedAccessStatus(w, r)
	case path == "/whitelist" || strings.HasPrefix(path, "/whitelist/"):
		s.handleWhitelist(w, r, path)
	case path == "/blacklist" || strings.HasPrefix(path, "/blacklist/"):
		s.handleBlacklist(w, r, path)
	case path == "/destination-targets" || strings.HasPrefix(path, "/destination-targets/"):
		s.handleDestinationTargets(w, r, path)
	case path == "/behavior-reports" || strings.HasPrefix(path, "/behavior-reports/"):
		s.handleBehaviorReports(w, r, path)
	case path == "/notifications" || strings.HasPrefix(path, "/notifications/"):
		s.handleNotifications(w, r, path)
	case strings.HasPrefix(path, "/campus-exceptions"):
		s.handleCampusExceptions(w, r)
	case strings.HasPrefix(path, "/policy-imports"):
		s.handlePolicyImports(w, r, path)
	case r.Method == http.MethodGet && path == "/policy-decisions/metadata":
		s.queryPolicyDecisionMetadata(w, r)
	case r.Method == http.MethodGet && path == "/policy-decisions/shared-trend":
		s.handleSharedDecisionTrend(w, r)
	case r.Method == http.MethodGet && path == "/policy-decisions/position":
		s.queryPolicyDecisionPosition(w, r)
	case r.Method == http.MethodGet && path == "/policy-decisions":
		s.handlePolicyDecisionRecords(w, r)
	case strings.HasPrefix(path, "/policies") || strings.HasPrefix(path, "/policy-executions") || (strings.HasPrefix(path, "/accounts/") && strings.HasSuffix(path, "/quota")):
		s.handlePolicies(w, r, path)
	case strings.HasPrefix(path, "/cases"):
		s.handleCases(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/violation-cases/") && strings.HasSuffix(path, "/release-preview"):
		s.handleViolationReleasePreview(w, r, path)
	case strings.HasPrefix(path, "/violation-"):
		s.handleViolationRead(w, r, path)
	case path == "/mcp":
		s.handleViolationMCP(w, r)
	case strings.HasPrefix(path, "/actions"):
		s.handleActions(w, r)
	case strings.HasPrefix(path, "/exports"):
		s.handleExports(w, r)
	case r.Method == http.MethodPost && path == "/labels":
		s.handleCreateLabel(w, r)
	default:
		return false
	}
	return true
}

// dispatchAssetsAndDiscoveryAPI handles accounts, endpoints, passive discovery,
// router observations, device inventory, and fingerprint/application libraries.
func (s *Server) dispatchAssetsAndDiscoveryAPI(w http.ResponseWriter, r *http.Request, path string) bool {
	switch {
	case strings.HasPrefix(path, "/application-library") || strings.HasPrefix(path, "/application-activity"):
		s.handleApplications(w, r, path)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/accounts/"):
		s.handleAccount(w, r, strings.TrimPrefix(path, "/accounts/"))
	case r.Method == http.MethodGet && path == "/endpoints/registrations/position":
		s.handleEndpointRegistrationCatalogMode(w, r, false, true)
	case r.Method == http.MethodGet && (path == "/endpoints/registrations" || path == "/endpoints/registrations/metadata"):
		s.handleEndpointRegistrationCatalog(w, r, path == "/endpoints/registrations/metadata")
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/endpoints/"):
		s.handleEndpoint(w, r, strings.TrimPrefix(path, "/endpoints/"))
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/endpoints/"):
		s.handleEndpointRegistration(w, r, strings.TrimPrefix(path, "/endpoints/"))
	case strings.HasPrefix(path, "/discovery/"):
		s.handleDiscovery(w, r, path)
	case r.Method == http.MethodGet && path == "/router-observations/summary":
		s.handleRouterObservationReport(w, r)
	case r.Method == http.MethodGet && (path == "/router-observations" || strings.HasPrefix(path, "/router-observations/")):
		s.handleRouterObservations(w, r, path)
	case r.Method == http.MethodGet && path == "/devices":
		s.handleDevices(w, r)
	case r.Method == http.MethodGet && path == "/online-ips":
		s.handleOnlineIPs(w, r)
	case r.Method == http.MethodGet && path == "/online-accounts":
		s.handleOnlineAccounts(w, r)
	case r.Method == http.MethodGet && path == "/device-inventory":
		s.handleDeviceInventory(w, r)
	case r.Method == http.MethodGet && path == "/device-inventory/position":
		s.handleDeviceInventoryMode(w, r, false, true)
	case r.Method == http.MethodGet && path == "/device-inventory/metadata":
		s.handleDeviceInventoryRequest(w, r, true)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/device-inventory/"):
		s.handleInventoryDetail(w, r, strings.TrimPrefix(path, "/device-inventory/"))
	case r.Method == http.MethodGet && path == "/device-recognition/summary":
		s.handleDeviceRecognitionSummary(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/devices/"):
		s.handleDevice(w, r, strings.TrimPrefix(path, "/devices/"))
	case r.Method == http.MethodGet && path == "/device-signals":
		s.handleDeviceSignals(w, r)
	case r.Method == http.MethodGet && path == "/device-fingerprint-conflicts":
		s.handleDeviceFingerprintConflicts(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/device-fingerprint-library/"):
		s.handleFingerprintCatalog(w, r, path)
	case r.Method == http.MethodGet && path == "/device-fingerprint-library":
		status := s.fingerprints.Status()
		if reader, ok := s.reader.(store.DomainRecognitionStatusReader); ok {
			if domain, err := reader.DomainRecognitionStatus(r.Context()); err == nil {
				status.ActiveDomainVersion = domain.ActiveVersion
				status.PendingDomainVersion = domain.PendingVersion
				status.DomainProcessingError = domain.LastError
			} else {
				status.DomainProcessingError = err.Error()
			}
		}
		writeJSON(w, http.StatusOK, status)
	case r.Method == http.MethodPost && path == "/device-fingerprint-library/update":
		s.handleFingerprintLibraryUpdate(w, r)
	case r.Method == http.MethodPost && path == "/device-fingerprint-library/import":
		s.handleFingerprintLibraryImport(w, r)
	case r.Method == http.MethodPost && path == "/device-fingerprint-library/validate":
		s.handleFingerprintLibraryValidate(w, r)
	default:
		return false
	}
	return true
}

// dispatchTelemetryAndRiskAPI handles overview, activity, proxy reviews, DPI,
// risk snapshots/streams, IP details, normalized events, and AI relay telemetry.
func (s *Server) dispatchTelemetryAndRiskAPI(w http.ResponseWriter, r *http.Request, path string) bool {
	switch {
	case r.Method == http.MethodGet && path == "/overview":
		s.handleOverview(w, r)
	case r.Method == http.MethodGet && path == "/activity/overview":
		s.handleActivityOverview(w, r)
	case r.Method == http.MethodGet && path == "/activity/reports":
		s.handleActivityReport(w, r)
	case r.Method == http.MethodGet && path == "/proxy-reviews":
		s.handleProxyReviews(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/proxy-reviews/"):
		s.handleProxyReview(w, r, strings.TrimPrefix(path, "/proxy-reviews/"))
	case r.Method == http.MethodGet && path == "/dpi/overview":
		s.handleDPIOverview(w, r)
	case r.Method == http.MethodGet && path == "/dpi/trends":
		s.handleDPITrends(w, r)
	case r.Method == http.MethodGet && path == "/dpi/protocol-flows":
		s.handleDPIProtocolFlows(w, r)
	case r.Method == http.MethodGet && path == "/dpi/fingerprint-conflicts":
		s.handleDPIFingerprintConflicts(w, r)
	case r.Method == http.MethodGet && path == "/dpi/flows":
		s.handleDPIFlows(w, r)
	case r.Method == http.MethodGet && path == "/dpi/flows/count":
		s.handleEventCount(w, r, true)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/dpi/flows/"):
		s.handleDPIFlow(w, r, strings.TrimPrefix(path, "/dpi/flows/"))
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/dpi/ips/"):
		s.handleDPIIP(w, r, strings.TrimPrefix(path, "/dpi/ips/"))
	case r.Method == http.MethodGet && path == "/risks":
		s.handleRisks(w, r)
	case r.Method == http.MethodGet && path == "/risks/stream-cutover":
		s.handleStreamRiskCutover(w, r)
	case r.Method == http.MethodGet && (path == "/risks/stream-current/metadata" || path == "/risks/stream-current/position"):
		s.handleStreamRiskCurrentPagination(w, r)
	case r.Method == http.MethodGet && path == "/risks/stream-current":
		s.handleStreamRiskCurrent(w, r)
	case r.Method == http.MethodGet && path == "/risks/stream-subject":
		s.handleStreamRiskSubject(w, r)
	case r.Method == http.MethodGet && path == "/risks/stream-evidence":
		s.handleStreamRiskEvidence(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/ips/"):
		s.handleIP(w, r, strings.TrimPrefix(path, "/ips/"))
	case r.Method == http.MethodGet && path == "/events":
		s.handleEvents(w, r)
	case r.Method == http.MethodGet && path == "/events/count":
		s.handleEventCount(w, r, false)
	case r.Method == http.MethodGet && (path == "/events/stream-index/metadata" || path == "/events/stream-index/position"):
		s.handleStreamEventIndexPagination(w, r)
	case r.Method == http.MethodGet && path == "/events/stream-index":
		s.handleStreamEventIndex(w, r)
	case r.Method == http.MethodGet && path == "/events/stream-body":
		s.handleStreamEventBody(w, r)
	case r.Method == http.MethodGet && path == "/ai-relay/usages/position":
		s.handleAIRelayUsagePosition(w, r)
	case r.Method == http.MethodGet && path == "/ai-relay/usages":
		s.handleAIRelayUsages(w, r)
	case r.Method == http.MethodGet && path == "/ai-relay/indicators":
		s.handleAIRelayIndicators(w, r)
	case r.Method == http.MethodPost && path == "/ai-relay/indicators":
		s.handleSaveAIRelayIndicator(w, r)
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/ai-relay/indicators/"):
		s.handleDeleteAIRelayIndicator(w, r, strings.TrimPrefix(path, "/ai-relay/indicators/"))
	case path == "/behavior-anomalies" || strings.HasPrefix(path, "/behavior-anomalies/"):
		s.handleBehaviorAnomalies(w, r, path)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/events/"):
		s.handleEvent(w, r, strings.TrimPrefix(path, "/events/"))
	default:
		return false
	}
	return true
}

// dispatchSystemAndOpsAPI handles sessions, users, organization, system status,
// async tasks, identity bridge integrations, ingest diagnostics, rules, and audit logs.
func (s *Server) dispatchSystemAndOpsAPI(w http.ResponseWriter, r *http.Request, path string) bool {
	switch {
	case r.Method == http.MethodGet && path == "/session":
		writeJSON(w, http.StatusOK, sessionFromContext(r.Context()))
	case r.Method == http.MethodGet && path == "/license":
		s.handleLicenseStatus(w, r)
	case r.Method == http.MethodPost && path == "/license/activate":
		s.handleLicenseActivate(w, r)
	case r.Method == http.MethodPost && path == "/license/sync":
		s.handleLicenseSync(w, r)
	case r.Method == http.MethodGet && path == "/system/status":
		s.handleSystemStatus(w, r)
	case strings.HasPrefix(path, "/tasks/"):
		s.handleOperationTasks(w, r, path)
	case strings.HasPrefix(path, "/users"):
		s.handleUsers(w, r)
	case path == "/api-tokens" || strings.HasPrefix(path, "/api-tokens/"):
		s.handleAPITokens(w, r, path)
	case strings.HasPrefix(path, "/open/"):
		s.handleOpenAPI(w, r, path)
	case strings.HasPrefix(path, "/organization"):
		s.handleOrganization(w, r)
	case r.Method == http.MethodGet && path == "/integrations/identity/status":
		s.handleIdentityIngestStatus(w, r)
	case strings.HasPrefix(path, "/integrations/identity/bridge"):
		s.handleIdentityBridge(w, r, path)
	case r.Method == http.MethodGet && path == "/integrations/identity/batches":
		s.handleIdentityBatches(w, r)
	case r.Method == http.MethodGet && (path == "/integrations/product-policy/status" || path == "/integrations/product-policy/catalog"):
		s.handleProductPolicyCatalog(w, r)
	case r.Method == http.MethodGet && path == "/integrations/4k-directory":
		s.handle4KDirectory(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/integrations/identity/batches/") && strings.HasSuffix(path, "/replay"):
		s.handleIdentityBatchReplay(w, r)
	case r.Method == http.MethodGet && path == "/ingest/status":
		s.handleIngestStatus(w, r)
	case r.Method == http.MethodGet && path == "/ingest/runs":
		s.handleShadowRuns(w, r)
	case r.Method == http.MethodGet && path == "/ingest/diagnostics":
		s.handleIngestDiagnostics(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/ingest/diagnostics/"):
		s.handleIngestDiagnostic(w, r, strings.TrimPrefix(path, "/ingest/diagnostics/"))
	case r.Method == http.MethodGet && path == "/ingest/event-types":
		s.handleIngestEventTypes(w, r)
	case r.Method == http.MethodGet && path == "/ingest/errors":
		s.handleIngestErrors(w, r)
	case r.Method == http.MethodGet && path == "/rules/status":
		writeJSON(w, http.StatusOK, map[string]any{"reload_supported": false, "reload_status": "disabled"})
	case r.Method == http.MethodGet && path == "/audit-logs":
		s.handleAuditLogs(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/audit-logs/"):
		s.handleAuditLog(w, r, strings.TrimPrefix(path, "/audit-logs/"))
	case r.Method == http.MethodPost && path == "/rules/reload":
		// Deprecated compatibility stub kept for legacy clients; runtime rule reload is disabled.
		w.Header().Set("Deprecation", "true")
		writeJSON(w, http.StatusAccepted, RuleReloadResult{
			Status:      "disabled",
			Mode:        "shadow",
			RequestedAt: time.Now().UTC().Format(time.RFC3339Nano),
		})
	default:
		return false
	}
	return true
}
