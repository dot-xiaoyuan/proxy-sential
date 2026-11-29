package controlplane

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"proxy-sentinel/internal/discovery"
)

func TestResolveDiscoveryReadBackendPolicies(t *testing.T) {
	if got := resolveDiscoveryReadBackend(discovery.Repository{}); got != discoveryReadIndexed {
		t.Fatalf("default backend = %q, want %q", got, discoveryReadIndexed)
	}
	if got := resolveDiscoveryReadBackend(discovery.Repository{PipelineV2: true}); got != discoveryReadPipelineV2 {
		t.Fatalf("pipeline v2 backend = %q, want %q", got, discoveryReadPipelineV2)
	}
	t.Setenv("PROXY_SENTINEL_DISCOVERY_EVENTBUS_READ", "true")
	if got := resolveDiscoveryReadBackend(discovery.Repository{PipelineV2: true}); got != discoveryReadEventBus {
		t.Fatalf("eventbus backend = %q, want %q", got, discoveryReadEventBus)
	}
	// ActiveStreamOnly always takes top precedence.
	if got := resolveDiscoveryReadBackend(discovery.Repository{ActiveStreamOnly: true, PipelineV2: true}); got != discoveryReadStreamState {
		t.Fatalf("stream state backend = %q, want %q", got, discoveryReadStreamState)
	}
}

func TestLegacy204RoutesDisabledFlag(t *testing.T) {
	if legacy204RoutesDisabled() {
		t.Fatalf("expected legacy 204 routes enabled by default")
	}
	t.Setenv("PROXY_SENTINEL_DISABLE_LEGACY_204_ROUTES", "true")
	if !legacy204RoutesDisabled() {
		t.Fatalf("expected legacy 204 routes disabled when flag is true")
	}
	if !isLegacy204DiscoveryPath("/discovery/snmp-candidates") || !isLegacy204DiscoveryPath("/discovery/scan-profiles/p1") {
		t.Fatalf("expected legacy 204 paths to be classified")
	}
	if isLegacy204DiscoveryPath("/discovery/devices") {
		t.Fatalf("/discovery/devices must not be treated as legacy 204-only route")
	}
}

func TestDispatchAsyncOperationRejectsNonAllowlistedPaths(t *testing.T) {
	srv := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users", nil)
	rec := httptest.NewRecorder()
	srv.dispatchAsyncOperation(rec, req, "/users")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-allowlisted async operation, got %d", rec.Code)
	}
}
