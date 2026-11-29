package controlplane

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type openAPISpec struct {
	OpenAPI    string                          `yaml:"openapi"`
	Paths      map[string]map[string]yaml.Node `yaml:"paths"`
	Components struct {
		Schemas map[string]any `yaml:"schemas"`
	} `yaml:"components"`
}

type openAPIOpEntry struct {
	OperationID string         `yaml:"operationId"`
	Responses   map[string]any `yaml:"responses"`
}

func TestOpenAPIContractSpecAndPermissionAlignment(t *testing.T) {
	specPath := filepath.Join("..", "..", "schemas", "control-plane-v1.openapi.yaml")
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read OpenAPI spec %s: %v", specPath, err)
	}
	var spec openAPISpec
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("parse OpenAPI spec: %v", err)
	}
	if !strings.HasPrefix(spec.OpenAPI, "3.") {
		t.Fatalf("expected OpenAPI 3.x, got %q", spec.OpenAPI)
	}
	if len(spec.Paths) < 100 {
		t.Fatalf("unexpectedly small OpenAPI path count: %d", len(spec.Paths))
	}
	if len(spec.Components.Schemas) < 100 {
		t.Fatalf("unexpectedly small OpenAPI schema count: %d", len(spec.Components.Schemas))
	}

	requiredCorePaths := []string{
		"/session",
		"/overview",
		"/system/status",
		"/cases",
		"/shared-access/observations",
		"/shared-access/reviews",
		"/policies",
		"/actions",
		"/device-fingerprint-library",
		"/notifications/channels",
		"/behavior-reports/channels",
	}
	for _, p := range requiredCorePaths {
		if _, ok := spec.Paths[p]; !ok {
			t.Errorf("core control-plane path missing from OpenAPI spec: %s", p)
		}
	}

	for path, methods := range spec.Paths {
		if !strings.HasPrefix(path, "/") {
			t.Errorf("unexpected OpenAPI path prefix: %s", path)
		}
		for method, rawOp := range methods {
			upper := strings.ToUpper(method)
			switch upper {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			default:
				continue
			}
			var op openAPIOpEntry
			if err := rawOp.Decode(&op); err != nil {
				t.Errorf("decode OpenAPI operation %s %s: %v", upper, path, err)
				continue
			}
			if len(op.Responses) == 0 {
				t.Errorf("OpenAPI operation %s %s has no responses", upper, path)
			}
			if !strings.HasPrefix(path, "/auth/") && path != "/readyz" && path != "/healthz" && path != "/metrics" {
				if perm := requiredPermission(upper, path); perm == "" {
					t.Errorf("OpenAPI endpoint %s %s resolved to empty permission", upper, path)
				}
			}
		}
	}
}
