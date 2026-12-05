package internal_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestArchitectureBoundaries enforces the layered dependency contract previously
// maintained only in prose (AGENTS.md, docs/architecture.md):
//   Capture Backend -> Adapter -> Normalized Event -> Evidence -> Risk -> Decision
//
// Evidence, Risk, and Policy cores must never import capture backends, raw
// protocol collectors, storage/HTTP control-plane layers, or external
// enforcement/notification clients.
func TestArchitectureBoundaries(t *testing.T) {
	t.Parallel()

	forbiddenCapture := []string{
		"proxy-sentinel/internal/adapter",
		"proxy-sentinel/internal/devicesignal",
		"proxy-sentinel/internal/ingest",
		"proxy-sentinel/internal/legacydpi",
		"proxy-sentinel/internal/routerprober",
		"proxy-sentinel/internal/streamingest",
	}
	forbiddenEnforcement := []string{
		"proxy-sentinel/internal/legacy4k",
		"proxy-sentinel/internal/legacygateway",
		"proxy-sentinel/internal/notify",
		"proxy-sentinel/internal/outbound",
		"proxy-sentinel/internal/srunapi",
	}
	forbiddenInfra := []string{
		"proxy-sentinel/internal/controlplane",
		"proxy-sentinel/internal/store",
	}

	rules := []struct {
		dir       string
		forbidden []string
	}{
		{
			dir:       "evidence",
			forbidden: concat(forbiddenCapture, forbiddenEnforcement, forbiddenInfra),
		},
		{
			dir:       "risk",
			forbidden: concat(forbiddenCapture, forbiddenEnforcement, forbiddenInfra),
		},
		{
			dir:       "policy",
			forbidden: concat(forbiddenCapture, forbiddenEnforcement, forbiddenInfra),
		},
	}

	fset := token.NewFileSet()
	for _, rule := range rules {
		rule := rule
		t.Run(rule.dir, func(t *testing.T) {
			t.Parallel()
			err := filepath.WalkDir(rule.dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
					return nil
				}
				file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
				if parseErr != nil {
					t.Errorf("parse %s: %v", path, parseErr)
					return nil
				}
				for _, imp := range file.Imports {
					pkg := strings.Trim(imp.Path.Value, `"`)
					for _, banned := range rule.forbidden {
						if pkg == banned || strings.HasPrefix(pkg, banned+"/") {
							t.Errorf("%s imports forbidden package %q (violates layered architecture boundary)", path, pkg)
						}
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("walk %s: %v", rule.dir, err)
			}
		})
	}
}

func concat(slices ...[]string) []string {
	var out []string
	for _, s := range slices {
		out = append(out, s...)
	}
	return out
}
