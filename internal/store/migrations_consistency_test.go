package store

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestMigrationsSequenceAndIntegrity(t *testing.T) {
	pattern := regexp.MustCompile(`^(\d{3})_[a-z0-9_]+\.sql$`)
	dirs := []struct {
		rel string
		min int
	}{
		{rel: filepath.Join("..", "..", "migrations", "postgres"), min: 261},
		{rel: filepath.Join("..", "..", "migrations", "clickhouse"), min: 76},
	}

	// Historical already-applied duplicate migration numbers that must never be
	// rewritten; any new duplicate number beyond this frozen baseline fails CI.
	legacyDuplicateBaseline := map[string]map[int]bool{
		filepath.Join("..", "..", "migrations", "postgres"): {170: true},
	}

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir.rel)
		if err != nil {
			t.Fatalf("read migrations dir %s: %v", dir.rel, err)
		}
		seen := map[int]string{}
		maxNum := 0
		var names []string
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
				continue
			}
			names = append(names, entry.Name())
		}
		sort.Strings(names)
		for _, name := range names {
			matches := pattern.FindStringSubmatch(name)
			if len(matches) != 2 {
				t.Fatalf("invalid migration filename %s in %s", name, dir.rel)
			}
			num, err := strconv.Atoi(matches[1])
			if err != nil {
				t.Fatalf("parse migration number %s: %v", name, err)
			}
			if prev, dup := seen[num]; dup && !legacyDuplicateBaseline[dir.rel][num] {
				t.Fatalf("duplicate migration number %03d in %s: %s and %s", num, dir.rel, prev, name)
			}
			seen[num] = name
			if num > maxNum {
				maxNum = num
			}
			body, err := os.ReadFile(filepath.Join(dir.rel, name))
			if err != nil {
				t.Fatalf("read migration %s: %v", name, err)
			}
			if strings.TrimSpace(string(body)) == "" {
				t.Fatalf("empty migration file %s in %s", name, dir.rel)
			}
		}
		if maxNum < dir.min {
			t.Fatalf("expected %s max migration >= %03d, got %03d", dir.rel, dir.min, maxNum)
		}
	}
}

func TestSharedBehaviorStructuredFilterModeUsesGeneratedColumns(t *testing.T) {
	t.Setenv("PROXY_SENTINEL_SHARED_BEHAVIOR_STRUCTURED_FILTER", "true")
	where, _, err := sharedBehaviorWhere(SharedBehaviorQuery{View: "history", HistoryBasis: "shared"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{"strong_anchor='ieee1905_association'", "device_lower_bound>=2", "NOT has_conflicts", "confirmation_basis='authenticated_router'"} {
		if !strings.Contains(where, want) {
			t.Fatalf("structured history query missing %q: %s", want, where)
		}
	}
	if strings.Contains(where, "~ '^[0-9]{1,9}$'") {
		t.Fatalf("structured history query should not evaluate JSONB regex: %s", where)
	}
}
