package store

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"proxy-sentinel/internal/behavioranomaly"
)

func TestBuildDomainIndicatorPredicatesUsesFastHashSet(t *testing.T) {
	cfgOn := behavioranomaly.DefaultConfig()
	predOn := buildDomainIndicatorPredicates(cfgOn, nil)
	if !strings.Contains(predOn, "arrayStringConcat(arraySlice(splitByChar('.', domain), -2), '.') IN (") {
		t.Fatalf("expected 2-label hash-set IN clause, got prefix: %.120s", predOn)
	}
	if strings.Contains(predOn, "endsWith(domain, '.pornhub.com')") {
		t.Fatalf("must not fall back to O(N) endsWith for 2-label root domains")
	}
	if !strings.Contains(predOn, "'x.com'") {
		t.Fatalf("expected x.com in predicate when EnableOverseasMedia=true")
	}
	if len(predOn) > 512*1024 {
		t.Fatalf("predicate unexpectedly large: %d bytes", len(predOn))
	}

	cfgOff := behavioranomaly.DefaultConfig()
	cfgOff.EnableOverseasMedia = false
	predOff := buildDomainIndicatorPredicates(cfgOff, nil)
	if strings.Contains(predOff, "'x.com'") {
		t.Fatalf("expected x.com omitted from predicate when EnableOverseasMedia=false")
	}
	if !strings.Contains(predOff, "'expressvpn.com'") {
		t.Fatalf("expected expressvpn.com kept when EnableOverseasMedia=false")
	}
}

func TestComputeMedianAndMADM(t *testing.T) {
	// 绝大多数间隔为 60s，混入一个 3600s 离群值：标准差会爆炸，但 MADM 依然为 1.0s
	samples := []int64{59, 60, 60, 61, 59, 60, 61, 60, 60, 3600}
	med, madm := computeMedianAndMADM(samples)
	if med != 60 {
		t.Fatalf("expected median 60, got %v", med)
	}
	if madm > 1.0 {
		t.Fatalf("expected robust MADM <= 1.0 despite outlier, got %v", madm)
	}
}

func TestCollectBehaviorAnomalyObservationsUses512MiBAndPropagatesErrors(t *testing.T) {
	t.Run("查询参数启用512MiB与外排且成功返回", func(t *testing.T) {
		var mu sync.Mutex
		var queries []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body strings.Builder
			buf := make([]byte, 4096)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					body.Write(buf[:n])
				}
				if err != nil {
					break
				}
			}
			mu.Lock()
			queries = append(queries, body.String())
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		ch, err := NewClickHouseStore(ClickHouseOptions{DSN: server.URL})
		if err != nil {
			t.Fatalf("new clickhouse store: %v", err)
		}
		if _, err := ch.CollectBehaviorAnomalyObservations(context.Background(), behavioranomaly.DefaultConfig(), nil); err != nil {
			t.Fatalf("expected successful collection, got err=%v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		var checked512 int
		for _, q := range queries {
			if strings.Contains(q, "max_memory_usage=536870912") && strings.Contains(q, "max_bytes_before_external_group_by=268435456") {
				checked512++
			}
		}
		if checked512 < 3 {
			t.Fatalf("expected at least 3 heavy anomaly queries with 512MiB + external group by, got %d", checked512)
		}
	})

	t.Run("核心ClickHouse查询失败必须向上返回错误而非静默吞错", func(t *testing.T) {
		var calls int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			if calls == 2 {
				http.Error(w, "Code: 241. MEMORY_LIMIT_EXCEEDED", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		ch, err := NewClickHouseStore(ClickHouseOptions{DSN: server.URL})
		if err != nil {
			t.Fatalf("new clickhouse store: %v", err)
		}
		_, err = ch.CollectBehaviorAnomalyObservations(context.Background(), behavioranomaly.DefaultConfig(), nil)
		if err == nil || !strings.Contains(err.Error(), "高熵子域扫描") {
			t.Fatalf("expected propagated subdomain collection error, got err=%v", err)
		}
	})
}
