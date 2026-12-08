package store

import (
	"strings"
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
