package controlplane

import "testing"

func TestParseProcStatCPUTimesAndSampleDelta(t *testing.T) {
	raw1 := "cpu  1000 100 300 8400 200 0 0 0 0 0\ncpu0 500 50 150 4200 100 0 0 0\n"
	total1, idle1, ok := parseProcStatCPUTimes(raw1)
	if !ok || total1 != 10000 || idle1 != 8600 {
		t.Fatalf("unexpected first parse: total=%d idle=%d ok=%v", total1, idle1, ok)
	}

	raw2 := "cpu  1250 100 350 9100 200 0 0 0 0 0\n"
	total2, idle2, ok := parseProcStatCPUTimes(raw2)
	if !ok || total2 != 11000 || idle2 != 9300 {
		t.Fatalf("unexpected second parse: total=%d idle=%d ok=%v", total2, idle2, ok)
	}

	sampler := &runtimeSampler{}
	if first := sampler.computeHostCPUPercent(total1, idle1); first != nil {
		t.Fatalf("expected nil on initial host CPU baseline, got %v", *first)
	}
	second := sampler.computeHostCPUPercent(total2, idle2)
	if second == nil || *second != 30.0 {
		t.Fatalf("expected host CPU 30.0%%, got %v", second)
	}
}
