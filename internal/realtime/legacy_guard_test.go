package realtime

import "testing"

func TestFilterLegacyStreamOwnedSources(t *testing.T) {
	sources := []Source{
		{Kind: "device-signals", Path: "/a.jsonl"},
		{Kind: "shared-signals", Path: "/b.jsonl"},
	}
	legacy, transferred, err := FilterLegacyStreamOwnedSources("s1", sources, map[string]string{
		"shared-signals\x00/b.jsonl": "s1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(legacy) != 1 || legacy[0].Path != "/a.jsonl" || len(transferred) != 1 || transferred[0].Path != "/b.jsonl" {
		t.Fatalf("unexpected partition: legacy=%+v transferred=%+v", legacy, transferred)
	}
	if _, _, err := FilterLegacyStreamOwnedSources("s1", sources, map[string]string{
		"shared-signals\x00/b.jsonl": "s2",
	}); err == nil {
		t.Fatalf("expected conflict error when source owned by another sensor")
	}
}
