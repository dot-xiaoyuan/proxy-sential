package main

import (
	"testing"
	"time"
)

func TestComputeRelayScanStartAppliesReplayWindow(t *testing.T) {
	cursor := time.Date(2026, 11, 29, 10, 0, 10, 0, time.UTC)

	start, id := computeRelayScanStart(cursor, "sess-10", 2*time.Second)
	want := cursor.Add(-2 * time.Second)
	if !start.Equal(want) || id != "" {
		t.Fatalf("got (%v, %q), want (%v, \"\")", start, id, want)
	}

	// 关闭回看窗口时保留精确游标。
	exactStart, exactID := computeRelayScanStart(cursor, "sess-10", 0)
	if !exactStart.Equal(cursor) || exactID != "sess-10" {
		t.Fatalf("got (%v, %q), want (%v, %q)", exactStart, exactID, cursor, "sess-10")
	}
}

func TestRelayDedupCatchesLateCommitWithoutReemittingSentRows(t *testing.T) {
	base := time.Date(2026, 11, 29, 10, 0, 10, 0, time.UTC)
	d := newRelayDedup(2 * time.Second)

	d.markSent("sess-a", base)
	if !d.alreadySent("sess-a", base) {
		t.Fatalf("expected already-sent row at same timestamp to be skipped")
	}
	// 同 session 更新时间前进时必须重新发送。
	if d.alreadySent("sess-a", base.Add(time.Second)) {
		t.Fatalf("expected newer timestamp for same session to be emitted")
	}
	// 并发长事务携带略早 updated_at 晚提交时不得被过滤。
	if d.alreadySent("sess-late", base.Add(-time.Second)) {
		t.Fatalf("expected late-committed session within replay window to be emitted")
	}

	// 推进超过 2x 窗口后自动清理旧缓存，防止内存增长。
	d.prune(base.Add(5 * time.Second))
	if d.alreadySent("sess-a", base) {
		t.Fatalf("expected expired entry to be pruned")
	}
}

func TestAdvanceRelayCursorNeverRegresses(t *testing.T) {
	t10 := time.Date(2026, 11, 29, 10, 0, 10, 0, time.UTC)
	t09 := t10.Add(-time.Second)
	t11 := t10.Add(time.Second)

	nextT, nextID := advanceRelayCursor(t10, "sess-b", []sessionRow{
		{SessionID: "sess-late", Updated: &t09},
		{SessionID: "sess-a", Updated: &t10},
	})
	if !nextT.Equal(t10) || nextID != "sess-b" {
		t.Fatalf("cursor regressed: got (%v, %q), want (%v, %q)", nextT, nextID, t10, "sess-b")
	}

	nextT, nextID = advanceRelayCursor(t10, "sess-b", []sessionRow{
		{SessionID: "sess-c", Updated: &t11},
	})
	if !nextT.Equal(t11) || nextID != "sess-c" {
		t.Fatalf("cursor did not advance: got (%v, %q), want (%v, %q)", nextT, nextID, t11, "sess-c")
	}
}
