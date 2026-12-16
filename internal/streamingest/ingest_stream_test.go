package streamingest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"proxy-sentinel/internal/discovery"
	"proxy-sentinel/internal/realtime"
	"proxy-sentinel/internal/streamlog"
)

func TestStreamRunAllowsLargerBatchOnlyForDedicatedPacketSource(t *testing.T) {
	// Stop at the post-flag runtime check without opening a journal or database.
	t.Setenv("PROXY_SENTINEL_DEVICE_FINGERPRINT_DIR", "")
	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"packet", []string{"--device-signals=ttl.jsonl", "--max-batch-bytes=2097152"}, "configured device fingerprint directory is empty"},
		{"packet exceeds limit", []string{"--device-signals=ttl.jsonl", "--max-batch-bytes=2097153"}, "stream-run bounds are invalid"},
		{"mixed", []string{"--device-signals=ttl.jsonl", "--handshake-signals=handshake.jsonl", "--max-batch-bytes=2097152"}, "stream-run bounds are invalid"},
		{"handshake exceeds limit", []string{"--handshake-signals=handshake.jsonl", "--max-batch-bytes=2097152"}, "stream-run bounds are invalid"},
		{"handshake default", []string{"--handshake-signals=handshake.jsonl"}, "configured device fingerprint directory is empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--sensor-id=sensor", "--journal-dir=journal", "--capture-scope-config=scope", "--postgres-dsn=unused", "--clickhouse-dsn=unused"}
			if err := Run(append(args, tc.flags...)); err == nil || err.Error() != tc.want {
				t.Fatalf("runIngestStream error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestPreparedDeviceStreamCursorSealsAuditedTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ttl.jsonl")
	original := bytes.Repeat([]byte("record\n"), 1000)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	cursor, err := preparedStreamCursor(file, "fresh", "device-signals", path, "birth-aware-id", "device-v1", int64(len(original)))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(original[len(original)-streamlog.SourceTailProofBytes:])
	if cursor.TailBytes != streamlog.SourceTailProofBytes || cursor.TailSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("prepared device cursor lacks original tail proof: %+v", cursor)
	}
}

func TestZeekStreamRunRequiresMatchingActiveCutover(t *testing.T) {
	cursor := streamlog.SourceCursor{Epoch: "fresh-dhcp", Source: "zeek-dhcp", Path: "/zeek/dhcp.log", FileID: "file-1", DiscardedBeforeOffset: 120, Offset: 120, ParserVersion: "zeek-v1"}
	for _, tc := range []struct {
		name, sensor, file, parser, manifest string
		start                                int64
		wantErr                              bool
	}{
		{name: "matching", sensor: "sensor-a", file: "file-1", parser: "zeek-v1", manifest: "abc", start: 120},
		{name: "wrong sensor", sensor: "sensor-b", file: "file-1", parser: "zeek-v1", manifest: "abc", start: 120, wantErr: true},
		{name: "wrong offset", sensor: "sensor-a", file: "file-1", parser: "zeek-v1", manifest: "abc", start: 0, wantErr: true},
		{name: "missing manifest", sensor: "sensor-a", file: "file-1", parser: "zeek-v1", start: 120, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			mock.ExpectQuery(`FROM stream_source_cutovers`).WithArgs(cursor.Epoch, cursor.Source, cursor.Path).
				WillReturnRows(sqlmock.NewRows([]string{"sensor_id", "file_id", "start_offset", "parser_version", "cancel_manifest_sha256", "capture_scope_sha256", "cutover_at"}).AddRow(tc.sensor, tc.file, tc.start, tc.parser, tc.manifest, strings.Repeat("a", 64), time.Now().Add(-time.Hour)))
			err = verifyIngestStreamCutover(context.Background(), db, cursor, "sensor-a", strings.Repeat("a", 64))
			if (err != nil) != tc.wantErr {
				t.Fatalf("unexpected cutover result: %v", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestControlledSignalStreamNeedsItsOwnAuditedCutover(t *testing.T) {
	cursor := streamlog.SourceCursor{Epoch: "fresh-ttl", Source: "device-signals", Path: "/signals/ttl.jsonl", FileID: "file-2", DiscardedBeforeOffset: 200, Offset: 200, ParserVersion: "device-v1"}
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectQuery(`FROM stream_source_cutovers`).WithArgs(cursor.Epoch, cursor.Source, cursor.Path).
		WillReturnRows(sqlmock.NewRows([]string{"sensor_id", "file_id", "start_offset", "parser_version", "cancel_manifest_sha256", "capture_scope_sha256", "cutover_at"}).AddRow("sensor-a", "file-2", int64(200), "device-v1", "manifest", strings.Repeat("b", 64), time.Now().Add(-time.Hour)))
	if err := verifyIngestStreamCutover(context.Background(), db, cursor, "sensor-a", strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestVerifiedDHCPBindingHasItsOwnParserVersion(t *testing.T) {
	if got := streamParserForSource("zeek-dhcp-binding"); got != "zeek-dhcp-binding-v2" {
		t.Fatalf("verified DHCP binding parser version: %q", got)
	}
	if streamParserForSource("zeek-dhcp-binding") == streamParserForSource("zeek-dhcp") {
		t.Fatal("aggregate and verified DHCP bindings share a parser version")
	}
	if got := streamParserForSourcePath("zeek-dhcp-binding", "/zeek/current/device_dhcp_message.log"); got != zeekDHCPMessageStreamParser {
		t.Fatalf("per-message DHCP parser version: %q", got)
	}
}

func TestVerifiedBindingRestartAfterRotationKeepsOriginalCutover(t *testing.T) {
	for _, tc := range []struct {
		name       string
		generation uint64
		last       string
		wantErr    bool
	}{
		{name: "verified second generation", generation: 2, last: "committed-rotation"},
		{name: "first generation cannot rewind below cutoff", generation: 1, last: "committed-rotation", wantErr: true},
		{name: "uncommitted replacement cannot rewind", generation: 2, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cursor := streamlog.SourceCursor{Epoch: "fresh-binding", Source: "zeek-dhcp-binding", Path: "/zeek/current/device_dhcp_binding.log", FileID: "new-file", DiscardedBeforeOffset: 742359, Offset: 2475, ParserVersion: "zeek-dhcp-binding-v2", KeyScheme: "generation-v2", Generation: tc.generation, LastSegmentID: tc.last}
			db, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			mock.ExpectQuery(`FROM stream_source_cutovers`).WithArgs(cursor.Epoch, cursor.Source, cursor.Path).
				WillReturnRows(sqlmock.NewRows([]string{"sensor_id", "file_id", "start_offset", "parser_version", "cancel_manifest_sha256", "capture_scope_sha256", "cutover_at"}).AddRow("sensor-a", "old-file", int64(742359), "zeek-dhcp-binding-v2", "manifest", strings.Repeat("c", 64), time.Now().Add(-time.Hour)))
			err = verifyIngestStreamCutover(context.Background(), db, cursor, "sensor-a", strings.Repeat("c", 64))
			if (err != nil) != tc.wantErr {
				t.Fatalf("rotation restart validation: %v", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDeviceSignalRestartAcceptsAuditedInodeReuse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "handshake.jsonl")
	content := []byte("new rotated source with a committed cursor")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	const offset = 24
	sum := sha256.Sum256(content[:offset])
	cursor := streamlog.SourceCursor{
		Epoch: "fresh-handshake", Source: "device-signals", Path: path,
		FileID: realtime.FileIdentity(path, info), Offset: offset,
		DiscardedBeforeOffset: 100, ParserVersion: "device-v1",
		LastSegmentID: "committed-segment", TailBytes: offset, TailSHA256: hex.EncodeToString(sum[:]),
	}
	for _, tc := range []struct {
		name      string
		cutoverAt time.Time
		wrongTail bool
		wantErr   bool
	}{
		{name: "rotated file born after cutover", cutoverAt: time.Now().Add(-time.Hour)},
		{name: "old file cannot rewind", cutoverAt: time.Now().Add(time.Hour), wantErr: true},
		{name: "changed committed tail cannot rewind", cutoverAt: time.Now().Add(-time.Hour), wrongTail: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := cursor
			if tc.wrongTail {
				candidate.TailSHA256 = strings.Repeat("0", 64)
			}
			db, mock, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			mock.ExpectQuery(`FROM stream_source_cutovers`).WithArgs(candidate.Epoch, candidate.Source, candidate.Path).
				WillReturnRows(sqlmock.NewRows([]string{"sensor_id", "file_id", "start_offset", "parser_version", "cancel_manifest_sha256", "capture_scope_sha256", "cutover_at"}).
					AddRow("sensor-a", candidate.FileID, int64(100), "device-v1", "manifest", strings.Repeat("d", 64), tc.cutoverAt))
			err = verifyIngestStreamCutover(context.Background(), db, candidate, "sensor-a", strings.Repeat("d", 64))
			if (err != nil) != tc.wantErr {
				t.Fatalf("inode reuse restart validation: %v", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestStreamDiscoveryProjectionDisabledSwitch 验证资产发现投影关闭开关的默认兼容性与显式关闭行为，
// 并验证关闭后跳过 stream_discovery_* 写入的同时仍保留 RiskQueue 风险特征队列能力。
func TestStreamDiscoveryProjectionDisabledSwitch(t *testing.T) {
	clearEnvs := func(t *testing.T) {
		t.Setenv("PROXY_SENTINEL_STREAM_DISCOVERY_PROJECTION_DISABLED", "")
		t.Setenv("PROXY_SENTINEL_PASSIVE_DISCOVERY_DISABLED", "")
		t.Setenv("PROXY_SENTINEL_DISCOVERY_V2", "")
		t.Setenv("PROXY_SENTINEL_DISCOVERY_ENABLED", "")
	}
	clearEnvs(t)
	if streamDiscoveryProjectionDisabled() {
		t.Fatal("默认未配置环境变量时应保持开启资产发现投影以兼容既有节点")
	}
	t.Setenv("PROXY_SENTINEL_DISCOVERY_V2", "true")
	if streamDiscoveryProjectionDisabled() {
		t.Fatal("PROXY_SENTINEL_DISCOVERY_V2=true 时不应关闭资产发现投影")
	}

	for _, tc := range []struct {
		key, val string
	}{
		{"PROXY_SENTINEL_DISCOVERY_V2", "false"},
		{"PROXY_SENTINEL_DISCOVERY_ENABLED", "false"},
		{"PROXY_SENTINEL_PASSIVE_DISCOVERY_DISABLED", "true"},
		{"PROXY_SENTINEL_STREAM_DISCOVERY_PROJECTION_DISABLED", "true"},
	} {
		t.Run(tc.key+"="+tc.val, func(t *testing.T) {
			clearEnvs(t)
			t.Setenv(tc.key, tc.val)
			if !streamDiscoveryProjectionDisabled() {
				t.Fatalf("设置 %s=%s 后应关闭资产发现投影", tc.key, tc.val)
			}
		})
	}

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	writer := newStreamLaneWriter(nil, db, true, nil, true)
	if _, ok := writer.Projector.(noopStreamDiscoveryProjector); !ok {
		t.Fatalf("关闭投影时未使用 noopStreamDiscoveryProjector: %T", writer.Projector)
	}
	if _, ok := writer.RiskQueue.(discovery.StreamDiscoveryProjector); !ok {
		t.Fatalf("关闭投影时不应禁用 RiskQueue: %T", writer.RiskQueue)
	}
	seg := streamlog.Segment{
		Epoch: "fresh", Source: "device-signals", SourcePath: "/signals/ttl.jsonl",
		NeedsProjection: true, RiskFeaturesRequired: false,
	}
	if err := writer.Project(context.Background(), "seg-1", seg); err != nil {
		t.Fatalf("noop Project 失败: %v", err)
	}
	if err := writer.ReconcileProjection(context.Background(), "seg-1", seg); err != nil {
		t.Fatalf("noop ReconcileProjection 失败: %v", err)
	}
	if err := writer.FinalizeSegment(context.Background(), "seg-1", seg); err != nil {
		t.Fatalf("noop FinalizeSegment 失败: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("关闭资产发现投影后仍发生了意外 PG 查询: %v", err)
	}
}
