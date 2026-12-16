package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy-sentinel/internal/store"
)

type delayedStatisticsHealthReader struct {
	store.Reader
	storageError error
}

func (r delayedStatisticsHealthReader) StatisticsReadModelHealth(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func (r delayedStatisticsHealthReader) Health(ctx context.Context) error {
	if r.storageError != nil {
		return r.storageError
	}
	return ctx.Err()
}

// Optional statistics timing out must remain visible without consuming the
// entire deadline before the mandatory storage check can even start.
func TestHealthOptionalTimeoutDoesNotInvalidateReadyStorage(t *testing.T) {
	s := NewServer(Options{ShadowDir: t.TempDir(), ReadOnly: true})
	s.reader = delayedStatisticsHealthReader{Reader: s.reader}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	components, ready := s.healthSnapshot(ctx)
	if !ready || components["storage"].Status != "ready" {
		t.Fatalf("optional timeout marked healthy storage unavailable: ready=%v components=%+v", ready, components)
	}
	if item := components["statistics_read_model"]; item.Status != "delayed" || !strings.Contains(item.Error, "deadline exceeded") {
		t.Fatalf("timeout hidden: %+v", item)
	}
}

func TestHealthRequiredFailureStillBlocksReadiness(t *testing.T) {
	s := NewServer(Options{ShadowDir: t.TempDir(), ReadOnly: true})
	s.reader = delayedStatisticsHealthReader{Reader: s.reader, storageError: errors.New("database transport unavailable")}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	components, ready := s.healthSnapshot(ctx)
	if ready || components["storage"].Status != "unavailable" || !strings.Contains(components["storage"].Error, "transport unavailable") {
		t.Fatalf("mandatory failure hidden: ready=%v components=%+v", ready, components)
	}
}

type uncancellableStatisticsHealthReader struct {
	delayedStatisticsHealthReader
	release <-chan struct{}
}

type stalledDatabaseHealthReader struct{ delayedStatisticsHealthReader }

func (r stalledDatabaseHealthReader) Health(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func (r uncancellableStatisticsHealthReader) StatisticsReadModelHealth(context.Context) error {
	<-r.release
	return nil
}

func TestHealthDeadlineBoundsUnresponsiveOptionalProbe(t *testing.T) {
	s := NewServer(Options{ShadowDir: t.TempDir(), ReadOnly: true})
	release := make(chan struct{})
	defer close(release)
	s.reader = uncancellableStatisticsHealthReader{delayedStatisticsHealthReader: delayedStatisticsHealthReader{Reader: s.reader}, release: release}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		components, ready := s.healthSnapshot(ctx)
		if !ready || components["statistics_read_model"].Status != "delayed" {
			t.Errorf("unresponsive optional probe changed readiness: %v %+v", ready, components)
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("health snapshot ignored its deadline")
	}
}

func TestReadinessReturnsWithinOneSecondWhenDatabaseProbeStalls(t *testing.T) {
	s := NewServer(Options{ShadowDir: t.TempDir(), ReadOnly: true})
	s.reader = stalledDatabaseHealthReader{delayedStatisticsHealthReader{Reader: s.reader}}
	response := httptest.NewRecorder()
	started := time.Now()
	s.handleReadiness(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("readiness waited %s for a stalled database probe", elapsed)
	}
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("stalled required storage probe returned HTTP %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), `"storage":{"status":"unavailable"`) {
		t.Fatal("storage timeout was hidden")
	}
}

func TestSystemStatusReturnsWithinOneSecondWhenDatabaseProbeStalls(t *testing.T) {
	s := NewServer(Options{ShadowDir: t.TempDir(), ReadOnly: true})
	s.reader = stalledDatabaseHealthReader{delayedStatisticsHealthReader{Reader: s.reader}}
	response := httptest.NewRecorder()
	started := time.Now()
	s.handleSystemStatus(response, httptest.NewRequest(http.MethodGet, "/api/v1/system/status", nil))
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("system status waited %s for a stalled database probe", elapsed)
	}
	if !strings.Contains(response.Body.String(), `"storage":{"status":"unavailable"`) {
		t.Fatal("storage timeout was hidden")
	}
}

func TestReadinessAndSystemStatusExposeDegradedFingerprintLibrary(t *testing.T) {
	fpDir := t.TempDir()
	currentDir := filepath.Join(fpDir, "current")
	if err := os.MkdirAll(currentDir, 0o750); err != nil {
		t.Fatal(err)
	}
	// 构造校验和失配的已安装指纹目录，验证 /readyz 与 /api/v1/system/status 均能暴露 degraded 与错误原因。
	if err := os.WriteFile(filepath.Join(currentDir, "oui.csv"), []byte("Assignment,Organization Name\n000C29,VMware\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(currentDir, "device-rules.json"), []byte("[]"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(currentDir, "router-rules.json"), []byte(`{"version":"tampered"}`), 0o640); err != nil {
		t.Fatal(err)
	}
	manifest := `{"schema_version":"device-fingerprint-bundle/v7","version":"test-tampered","created_at":"2026-12-16T00:00:00Z","files":{"oui.csv":{"size":1,"sha256":"deadbeef"},"device-rules.json":{"size":2,"sha256":"deadbeef"},"router-rules.json":{"size":1,"sha256":"deadbeef"}}}`
	if err := os.WriteFile(filepath.Join(currentDir, "manifest.json"), []byte(manifest), 0o640); err != nil {
		t.Fatal(err)
	}
	s := NewServer(Options{ShadowDir: t.TempDir(), FingerprintDir: fpDir, ReadOnly: true})
	defer s.Close()

	readyRec := httptest.NewRecorder()
	s.handleReadiness(readyRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	var readyBody struct {
		Components map[string]struct {
			Status string `json:"status"`
			Error  string `json:"error"`
		} `json:"components"`
	}
	if err := json.Unmarshal(readyRec.Body.Bytes(), &readyBody); err != nil {
		t.Fatalf("decode readyz: %v", err)
	}
	fpComp, ok := readyBody.Components["fingerprint_library"]
	if !ok || fpComp.Status != "degraded" || !strings.Contains(fpComp.Error, "checksum mismatch") {
		t.Fatalf("expected /readyz components.fingerprint_library degraded with checksum mismatch, got %+v (raw=%s)", fpComp, readyRec.Body.String())
	}

	statusRec := httptest.NewRecorder()
	s.handleSystemStatus(statusRec, httptest.NewRequest(http.MethodGet, "/api/v1/system/status", nil))
	var statusBody struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusBody); err != nil {
		t.Fatalf("decode system status: %v", err)
	}
	if statusBody.Status != "degraded" {
		t.Fatalf("expected /api/v1/system/status degraded when fingerprint_library degraded, got %q", statusBody.Status)
	}
}
