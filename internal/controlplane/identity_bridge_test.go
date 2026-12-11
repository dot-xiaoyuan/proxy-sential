package controlplane

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestIdentityBridgeRuntimeConfigIsTemplateBoundAndSecretFree(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	mock.ExpectQuery(`SELECT desired_host,desired_event_redis_addr,config_version,updated_by,updated_at`).WithArgs(ncuIdentityBridgeID).WillReturnRows(sqlmock.NewRows([]string{"desired_host", "desired_event_redis_addr", "config_version", "updated_by", "updated_at"}).AddRow("222.204.3.224", "222.204.3.227:16384", 3, "operator", now))
	mock.ExpectQuery(`SELECT catalog_redis_host,event_redis_host FROM srun4k_integrations`).WithArgs("222.204.3.224").WillReturnRows(sqlmock.NewRows([]string{"catalog_redis_host", "event_redis_host"}).AddRow("192.0.2.222", "222.204.3.227"))
	server := &Server{
		identityBridge: IdentityBridgeDefaults{},
		identityIngest: &identityIngestState{key: "identity-token"},
		operations:     &operationsState{db: db},
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/identity/bridge/runtime-config", nil)
	request.Header.Set("Authorization", "Bearer identity-token")
	recorder := httptest.NewRecorder()
	server.handleIdentityBridgeRuntimeConfig(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, expected := range []string{"222.204.3.224:16380", "192.0.2.222:16382", "222.204.3.227:16384", "list:rad_online", "proxy-sentinel-processing", `"reconcile_interval_seconds":1800`} {
		if !strings.Contains(body, expected) {
			t.Fatalf("missing %q in %s", expected, body)
		}
	}
	for _, secret := range []string{"password", "community", "token"} {
		if strings.Contains(strings.ToLower(body), secret) {
			t.Fatalf("runtime config exposed secret field %q: %s", secret, body)
		}
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityBridgeUpdateRejectsNonHostConfiguration(t *testing.T) {
	db, _, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	server := &Server{operations: &operationsState{db: db}}
	request := httptest.NewRequest(http.MethodPut, "/api/v1/integrations/identity/bridge", strings.NewReader(`{"host":"222.204.3.224","port":16380}`))
	recorder := httptest.NewRecorder()
	server.updateIdentityBridge(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("non-host bridge configuration accepted: %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestIdentityBridgeHeartbeatPreservesSnapshotOnSameHostRestart(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectBegin()
	mock.ExpectExec(`SET LOCAL synchronous_commit = off`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`INSERT INTO identity_bridge_runtime.*COALESCE\(EXCLUDED\.last_snapshot_at,identity_bridge_runtime\.last_snapshot_at\)`).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	server := &Server{
		identityBridge: IdentityBridgeDefaults{},
		identityIngest: &identityIngestState{key: "identity-token"},
		operations:     &operationsState{db: db},
	}
	body := `{"active_host":"222.204.3.224","active_config_version":1,"state":"starting","online_channel_state":"pending","event_channel_state":"healthy","snapshot_state":"pending","source_queue":0,"processing_queue":0,"quarantine_queue":0,"online_members":0,"online_sessions":0,"committed_messages":0,"bad_messages":0,"event_consecutive_failures":0,"snapshot_consecutive_failures":0,"last_error_type":""}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/identity/bridge/heartbeat", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer identity-token")
	recorder := httptest.NewRecorder()
	server.handleIdentityBridgeHeartbeat(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityBridgeRuntimeConfigDerivesEventSourceMode(t *testing.T) {
	now := time.Now().UTC()
	t.Run("cleared_srun4k_event_redis_uses_radius_audit", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectQuery(`SELECT desired_host,desired_event_redis_addr,config_version,updated_by,updated_at`).WithArgs(ncuIdentityBridgeID).
			WillReturnRows(sqlmock.NewRows([]string{"desired_host", "desired_event_redis_addr", "config_version", "updated_by", "updated_at"}).AddRow("192.168.0.190", "", 2, "operator", now))
		mock.ExpectQuery(`SELECT catalog_redis_host,event_redis_host FROM srun4k_integrations`).WithArgs("192.168.0.190").
			WillReturnRows(sqlmock.NewRows([]string{"catalog_redis_host", "event_redis_host"}).AddRow("192.168.0.190", ""))
		server := &Server{
			identityBridge: IdentityBridgeDefaults{EventSourceMode: "event_redis"},
			operations:     &operationsState{db: db},
		}
		cfg, err := server.identityBridgeRuntimeConfig(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if cfg["event_source_mode"] != "radius_audit" || cfg["event_redis_addr"] != "" || cfg["event_source_mode_locked"] != false {
			t.Fatalf("unexpected derived radius config: %#v", cfg)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("configured_srun4k_event_redis_uses_event_redis", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectQuery(`SELECT desired_host,desired_event_redis_addr,config_version,updated_by,updated_at`).WithArgs(ncuIdentityBridgeID).
			WillReturnRows(sqlmock.NewRows([]string{"desired_host", "desired_event_redis_addr", "config_version", "updated_by", "updated_at"}).AddRow("192.168.0.190", "", 2, "operator", now))
		mock.ExpectQuery(`SELECT catalog_redis_host,event_redis_host FROM srun4k_integrations`).WithArgs("192.168.0.190").
			WillReturnRows(sqlmock.NewRows([]string{"catalog_redis_host", "event_redis_host"}).AddRow("192.168.0.190", "192.168.0.190"))
		server := &Server{
			identityBridge: IdentityBridgeDefaults{EventSourceMode: "event_redis"},
			operations:     &operationsState{db: db},
		}
		cfg, err := server.identityBridgeRuntimeConfig(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if cfg["event_source_mode"] != "event_redis" || cfg["event_redis_addr"] != "192.168.0.190:16384" {
			t.Fatalf("unexpected event_redis config: %#v", cfg)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("locked_radius_audit_ignores_stored_event_redis", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectQuery(`SELECT desired_host,desired_event_redis_addr,config_version,updated_by,updated_at`).WithArgs(ncuIdentityBridgeID).
			WillReturnRows(sqlmock.NewRows([]string{"desired_host", "desired_event_redis_addr", "config_version", "updated_by", "updated_at"}).AddRow("192.168.0.190", "192.168.0.190:16384", 2, "operator", now))
		mock.ExpectQuery(`SELECT catalog_redis_host,event_redis_host FROM srun4k_integrations`).WithArgs("192.168.0.190").
			WillReturnRows(sqlmock.NewRows([]string{"catalog_redis_host", "event_redis_host"}).AddRow("192.168.0.190", "192.168.0.190"))
		server := &Server{
			identityBridge: IdentityBridgeDefaults{EventSourceMode: "radius_audit"},
			operations:     &operationsState{db: db},
		}
		cfg, err := server.identityBridgeRuntimeConfig(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(cfg)
		if cfg["event_source_mode"] != "radius_audit" || cfg["event_source_mode_locked"] != true || cfg["event_redis_addr"] != "" {
			t.Fatalf("locked radius_audit overridden: %s", raw)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}
