package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"proxy-sentinel/internal/adapter/identity"
	"proxy-sentinel/internal/adapter/suricata"
	"proxy-sentinel/internal/adapter/zeek"
	"proxy-sentinel/internal/appdomain"
	"proxy-sentinel/internal/controlplane"
	"proxy-sentinel/internal/devicesignal"
	"proxy-sentinel/internal/evaluation"
	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/fingerprint"
	"proxy-sentinel/internal/materialize"
	"proxy-sentinel/internal/normalized"
	"proxy-sentinel/internal/proxyprotocol"
	"proxy-sentinel/internal/realtime"
	"proxy-sentinel/internal/replay"
	"proxy-sentinel/internal/risk"
	"proxy-sentinel/internal/routerprober"
	"proxy-sentinel/internal/shadow"
	"proxy-sentinel/internal/sharedaccess"
	"proxy-sentinel/internal/store"
	"proxy-sentinel/internal/streamingest"
	"proxy-sentinel/internal/validation"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// retiredBacklogSkipError rejects the removed skip-backlog switch. Skipping moved cursors
// to now()-N and discarded the unread facts permanently, which violates reliable
// consumption; a stale runtime.env must fail loudly rather than run with a silent no-op.
const retiredBacklogSkipError = "PROXY_SENTINEL_MAX_BACKLOG is retired: backlog skipping discards durable facts; remove it from runtime.env"

func run(args []string) error {
	if len(args) < 1 {
		return usageError()
	}
	if _, set := os.LookupEnv("PROXY_SENTINEL_MAX_BACKLOG"); set {
		return errors.New(retiredBacklogSkipError)
	}

	// Every processing command uses the same installed offline library.
	if dir := os.Getenv("PROXY_SENTINEL_DEVICE_FINGERPRINT_DIR"); dir != "" {
		fingerprint.NewManager(dir).SetOffline(true)
	}
	switch args[0] {
	case "adapter":
		return runAdapter(args[1:])
	case "replay":
		return runReplay(args[1:])
	case "airport-replay":
		return runAirportReplay(args[1:])
	case "evidence":
		return runEvidence(args[1:])
	case "risk":
		return runRisk(args[1:])
	case "shadow":
		return runShadow(args[1:])
	case "ingest":
		return runIngest(args[1:])
	case "identity-recovery":
		return runIdentityRecovery(args[1:])
	case "read-model":
		return runReadModel(args[1:])
	case "control-plane":
		return runControlPlane(args[1:])
	case "validate":
		return runValidate(args[1:])
	case "evaluate":
		return runEvaluate(args[1:])
	case "backfill":
		return runBackfill(args[1:])
	case "recognition":
		return runRecognition(args[1:])
	case "device-fingerprint":
		return runDeviceFingerprint(args[1:])
	case "device-signal":
		return runDeviceSignal(args[1:])
	case "router-prober":
		return runRouterProber(args[1:])
	case "inventory-audit":
		// The audit compared the retired trigger-driven projection with a reference rebuild.
		// The endpoint state updater re-derives every row on its sweep, so there is no second
		// implementation left to compare against.
		return fmt.Errorf("inventory-audit is retired with the trigger-driven inventory projection")
	case "device-census":
		return runDeviceCensus(args[1:])
	case "router":
		return runRouter(args[1:])
	case "shared-observation-correction":
		return runSharedObservationCorrection(args[1:])
	case "application-library":
		return runApplicationLibrary(args[1:])
	case "migrate":
		return runMigrate(args[1:])
	case "version":
		fmt.Println(version)
		return nil
	case "-h", "--help", "help":
		return usageError()
	default:
		return fmt.Errorf("unknown command: %s", args[0])
	}
}

func runApplicationLibrary(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: proxy-sentinel application-library install --dir DIR --input FILE | rollback --dir DIR --version VERSION | status --dir DIR")
	}
	command := args[0]
	fs := flag.NewFlagSet("application-library "+command, flag.ContinueOnError)
	dir := fs.String("dir", "", "application library directory")
	input := fs.String("input", "", "reviewed application bundle")
	targetVersion := fs.String("version", "", "retained application version")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*dir) == "" {
		return fmt.Errorf("--dir is required")
	}
	manager, err := appdomain.OpenManager(*dir)
	if err != nil {
		return err
	}
	switch command {
	case "install":
		if strings.TrimSpace(*input) == "" {
			return fmt.Errorf("--input is required")
		}
		raw, readErr := os.ReadFile(*input)
		if readErr != nil {
			return readErr
		}
		if err = manager.Import(raw); err != nil {
			return err
		}
	case "rollback":
		if strings.TrimSpace(*targetVersion) == "" {
			return fmt.Errorf("--version is required")
		}
		if err = manager.Rollback(*targetVersion); err != nil {
			return err
		}
	case "status":
	default:
		return fmt.Errorf("unsupported application-library command %q", command)
	}
	return writeJSON(os.Stdout, manager.Status())
}

func runReadModel(args []string) error {
	if len(args) < 1 || args[0] != "run" {
		return fmt.Errorf("usage: proxy-sentinel read-model run --lane realtime|coarse|recognition|application|identity|inventory|inventory-backfill --postgres-dsn <dsn> --clickhouse-dsn <dsn>")
	}
	fs := flag.NewFlagSet("read-model run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	lane := fs.String("lane", "", "worker lane: realtime, coarse, recognition, application, identity, inventory, or inventory-backfill")
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN")
	clickhouseDSN := fs.String("clickhouse-dsn", os.Getenv("PROXY_SENTINEL_CLICKHOUSE_DSN"), "ClickHouse HTTP DSN")
	sensorID := fs.String("sensor-id", "office-30", "sensor identifier")
	identityHealthName := fs.String("identity-health-name", "identity-materializer", "identity lane runtime health record name")
	identityBackfill := fs.Bool("identity-backfill", true, "replay identity events before the worker cutover")
	identityProjectSnapshots := fs.Bool("identity-project-snapshots", true, "project completed authoritative identity snapshots")
	identityRefreshDeviceInventory := fs.Bool("identity-refresh-device-inventory", true, "refresh current device inventory from identity evidence")
	identityDeviceOnly := fs.Bool("identity-device-only", false, "materialize device events only: leases, endpoints and device profiles, without sessions or IP history")
	identitySkipHistory := fs.Bool("identity-skip-history", false, "write sessions and endpoints but no IP/MAC or access history rows")
	applicationsDir := fs.String("applications-dir", "/opt/proxy-sentinel/data/applications", "durable application library directory")
	applicationsBootstrap := fs.String("applications-bootstrap", "", "optional reviewed bootstrap application bundle used only when the library is empty")
	sharedAccessConfigPath := fs.String("shared-access-config", os.Getenv("PROXY_SENTINEL_SHARED_ACCESS_CONFIG"), "controlled shared evidence source registration (recognition lane)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *lane != "realtime" && *lane != "coarse" && *lane != "recognition" && *lane != "application" && *lane != "identity" && *lane != "inventory" && *lane != "inventory-backfill" {
		return fmt.Errorf("--lane must be realtime, coarse, recognition, application, identity, inventory, or inventory-backfill")
	}
	if *lane == "inventory-backfill" {
		// The endpoint state updater bootstraps and sweeps on its own; the separate backfill
		// lane of the retired projection has nothing to do. Stay idle without opening DB pools.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		fmt.Fprintln(os.Stderr, "inventory-backfill lane is retired; the inventory lane bootstraps endpoint state")
		<-ctx.Done()
		return nil
	}
	if strings.TrimSpace(*postgresDSN) == "" || strings.TrimSpace(*clickhouseDSN) == "" {
		return fmt.Errorf("--postgres-dsn and --clickhouse-dsn are required")
	}
	backend, err := store.NewDBStore(store.Options{Mode: store.ModeDB, SensorID: *sensorID, CollectorKind: "read-model-" + *lane, PostgresDSN: *postgresDSN, ClickHouseDSN: *clickhouseDSN, RequestTimeout: 70 * time.Second})
	if err != nil {
		return err
	}
	defer backend.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch *lane {
	case "inventory":
		backend.RunEndpointStateUpdater(ctx)
	case "inventory-backfill":
		// The endpoint state updater bootstraps and sweeps on its own; the separate backfill
		// lane of the retired projection has nothing to do. Stay idle until stopped.
		fmt.Fprintln(os.Stderr, "inventory-backfill lane is retired; the inventory lane bootstraps endpoint state")
		<-ctx.Done()
	case "realtime":
		backend.RunRealtimeReadModels(ctx)
	case "coarse":
		backend.RunActivityV3Coarse(ctx)
	case "identity":
		backend.RunIdentityMaterializerWithOptions(ctx, store.IdentityMaterializerOptions{
			HealthName:             *identityHealthName,
			Backfill:               *identityBackfill,
			ProjectSnapshots:       *identityProjectSnapshots && !*identityDeviceOnly,
			RefreshDeviceInventory: *identityRefreshDeviceInventory,
			DeviceOnly:             *identityDeviceOnly,
			SkipHistory:            *identitySkipHistory,
		})
	case "recognition":
		dir := os.Getenv("PROXY_SENTINEL_DEVICE_FINGERPRINT_DIR")
		if dir == "" {
			dir = "/opt/proxy-sentinel/data/device-fingerprints"
		}
		manager := fingerprint.NewManager(dir)
		go manager.WatchInstalled(ctx)
		if *sharedAccessConfigPath != "" {
			sharedCfg, loadErr := sharedaccess.Load(*sharedAccessConfigPath)
			if loadErr != nil {
				return fmt.Errorf("load shared access config: %w", loadErr)
			}
			backend.SetSharedBehaviorOptions(sharedCfg.SkipCaptureVerification, sharedCfg.MinDeviceBound)
		}
		backend.RunRecognitionMaterializer(ctx)
	case "application":
		service, openErr := appdomain.OpenServiceWithDefault(*applicationsDir, backend, true)
		if openErr != nil {
			return openErr
		}
		configPath := filepath.Join(*applicationsDir, "config.json")
		if _, statErr := os.Stat(configPath); os.IsNotExist(statErr) {
			config := service.Status().Config
			config.Enabled = true
			if config.HistoryIntervalMS == 0 {
				config.HistoryIntervalMS = 5000
			}
			if configureErr := service.Configure(config); configureErr != nil {
				return configureErr
			}
		}
		if service.Library.Status().Version == "" && strings.TrimSpace(*applicationsBootstrap) != "" {
			raw, readErr := os.ReadFile(*applicationsBootstrap)
			if readErr != nil {
				return fmt.Errorf("read application bootstrap bundle: %w", readErr)
			}
			if importErr := service.ChangeLibrary(raw, ""); importErr != nil {
				return fmt.Errorf("install application bootstrap bundle: %w", importErr)
			}
		}
		service.Run(ctx)
	}
	return nil
}

func runRouter(args []string) error {
	if len(args) > 0 && args[0] == "refresh-ownership" {
		return runRouterOwnershipRefresh(args[1:])
	}
	if len(args) > 0 && args[0] == "fresh-cutover" {
		return runRouterFreshCutover(args[1:])
	}
	if len(args) > 0 && args[0] == "reset-recovery" {
		return runRouterResetRecovery(args[1:])
	}
	if len(args) > 0 && args[0] == "network-backfill" {
		return runRouterNetworkBackfill(args[1:])
	}
	if len(args) < 1 || args[0] != "sample" {
		return fmt.Errorf("usage: proxy-sentinel router sample|fresh-cutover|reset-recovery|network-backfill|refresh-ownership")
	}
	fs := flag.NewFlagSet("router sample", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	interfaceName := fs.String("interface", "", "mirror interface to observe")
	duration := fs.Duration("duration", 5*time.Minute, "capture duration")
	workDir := fs.String("work-dir", "", "independent output directory")
	sensorID := fs.String("sensor-id", "router-sample", "sensor identifier")
	zeekName := fs.String("zeek-bin", "zeek", "Zeek executable")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*interfaceName) == "" || strings.TrimSpace(*workDir) == "" {
		return fmt.Errorf("--interface and --work-dir are required")
	}
	if *duration <= 0 || *duration > 24*time.Hour {
		return fmt.Errorf("--duration must be greater than zero and at most 24h")
	}
	zeekBinary, err := exec.LookPath(*zeekName)
	if err != nil {
		return fmt.Errorf("find zeek executable: %w", err)
	}
	runDir := filepath.Join(*workDir, "router-sample-"+time.Now().UTC().Format("20060102T150405Z"))
	zeekDir := filepath.Join(runDir, "zeek")
	if err := os.MkdirAll(zeekDir, 0o750); err != nil {
		return err
	}
	command := exec.Command(zeekBinary, "-i", *interfaceName, "LogAscii::use_json=T")
	command.Dir = zeekDir
	command.Stdout, command.Stderr = os.Stderr, os.Stderr
	if err := command.Start(); err != nil {
		return fmt.Errorf("start zeek capture: %w", err)
	}
	wait := make(chan error, 1)
	go func() { wait <- command.Wait() }()
	captureContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	timer := time.NewTimer(*duration)
	defer timer.Stop()
	exited := false
	select {
	case err := <-wait:
		exited = true
		if err != nil {
			return fmt.Errorf("zeek capture stopped unexpectedly: %w", err)
		}
	case <-timer.C:
		_ = command.Process.Signal(os.Interrupt)
	case <-captureContext.Done():
		_ = command.Process.Signal(os.Interrupt)
	}
	if !exited {
		select {
		case <-wait:
		case <-time.After(10 * time.Second):
			_ = command.Process.Kill()
			<-wait
		}
	}
	emptyEVE := filepath.Join(runDir, "empty-eve.json")
	if err := os.WriteFile(emptyEVE, nil, 0o640); err != nil {
		return err
	}
	zeekLogs := map[string]string{}
	for _, kind := range []string{"dhcp", "software", "conn", "dns", "http", "ssl", "x509", "mdns", "nbns", "llmnr", "lldp", "ssdp", "snmp", "ttl"} {
		path := filepath.Join(zeekDir, kind+".log")
		if _, statErr := os.Stat(path); statErr == nil {
			zeekLogs[kind] = path
		}
	}
	summary, err := shadow.Run(shadow.Options{EVEPath: emptyEVE, ZeekLogs: zeekLogs, StatePath: filepath.Join(runDir, "state.json"), OutDir: filepath.Join(runDir, "shadow"), SensorID: *sensorID, Window: 10 * time.Minute, StorageMode: "file"})
	if err != nil {
		return err
	}
	return writeJSON(os.Stdout, map[string]any{"mode": "sample_only", "shadow_mode": true, "interface": *interfaceName, "duration": duration.String(), "work_dir": runDir, "zeek_logs": zeekLogs, "router_candidates": summary.RouterAssessmentCount, "router_evidence": summary.RouterEvidenceCount, "source_distribution": summary.RouterSourceDistribution, "shadow_run": summary})
}

func runRouterFreshCutover(args []string) error {
	fs := flag.NewFlagSet("router fresh-cutover", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	sensorID := fs.String("sensor-id", "", "sensor whose old router index is canceled")
	cancelID := fs.String("cancel-id", "", "immutable cancellation audit identifier")
	cutoffText := fs.String("indexed-after", "", "fresh index cutoff in RFC3339 format")
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN")
	clickhouseDSN := fs.String("clickhouse-dsn", os.Getenv("PROXY_SENTINEL_CLICKHOUSE_DSN"), "ClickHouse HTTP DSN")
	fingerprintDir := fs.String("device-fingerprint-dir", firstEnv("PROXY_SENTINEL_DEVICE_FINGERPRINT_DIR", "/opt/proxy-sentinel/data/device-fingerprints"), "device fingerprint library directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *sensorID == "" || *cancelID == "" || *cutoffText == "" || *postgresDSN == "" || *clickhouseDSN == "" {
		return errors.New("router fresh-cutover requires sensor-id, cancel-id, indexed-after and database DSNs")
	}
	cutoff, err := time.Parse(time.RFC3339Nano, *cutoffText)
	if err != nil {
		return fmt.Errorf("parse router indexed-after: %w", err)
	}
	// 与 read-model --lane recognition 保持一致：若现场存在已安装指纹库，先加载其 router-rules.json 版本，
	// 防止 cutover 写入内嵌版本号导致 recognition-materializer 认领游标时报 rule_version 不匹配。
	loadRouterRulesForCutover(*fingerprintDir)
	// A one-off cutoff audit can still span millions of indexed rows on 184.
	// Give the range-pruned counts time to finish outside the API budget.
	backend, err := store.NewDBStore(store.Options{Mode: store.ModeDB, SensorID: *sensorID, PostgresDSN: *postgresDSN, ClickHouseDSN: *clickhouseDSN, RequestTimeout: 250 * time.Second})
	if err != nil {
		return err
	}
	defer backend.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	oldRows, err := backend.StartStreamRouterFreshCutover(ctx, *sensorID, *cancelID, cutoff)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "router fresh cutover: sensor=%s cancel_id=%s indexed_after=%s canceled_index_rows=%d\n", *sensorID, *cancelID, cutoff.UTC().Format(time.RFC3339Nano), oldRows)
	return nil
}

// loadRouterRulesForCutover 在执行 router fresh-cutover 前按需加载外置指纹库的路由器规则版本；
// 若目录为空或不存在已安装规则文件，保留二进制内嵌默认规则集。
func loadRouterRulesForCutover(dir string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return
	}
	for _, candidate := range []string{
		filepath.Join(dir, "current", "router-rules.json"),
		filepath.Join(dir, "router-rules.json"),
	} {
		raw, err := os.ReadFile(candidate)
		if err != nil || len(raw) == 0 {
			continue
		}
		if loaded, loadErr := fingerprint.LoadRouterRuleSet(raw); loadErr == nil {
			fingerprint.SetDefaultRouterRuleSet(loaded)
			return
		}
	}
}

// deriveCollectorKind names the collector that produced the configured input.
// The ingest service itself is not a capture framework, so reporting the name
// of the framework it happens to depend on would be wrong; it reports the
// dominant producer instead and leaves the caller free to override it.
func deriveCollectorKind(sources []realtime.Source) string {
	deviceSignal, suricataInput, zeekInput := false, false, false
	for _, source := range sources {
		switch {
		case source.Kind == "device-signals" || source.Kind == "shared-device-signals":
			deviceSignal = true
		case source.Kind == "suricata":
			suricataInput = true
		case strings.HasPrefix(source.Kind, "zeek-"):
			zeekInput = true
		}
	}
	switch {
	case deviceSignal:
		return "device-signal"
	case suricataInput:
		return "suricata"
	case zeekInput:
		return "zeek"
	default:
		return ""
	}
}

func runIngest(args []string) error {
	if len(args) > 0 && args[0] == "stream-cancel" {
		return streamingest.RunCancel(args[1:])
	}
	if len(args) > 0 && args[0] == "stream-retire" {
		return streamingest.RunRetire(args[1:])
	}
	if len(args) > 0 && args[0] == "stream-shared-activate" {
		return streamingest.RunSharedActivate(args[1:])
	}
	if len(args) > 0 && args[0] == "stream-shared-repair" {
		return streamingest.RunSharedRepair(args[1:])
	}
	if len(args) > 0 && args[0] == "stream-prepare" {
		return streamingest.RunPrepare(args[1:])
	}
	if len(args) > 0 && args[0] == "stream-replay-prepare" {
		return streamingest.RunReplayPrepare(args[1:])
	}
	if len(args) > 0 && args[0] == "stream-run" {
		return streamingest.Run(args[1:])
	}
	if len(args) < 1 || args[0] != "run" {
		return fmt.Errorf("usage: proxy-sentinel ingest run --eve <path> --postgres-dsn <dsn> --clickhouse-dsn <dsn>")
	}
	fs := flag.NewFlagSet("ingest run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	sensorID := fs.String("sensor-id", "office-30", "sensor identifier")
	proxyConfigFile := fs.String("proxy-protocol-config", os.Getenv("PROXY_SENTINEL_PROXY_PROTOCOL_CONFIG"), "trusted proxy producer registration file")
	zeekProxy := fs.String("zeek-proxy", os.Getenv("PROXY_SENTINEL_ZEEK_PROXY_PATH"), "Zeek proxy_transactions.log path")
	scopeFile := fs.String("capture-scope-config", "", "controlled capture scope and validity interval")
	collectorInstanceID := fs.String("collector-instance-id", os.Getenv("PROXY_SENTINEL_SURICATA_INSTANCE_ID"), "Suricata boot identifier; change on collector restart")
	zeekInstanceID := fs.String("zeek-collector-instance-id", os.Getenv("PROXY_SENTINEL_ZEEK_INSTANCE_ID"), "Zeek boot identifier; defaults to collector-instance-id")
	evePath := fs.String("eve", "", "Suricata EVE JSON path")
	zeekIoT := fs.String("zeek-iot", os.Getenv("PROXY_SENTINEL_ZEEK_IOT_PATH"), "candidate-scoped Zeek iot_metadata.log")
	zeekDHCP := fs.String("zeek-dhcp", "", "Zeek DHCP log path")
	zeekSoftware := fs.String("zeek-software", "", "Zeek software log path")
	zeekMDNS := fs.String("zeek-mdns", "", "Zeek mDNS device-signal log path")
	zeekNBNS := fs.String("zeek-nbns", "", "Zeek NBNS device-signal log path")
	zeekLLMNR := fs.String("zeek-llmnr", "", "Zeek LLMNR device-signal log path")
	zeekTTL := fs.String("zeek-ttl", "", "Zeek TTL device-signal log path")
	zeekConn := fs.String("zeek-conn", "", "Zeek conn.log path")
	zeekDNS := fs.String("zeek-dns", "", "Zeek dns.log path")
	zeekHTTP := fs.String("zeek-http", "", "Zeek http.log path")
	zeekHTTPDevice := fs.String("zeek-http-device", "", "Zeek http-device.log path (response Server/title from LAN devices)")
	zeekSSL := fs.String("zeek-ssl", "", "Zeek ssl.log path")
	zeekX509 := fs.String("zeek-x509", "", "Zeek x509.log path")
	zeekLLDP := fs.String("zeek-lldp", "", "Zeek lldp.log path")
	zeekSSDP := fs.String("zeek-ssdp", "", "Zeek ssdp.log path")
	zeekSNMP := fs.String("zeek-snmp", "", "Zeek sanitized snmp.log path")
	zeekSIP := fs.String("zeek-sip", os.Getenv("PROXY_SENTINEL_ZEEK_SIP_PATH"), "Zeek sip.log path (device User-Agent evidence)")
	zeekSIPServer := fs.String("zeek-sip-server", os.Getenv("PROXY_SENTINEL_ZEEK_SIP_SERVER_PATH"), "Zeek sip_server.log path (response Server header evidence)")
	zeekRTSPDevice := fs.String("zeek-rtsp-device", os.Getenv("PROXY_SENTINEL_ZEEK_RTSP_DEVICE_PATH"), "Zeek rtsp_device.log path (RTSP client/responder identity)")
	deviceSignals := fs.String("device-signals", "", "normalized TTL/device signal JSONL path")
	handshakeSignals := fs.String("handshake-signals", "", "TLS ClientHello and HTTP request handshake summary JSONL path")
	routerProbeSignals := fs.String("router-probe-signals", "", "active router HTTP management probe normalized event JSONL path")
	sharedDeviceSignals := fs.String("shared-device-signals", "", "payload-free TCP SYN/TTL shared-access signal JSONL path")
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN")
	clickhouseDSN := fs.String("clickhouse-dsn", os.Getenv("PROXY_SENTINEL_CLICKHOUSE_DSN"), "ClickHouse HTTP DSN")
	interval := fs.Duration("poll-interval", 5*time.Second, "source polling interval")
	maxBatchBytes := fs.Int64("max-batch-bytes", 8<<20, "maximum source bytes per committed batch")
	storeTimeout := fs.Duration("store-timeout", 2*time.Minute, "storage operation timeout")
	heartbeat := fs.Duration("heartbeat-interval", 30*time.Second, "source heartbeat interval")
	alertLagBytes := fs.Int64("alert-lag-bytes", 64<<20, "webhook threshold for source lag bytes")
	alertBadRate := fs.Float64("alert-bad-line-rate", 0.01, "webhook threshold for malformed line ratio")
	alertWebhook := fs.String("alert-webhook", os.Getenv("PROXY_SENTINEL_INGEST_ALERT_WEBHOOK"), "optional generic ingest alert webhook")
	collectorKind := fs.String("collector-kind", os.Getenv("PROXY_SENTINEL_COLLECTOR_KIND"), "collector that produced the ingested input; derived from the enabled sources when empty")
	collectorInterface := fs.String("collector-interface", os.Getenv("PROXY_SENTINEL_COLLECTOR_INTERFACE"), "capture interface registered for this sensor; empty when this process does not own a NIC")
	collectorVersion := fs.String("collector-version", firstEnv("PROXY_SENTINEL_COLLECTOR_VERSION", version), "collector build version registered for this sensor")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *postgresDSN == "" || *clickhouseDSN == "" {
		return fmt.Errorf("--postgres-dsn and --clickhouse-dsn are required")
	}
	captureScope, err := normalized.LoadCaptureScope(*scopeFile)
	if err != nil {
		return err
	}
	proxyConfig, err := proxyprotocol.Load(*proxyConfigFile)
	if err != nil {
		return err
	}
	if *zeekInstanceID == "" {
		*zeekInstanceID = *collectorInstanceID
	}
	sources := []realtime.Source{}
	for _, source := range []realtime.Source{
		{Kind: "suricata", Path: *evePath, CollectorInstanceID: *collectorInstanceID, ProxyProducer: proxyConfig.Producer(*sensorID, "suricata", *collectorInstanceID)},
		{Kind: "zeek-proxy", Path: *zeekProxy, CollectorInstanceID: *zeekInstanceID, ProxyProducer: proxyConfig.Producer(*sensorID, "zeek", *zeekInstanceID)},
		{Kind: "zeek-iot", Path: *zeekIoT},
		{Kind: "zeek-dhcp", Path: *zeekDHCP},
		{Kind: "zeek-software", Path: *zeekSoftware},
		{Kind: "zeek-mdns", Path: *zeekMDNS},
		{Kind: "zeek-nbns", Path: *zeekNBNS},
		{Kind: "zeek-llmnr", Path: *zeekLLMNR},
		{Kind: "zeek-ttl", Path: *zeekTTL},
		{Kind: "zeek-conn", Path: *zeekConn},
		{Kind: "zeek-dns", Path: *zeekDNS},
		{Kind: "zeek-http", Path: *zeekHTTP},
		{Kind: "zeek-http-device", Path: *zeekHTTPDevice},
		{Kind: "zeek-ssl", Path: *zeekSSL},
		{Kind: "zeek-x509", Path: *zeekX509},
		{Kind: "zeek-lldp", Path: *zeekLLDP, Optional: true},
		{Kind: "zeek-ssdp", Path: *zeekSSDP, Optional: true},
		{Kind: "zeek-snmp", Path: *zeekSNMP},
		{Kind: "zeek-sip", Path: *zeekSIP},
		{Kind: "zeek-sip-server", Path: *zeekSIPServer},
		{Kind: "zeek-rtsp-device", Path: *zeekRTSPDevice, Optional: true},
		{Kind: "device-signals", Path: *deviceSignals},
		{Kind: "device-signals", Path: *handshakeSignals},
		{Kind: "device-signals", Path: *routerProbeSignals},
		{Kind: "shared-device-signals", Path: *sharedDeviceSignals},
	} {
		if source.Path != "" {
			source.CaptureScope = captureScope
			if strings.HasPrefix(source.Kind, "zeek-") {
				source.CollectorInstanceID = *zeekInstanceID
			}
			sources = append(sources, source)
		}
	}
	if len(sources) == 0 {
		return fmt.Errorf("at least one of --eve, --zeek-dhcp or --zeek-software is required")
	}
	guardStore, err := store.NewPostgresStore(store.PostgresOptions{DSN: *postgresDSN, SensorID: *sensorID})
	if err != nil {
		return err
	}
	guardCtx, guardCancel := context.WithTimeout(context.Background(), 5*time.Second)
	owners, guardErr := guardStore.ActiveStreamSourceCutovers(guardCtx)
	guardCancel()
	_ = guardStore.Close()
	if guardErr != nil {
		return fmt.Errorf("verify legacy source ownership: %w", guardErr)
	}
	sources, transferred, err := filterLegacyStreamOwnedSources(*sensorID, sources, owners)
	if err != nil {
		return err
	}
	for _, source := range transferred {
		fmt.Fprintf(os.Stderr, "legacy ingest source transferred to audited stream owner: kind=%s path=%s\n", source.Kind, source.Path)
	}
	if len(sources) == 0 {
		return errors.New("all configured ingest sources have active stream owners; stop the legacy ingest service")
	}
	kind := strings.TrimSpace(*collectorKind)
	if kind == "" {
		kind = deriveCollectorKind(sources)
	}
	// The ingest service reads normalized files and owns no NIC, so it reports
	// the interface the device-signal capture recorded in the records it
	// ingests. An explicit flag or environment value always wins.
	iface := strings.TrimSpace(*collectorInterface)
	if iface == "" {
		for _, path := range []string{*deviceSignals, *sharedDeviceSignals} {
			if iface = devicesignal.ObservedInterface(path); iface != "" {
				break
			}
		}
	}
	backend, err := store.NewDBStore(store.Options{Mode: store.ModeDB, SensorID: *sensorID, CollectorKind: kind, CollectorVer: *collectorVersion, InterfaceName: iface, PostgresDSN: *postgresDSN, ClickHouseDSN: *clickhouseDSN, RequestTimeout: *storeTimeout})
	if err != nil {
		return err
	}
	defer backend.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return realtime.Run(ctx, backend, realtime.Options{SensorID: *sensorID, Sources: sources, PollInterval: *interval, MaxBatchBytes: *maxBatchBytes, StoreTimeout: *storeTimeout, AlertWebhook: *alertWebhook, Heartbeat: *heartbeat, AlertLagBytes: *alertLagBytes, AlertBadRate: *alertBadRate})
}

func runDeviceSignal(args []string) error {
	if len(args) < 1 || args[0] != "run" {
		return fmt.Errorf("usage: proxy-sentinel device-signal run --interface <name> --output <path>")
	}
	fs := flag.NewFlagSet("device-signal run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	scopeFile := fs.String("capture-scope-config", "", "controlled capture scope and validity interval")
	instanceID := fs.String("collector-instance-id", "", "packet collector process instance")
	interfaceName := fs.String("interface", "", "capture interface or comma-separated list of mirror interfaces (e.g. eth1,eth2)")
	output := fs.String("output", "", "normalized device signal JSONL output")
	sensorID := fs.String("sensor-id", "office-30", "sensor identifier")
	bucket := fs.Duration("bucket", 5*time.Second, "aggregation bucket")
	stateLiveness := fs.Duration("state-liveness", 5*time.Minute, "rewrite an unchanged device state at most this often; 0 rewrites every key every bucket")
	routerProtocolsOnly := fs.Bool("router-protocols-only", false, "attach the bounded router/discovery protocol BPF before capture")
	sharedSignalsOnly := fs.Bool("shared-signals-only", false, "capture only payload-free initial TCP SYN metadata for shared-access analysis")
	handshakeOnly := fs.Bool("handshake-only", false, "capture only TLS ClientHello SNI/ALPN and HTTP request Host/User-Agent summaries")
	flowSYNOnly := fs.Bool("flow-syn-only", false, "capture bounded TCP initial SYN and matched reverse SYN-ACK destination-port clues")
	multiSocket := fs.Bool("multi-socket", false, "run multiple isolated BPF capture sockets inside one unified process")
	modesRaw := fs.String("modes", "router,shared,handshake,flow-syn", "comma-separated capture modes for --multi-socket (router,shared,handshake,flow-syn)")
	outputDir := fs.String("output-dir", "", "output directory for per-mode JSONL files when --multi-socket is enabled")
	modeBucketsRaw := fs.String("mode-buckets", "", "optional per-mode aggregation buckets for --multi-socket (e.g. router=5s,shared=60s,handshake=30s,flow-syn=30s)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	captureScope, err := normalized.LoadCaptureScope(*scopeFile)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	opts := devicesignal.Options{CaptureScope: captureScope, CollectorInstanceID: *instanceID, Interface: *interfaceName, Output: *output, SensorID: *sensorID, Bucket: *bucket, StateLiveness: *stateLiveness, RouterProtocolsOnly: *routerProtocolsOnly, SharedSignalsOnly: *sharedSignalsOnly, HandshakeOnly: *handshakeOnly, FlowSYNOnly: *flowSYNOnly}
	needsHandshakePriority := opts.HandshakeOnly
	var parsedModes []devicesignal.CaptureMode
	var parsedBuckets map[devicesignal.CaptureMode]time.Duration
	if *multiSocket {
		parsedModes, err = devicesignal.ParseCaptureModes(*modesRaw)
		if err != nil {
			return err
		}
		parsedBuckets, err = devicesignal.ParseModeBuckets(*modeBucketsRaw)
		if err != nil {
			return err
		}
		for _, m := range parsedModes {
			if m == devicesignal.ModeHandshake {
				needsHandshakePriority = true
				break
			}
		}
	}
	if needsHandshakePriority && os.Getenv("PROXY_SENTINEL_HANDSHAKE_CAPTURE_V2") == "true" && captureScope != nil && captureScope.SensorID == *sensorID {
		if dsn := os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"); dsn != "" {
			pg, err := store.NewPostgresStore(store.PostgresOptions{DSN: dsn})
			if err != nil {
				return err
			}
			defer pg.Close()
			var stopPriority func()
			opts.AuthenticatedRouters, stopPriority = startHandshakeRouterPriority(ctx, captureScope, 30*time.Second, pg.AuthenticatedRouterSamplingKeys)
			defer stopPriority()
		}
	}
	if *multiSocket {
		return devicesignal.RunMultiSocket(ctx, devicesignal.MultiSocketOptions{
			Base:            opts,
			OutputDir:       *outputDir,
			Modes:           parsedModes,
			BucketOverrides: parsedBuckets,
		}, nil)
	}
	return devicesignal.Run(ctx, opts)
}

func runRouterProber(args []string) error {
	if len(args) < 1 || args[0] != "run" {
		return fmt.Errorf("usage: proxy-sentinel router-prober run --postgres-dsn <dsn> --output <path> --capture-scope-config <path> [--sensor-id <id>]")
	}
	fs := flag.NewFlagSet("router-prober run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN")
	output := fs.String("output", "", "normalized event JSONL output path")
	sensorID := fs.String("sensor-id", "office-30", "sensor identifier")
	scopeFile := fs.String("capture-scope-config", os.Getenv("PROXY_SENTINEL_CAPTURE_SCOPE_CONFIG"), "registered capture scope")
	interfaceName := fs.String("controlled-interface", "", "operator-verified source interface")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*postgresDSN) == "" {
		return fmt.Errorf("--postgres-dsn is required")
	}
	if strings.TrimSpace(*output) == "" {
		return fmt.Errorf("--output is required")
	}
	if *scopeFile == "" {
		return fmt.Errorf("--capture-scope-config is required")
	}
	scope, err := normalized.LoadCaptureScope(*scopeFile)
	if err != nil {
		return err
	}
	if scope == nil {
		return fmt.Errorf("router prober requires a capture scope")
	}
	if *interfaceName == "" {
		*interfaceName = scope.InterfaceName
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = routerprober.Run(ctx, routerprober.Config{
		PostgresDSN:  *postgresDSN,
		SensorID:     *sensorID,
		OutputPath:   *output,
		CaptureScope: scope,
		Interface:    *interfaceName,
	})
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return nil
	}
	return err
}

// runDeviceCensus prints the passive device census for one sensor. It is
// read-only: it never writes events, profiles or actions, so it can run
// repeatedly during field sampling.
func runDeviceCensus(args []string) error {
	fs := flag.NewFlagSet("device-census", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	sensorID := fs.String("sensor-id", "office-30", "sensor identifier")
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN")
	clickhouseDSN := fs.String("clickhouse-dsn", os.Getenv("PROXY_SENTINEL_CLICKHOUSE_DSN"), "ClickHouse HTTP DSN")
	window := fs.Duration("window", 24*time.Hour, "observation window")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*postgresDSN) == "" || strings.TrimSpace(*clickhouseDSN) == "" {
		return fmt.Errorf("--postgres-dsn and --clickhouse-dsn are required")
	}
	backend, err := store.NewDBStore(store.Options{Mode: store.ModeDB, SensorID: *sensorID, CollectorKind: "device-census", PostgresDSN: *postgresDSN, ClickHouseDSN: *clickhouseDSN, RequestTimeout: 2 * time.Minute})
	if err != nil {
		return err
	}
	defer backend.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	census, err := backend.GetDeviceCensus(ctx, *window)
	if err != nil {
		return err
	}
	for _, item := range census.Errors {
		fmt.Fprintf(os.Stderr, "warning: %s\n", item)
	}
	if *asJSON {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(census)
	}
	recognition := census.Recognition
	fmt.Printf("传感器 %s · 窗口 %d 秒 · %s\n", census.SensorID, census.WindowSeconds, census.AsOf)
	fmt.Printf("镜像可见设备：MAC %d · 源地址 %d · 持有效租约 %d\n", census.ObservedMACs, census.ObservedIPs, census.LeasedDevices)
	fmt.Printf("终端画像 %d · MAC 归属率 %.1f%% · 事件 endpoint_id 归属率 %.1f%%\n",
		recognition.TotalEndpoints, recognition.MACAttributionRate*100, recognition.EventAttributionRate*100)
	keys := []string{"vendor", "brand", "model", "device_type", "os_family"}
	for _, key := range keys {
		item := recognition.Coverage[key]
		fmt.Printf("  %-11s %5d / %d (%.1f%%)\n", key, item.Known, recognition.TotalEndpoints, item.Rate*100)
	}
	if len(recognition.Observability) > 0 {
		fmt.Println("按来源可见性（近 24 小时）：")
		for _, item := range recognition.Observability {
			fmt.Printf("  %-16s 事件 %9d · 带 MAC %9d\n", item.SourceEventType, item.EventCount, item.MACAttributedCount)
		}
	}
	return nil
}

func runMigrate(args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN (defaults to PROXY_SENTINEL_POSTGRES_DSN)")
	clickhouseDSN := fs.String("clickhouse-dsn", os.Getenv("PROXY_SENTINEL_CLICKHOUSE_DSN"), "ClickHouse HTTP DSN (defaults to PROXY_SENTINEL_CLICKHOUSE_DSN)")
	postgresDir := fs.String("postgres-dir", "migrations/postgres", "PostgreSQL migration directory")
	clickhouseDir := fs.String("clickhouse-dir", "migrations/clickhouse", "ClickHouse migration directory")
	backfill := fs.Bool("backfill-application-read-model", false, "resume bounded latest-event read-model backfill after migration")
	migrationTimeout := fs.Duration("timeout", 5*time.Minute, "migration and resumable read-model backfill deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *migrationTimeout)
	defer cancel()
	postgres, err := store.ApplyPostgresMigrations(ctx, *postgresDSN, *postgresDir)
	if err != nil {
		return fmt.Errorf("PostgreSQL migration failed: %w", err)
	}
	clickhouse, err := store.ApplyClickHouseMigrations(ctx, *clickhouseDSN, *clickhouseDir)
	if err != nil {
		return fmt.Errorf("ClickHouse migration failed: %w", err)
	}
	if *backfill {
		if err := store.BackfillApplicationReadModel(ctx, *postgresDSN, *clickhouseDSN); err != nil {
			return err
		}
	}
	return writeJSON(os.Stdout, map[string]any{"postgres": postgres, "clickhouse": clickhouse})
}

func runDeviceFingerprint(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: proxy-sentinel device-fingerprint <build|build-embedded|extend|refresh|ieee-refresh|fingerbank-refresh|upgrade-v7|verify|install>")
	}
	switch args[0] {
	case "ieee-refresh":
		fs := flag.NewFlagSet("device-fingerprint ieee-refresh", flag.ContinueOnError)
		basePath := fs.String("base", "", "verified current v6 bundle")
		maLPath := fs.String("ma-l", "", "official IEEE MA-L CSV")
		maMPath := fs.String("ma-m", "", "official IEEE MA-M CSV")
		maSPath := fs.String("ma-s", "", "official IEEE MA-S CSV")
		output := fs.String("output", "", "refreshed v6 bundle")
		version := fs.String("version", "", "new version")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *basePath == "" || *maLPath == "" || *maMPath == "" || *maSPath == "" || *output == "" || *version == "" {
			return fmt.Errorf("--base, --ma-l, --ma-m, --ma-s, --output and --version are required")
		}
		paths := []string{*basePath, *maLPath, *maMPath, *maSPath}
		inputs := make([][]byte, len(paths))
		for i, path := range paths {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			inputs[i] = data
		}
		manifest, err := fingerprint.RefreshOfficialIEEEBundle(inputs[0], inputs[1:], *output, *version, time.Now())
		if err != nil {
			return err
		}
		fmt.Printf("refreshed IEEE OUI bundle: %s\n", manifest.Version)
		return nil
	case "upgrade-v7":
		fs := flag.NewFlagSet("device-fingerprint upgrade-v7", flag.ContinueOnError)
		basePath := fs.String("base", "", "verified v6 bundle")
		output := fs.String("output", "", "new v7 bundle")
		version := fs.String("version", "", "new version")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *basePath == "" || *output == "" || *version == "" {
			return fmt.Errorf("--base, --output and --version are required")
		}
		baseData, err := os.ReadFile(*basePath)
		if err != nil {
			return err
		}
		manifest, err := fingerprint.BuildV7Bundle(baseData, *output, *version, time.Now())
		if err != nil {
			return err
		}
		fmt.Printf("upgraded offline bundle: %s\n", manifest.Version)
		return nil
	case "refresh":
		fs := flag.NewFlagSet("device-fingerprint refresh", flag.ContinueOnError)
		basePath := fs.String("base", "", "verified current v6 bundle")
		ieeePath := fs.String("ieee-base", "", "verified v6 bundle containing the retained IEEE OUI registry")
		output := fs.String("output", "", "refreshed v6 bundle")
		version := fs.String("version", "", "new version")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *basePath == "" || *ieeePath == "" || *output == "" || *version == "" {
			return fmt.Errorf("--base, --ieee-base, --output and --version are required")
		}
		baseData, err := os.ReadFile(*basePath)
		if err != nil {
			return err
		}
		ieeeData, err := os.ReadFile(*ieeePath)
		if err != nil {
			return err
		}
		manifest, err := fingerprint.RefreshOfflineBundle(baseData, ieeeData, *output, *version, time.Now())
		if err != nil {
			return err
		}
		fmt.Printf("refreshed offline bundle: %s\n", manifest.Version)
		return nil
	case "extend":
		fs := flag.NewFlagSet("device-fingerprint extend", flag.ContinueOnError)
		base := fs.String("base", "", "verified prior offline tar.gz bundle")
		output := fs.String("output", "", "new v6 bundle")
		version := fs.String("version", "", "new version")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *base == "" || *output == "" {
			return fmt.Errorf("--base and --output are required")
		}
		raw, err := os.ReadFile(*base)
		if err != nil {
			return err
		}
		manifest, err := fingerprint.ExtendOfflineBundle(raw, *output, *version, time.Now())
		if err != nil {
			return err
		}
		fmt.Printf("extended offline bundle: %s\n", manifest.Version)
		return nil
	case "build-embedded":
		fs := flag.NewFlagSet("device-fingerprint build-embedded", flag.ContinueOnError)
		output := fs.String("output", "", "output .tar.gz bundle")
		bundleVersion := fs.String("version", "", "bundle version")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *output == "" {
			return fmt.Errorf("--output is required")
		}
		manifest, err := fingerprint.BuildEmbeddedBundle(*output, *bundleVersion, time.Now())
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "embedded device fingerprint bundle built: version=%s output=%s\n", manifest.Version, *output)
		return nil
	case "build":
		fs := flag.NewFlagSet("device-fingerprint build", flag.ContinueOnError)
		output := fs.String("output", "", "output .tar.gz bundle")
		uapSHA := fs.String("uap-sha", "", "optional pinned uap-core commit SHA")
		nextDNSSHA := fs.String("nextdns-sha", "", "optional pinned NextDNS domain-list commit SHA")
		hageziSHA := fs.String("hagezi-sha", "", "optional pinned HaGeZi native tracker commit SHA")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *output == "" {
			return fmt.Errorf("--output is required")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		manifest, err := fingerprint.BuildOfflineBundle(ctx, *output, fingerprint.BuildOptions{UAPSHA: *uapSHA, NextDNSSHA: *nextDNSSHA, HaGeZiSHA: *hageziSHA})
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "device fingerprint bundle built: version=%s output=%s\n", manifest.Version, *output)
		return nil
	case "fingerbank-refresh":
		fs := flag.NewFlagSet("device-fingerprint fingerbank-refresh", flag.ContinueOnError)
		rawPath := fs.String("raw", "", "extracted fingerbank raw records JSON")
		basePath := fs.String("base", "", "verified base bundle to update")
		jsonOut := fs.String("json-out", "", "write the compiled fingerbank-dhcp.json here")
		statsOut := fs.String("stats-out", "", "write compile statistics here")
		output := fs.String("output", "", "write the refreshed bundle here")
		version := fs.String("version", "", "new bundle version")
		sourceVersion := fs.String("source-version", "", "fingerbank snapshot version label")
		sourceURL := fs.String("source-url", "https://api.fingerbank.org/api/v2/download/db", "fingerbank snapshot URL")
		sourceLicense := fs.String("source-license", "ODbL-1.0/DbCL-1.0", "fingerbank source license declaration")
		noticePath := fs.String("notice", "", "optional replacement licenses/NOTICE.txt")
		minRules := fs.Int("min-rules", 0, "minimum compiled rules (0 uses the built-in guard)")
		maxUnmapped := fs.Float64("max-unmapped-rate", 0, "maximum unmapped rule rate (0 uses the built-in guard)")
		minScore := fs.Float64("min-score", 0, "drop interrogate rows below this Fingerbank score (0 uses 30)")
		maxConfidence := fs.Float64("max-confidence", 0, "cap rule confidence so project rules can win (0 uses 0.9)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *rawPath == "" {
			return fmt.Errorf("--raw is required")
		}
		raw, err := os.ReadFile(*rawPath)
		if err != nil {
			return err
		}
		compiled, stats, err := fingerprint.CompileFingerbankSnapshot(raw, fingerprint.FingerbankCompileOptions{MinRules: *minRules, MaxUnmappedRate: *maxUnmapped, MinScore: *minScore, MaxConfidence: *maxConfidence})
		if err != nil {
			return err
		}
		if *statsOut != "" {
			encoded, marshalErr := json.MarshalIndent(stats, "", "  ")
			if marshalErr != nil {
				return marshalErr
			}
			if writeErr := os.WriteFile(*statsOut, append(encoded, '\n'), 0o640); writeErr != nil {
				return writeErr
			}
		}
		if *jsonOut != "" {
			if writeErr := os.WriteFile(*jsonOut, compiled, 0o640); writeErr != nil {
				return writeErr
			}
		}
		if *output == "" {
			return writeJSON(os.Stdout, stats)
		}
		if *basePath == "" || *version == "" || *sourceVersion == "" {
			return fmt.Errorf("--base, --version and --source-version are required with --output")
		}
		baseData, err := os.ReadFile(*basePath)
		if err != nil {
			return err
		}
		var notice []byte
		if *noticePath != "" {
			notice, err = os.ReadFile(*noticePath)
			if err != nil {
				return err
			}
		}
		manifest, err := fingerprint.ReplaceFingerbankSnapshot(baseData, compiled, fingerprint.FingerbankReplaceOptions{
			Output:        *output,
			Version:       *version,
			SourceVersion: *sourceVersion,
			SourceURL:     *sourceURL,
			SourceLicense: *sourceLicense,
			Notice:        notice,
			Now:           time.Now(),
		})
		if err != nil {
			return err
		}
		return writeJSON(os.Stdout, map[string]any{"manifest": manifest, "stats": stats})
	case "verify":
		fs := flag.NewFlagSet("device-fingerprint verify", flag.ContinueOnError)
		bundlePath := fs.String("bundle", "", "bundle path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *bundlePath == "" {
			return fmt.Errorf("--bundle is required")
		}
		bundle, err := fingerprint.VerifyBundleFile(*bundlePath)
		if err != nil {
			return err
		}
		return writeJSON(os.Stdout, bundle.Manifest)
	case "install":
		fs := flag.NewFlagSet("device-fingerprint install", flag.ContinueOnError)
		bundlePath := fs.String("bundle", "", "bundle path")
		dir := fs.String("dir", "", "target fingerprint directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *bundlePath == "" || *dir == "" {
			return fmt.Errorf("--bundle and --dir are required")
		}
		data, err := os.ReadFile(*bundlePath)
		if err != nil {
			return err
		}
		manager := fingerprint.NewManager(*dir)
		manager.SetOffline(true)
		status, err := manager.Import(data)
		if err != nil {
			return err
		}
		return writeJSON(os.Stdout, status)
	default:
		return fmt.Errorf("unknown device-fingerprint command: %s", args[0])
	}
}

func runBackfill(args []string) error {
	if len(args) < 1 || args[0] != "identity" {
		return fmt.Errorf("usage: proxy-sentinel backfill identity --postgres-dsn <dsn> --clickhouse-dsn <dsn> [--sensor-id office-30] [--window 7d]")
	}
	fs := flag.NewFlagSet("backfill identity", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN")
	clickhouseDSN := fs.String("clickhouse-dsn", os.Getenv("PROXY_SENTINEL_CLICKHOUSE_DSN"), "ClickHouse HTTP DSN")
	sensorID := fs.String("sensor-id", "office-30", "sensor identifier")
	window := fs.String("window", "7d", "retained event window")
	limit := fs.Int("limit", 50000, "maximum normalized device events to backfill")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *postgresDSN == "" || *clickhouseDSN == "" {
		return fmt.Errorf("--postgres-dsn and --clickhouse-dsn are required")
	}
	if *limit < 1 {
		return fmt.Errorf("--limit must be greater than zero")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	clickhouseStore, err := store.NewClickHouseStore(store.ClickHouseOptions{DSN: *clickhouseDSN})
	if err != nil {
		return err
	}
	events, err := clickhouseStore.ListEventSamples(ctx, store.Query{
		Level:    "device",
		SensorID: *sensorID,
		Window:   *window,
		Limit:    *limit,
	})
	if err != nil {
		return fmt.Errorf("read retained device events: %w", err)
	}
	postgresStore, err := store.NewPostgresStore(store.PostgresOptions{DSN: *postgresDSN, SensorID: *sensorID})
	if err != nil {
		return err
	}
	defer postgresStore.Close()
	if err := postgresStore.WriteIdentityEvents(ctx, events); err != nil {
		return fmt.Errorf("materialize retained device identities: %w", err)
	}
	state := store.BuildIdentityState(events)
	fmt.Fprintf(os.Stderr, "identity backfill: events=%d endpoints=%d ip_mac_history=%d\n", len(events), len(state.Endpoints), len(state.IPMACHistory))
	return nil
}

func runAdapter(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing adapter name")
	}

	switch args[0] {
	case "suricata":
		return runSuricataAdapter(args[1:])
	case "zeek":
		return runZeekAdapter(args[1:])
	case "identity":
		return runIdentityAdapter(args[1:])
	default:
		return fmt.Errorf("unknown adapter: %s", args[0])
	}
}

func runSuricataAdapter(args []string) error {
	fs := flag.NewFlagSet("adapter suricata", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	scopeFile := fs.String("capture-scope-config", "", "controlled capture scope and validity interval")
	input := fs.String("input", "", "Suricata EVE JSONL input path, or - for stdin")
	output := fs.String("output", "", "normalized JSONL output path, or - for stdout")
	proxyConfigFile := fs.String("proxy-protocol-config", "", "trusted proxy producer registration file")
	instanceID := fs.String("collector-instance-id", "", "collector boot identifier; required for application connection metering")
	sensorID := fs.String("sensor-id", "", "optional sensor identifier")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" {
		return fmt.Errorf("--input is required")
	}
	if *output == "" {
		return fmt.Errorf("--output is required")
	}

	captureScope, err := normalized.LoadCaptureScope(*scopeFile)
	if err != nil {
		return err
	}
	proxyConfig, err := proxyprotocol.Load(*proxyConfigFile)
	if err != nil {
		return err
	}
	stats, err := suricata.ConvertFiles(*input, *output, suricata.Options{CaptureScope: captureScope, SensorID: *sensorID, CollectorInstanceID: *instanceID, ProxyProducer: proxyConfig.Producer(*sensorID, "suricata", *instanceID)})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "suricata adapter: read=%d emitted=%d skipped=%d malformed=%d\n", stats.Read, stats.Emitted, stats.Skipped, stats.Malformed)
	return nil
}

func runZeekAdapter(args []string) error {
	fs := flag.NewFlagSet("adapter zeek", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	scopeFile := fs.String("capture-scope-config", "", "controlled capture scope and validity interval")
	input := fs.String("input", "", "Zeek dhcp.log or software.log input path, or - for stdin")
	output := fs.String("output", "", "normalized JSONL output path, or - for stdout")
	sensorID := fs.String("sensor-id", "", "optional sensor identifier")
	proxyConfigFile := fs.String("proxy-protocol-config", "", "trusted proxy producer registration file")
	instanceID := fs.String("collector-instance-id", "", "collector boot identifier")
	logKind := fs.String("log-kind", "", "optional dhcp, software, conn, dns, http, ssl, x509, lldp, ssdp, snmp, mdns, nbns, llmnr or ttl log kind")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" {
		return fmt.Errorf("--input is required")
	}
	if *output == "" {
		return fmt.Errorf("--output is required")
	}

	captureScope, err := normalized.LoadCaptureScope(*scopeFile)
	if err != nil {
		return err
	}
	proxyConfig, err := proxyprotocol.Load(*proxyConfigFile)
	if err != nil {
		return err
	}
	stats, err := zeek.ConvertFiles(*input, *output, zeek.Options{CaptureScope: captureScope, SensorID: *sensorID, LogKind: *logKind, CollectorInstanceID: *instanceID, ProxyProducer: proxyConfig.Producer(*sensorID, "zeek", *instanceID)})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "zeek adapter: read=%d emitted=%d skipped=%d malformed=%d\n", stats.Read, stats.Emitted, stats.Skipped, stats.Malformed)
	return nil
}

func runIdentityAdapter(args []string) error {
	fs := flag.NewFlagSet("adapter identity", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	input := fs.String("input", "", "identity JSONL/CSV input path, or - for stdin")
	output := fs.String("output", "", "normalized JSONL output path, or - for stdout")
	sensorID := fs.String("sensor-id", "", "optional sensor identifier")
	source := fs.String("source", "", "identity source name, for example radius, portal, dot1x, dhcp, switch, ac")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" {
		return fmt.Errorf("--input is required")
	}
	if *output == "" {
		return fmt.Errorf("--output is required")
	}

	in, closeInput, err := openInput(*input)
	if err != nil {
		return err
	}
	defer closeInput()
	out, closeOutput, err := openOutput(*output)
	if err != nil {
		return err
	}
	defer closeOutput()
	stats, err := identity.Convert(in, out, identity.Options{SensorID: *sensorID, Source: *source})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "identity adapter: read=%d emitted=%d skipped=%d malformed=%d\n", stats.Read, stats.Emitted, stats.Skipped, stats.Malformed)
	return nil
}

func runReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	input := fs.String("input", "", "normalized JSONL input path, or - for stdin")
	output := fs.String("output", "-", "replay summary JSON output path, or - for stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" {
		return fmt.Errorf("--input is required")
	}

	summary, err := replay.AnalyzeFiles(*input, *output, replay.Options{})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "replay: read=%d accepted=%d duplicate=%d skipped=%d malformed=%d ips=%d\n",
		summary.Stats.Read,
		summary.Stats.Accepted,
		summary.Stats.Duplicate,
		summary.Stats.Skipped,
		summary.Stats.Malformed,
		len(summary.Windows),
	)
	return nil
}

func runEvidence(args []string) error {
	fs := flag.NewFlagSet("evidence", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	input := fs.String("input", "", "normalized JSONL input path, or - for stdin")
	output := fs.String("output", "-", "evidence JSON output path, or - for stdout")
	window := fs.Duration("window", 10*time.Minute, "evidence window, for example 10m or 1h")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" {
		return fmt.Errorf("--input is required")
	}

	result, err := evidence.AnalyzeFiles(*input, *output, evidence.Options{Window: *window})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "evidence: read=%d accepted=%d duplicate=%d skipped=%d malformed=%d evidence=%d\n",
		result.Stats.Read,
		result.Stats.Accepted,
		result.Stats.Duplicate,
		result.Stats.Skipped,
		result.Stats.Malformed,
		len(result.Evidence),
	)
	return nil
}

func runRisk(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing risk command")
	}
	switch args[0] {
	case "inspect":
		return runRiskInspect(args[1:])
	case "batch":
		return runRiskBatch(args[1:])
	case "list":
		return runRiskList(args[1:])
	case "recalculate":
		return runRiskRecalculate(args[1:])
	case "materialize":
		return runRiskMaterialize(args[1:])
	case "fresh-cutover":
		return runRiskFreshCutover(args[1:])
	default:
		return fmt.Errorf("unknown risk command: %s", args[0])
	}
}

func runRiskFreshCutover(args []string) error {
	fs := flag.NewFlagSet("risk fresh-cutover", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	sensorID := fs.String("sensor-id", "", "sensor whose old dirty subjects are canceled")
	cancelID := fs.String("cancel-id", "", "immutable cancellation audit identifier")
	cutoffText := fs.String("accepted-after", "", "new input cutoff in RFC3339 format")
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *sensorID == "" || *cancelID == "" || *cutoffText == "" || *postgresDSN == "" {
		return errors.New("risk fresh-cutover requires sensor-id, cancel-id, accepted-after and postgres-dsn")
	}
	cutoff, err := time.Parse(time.RFC3339Nano, *cutoffText)
	if err != nil {
		return fmt.Errorf("parse risk accepted-after: %w", err)
	}
	pg, err := store.NewPostgresStore(store.PostgresOptions{DSN: *postgresDSN, SensorID: *sensorID})
	if err != nil {
		return err
	}
	defer pg.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	count, err := pg.StartStreamRiskFreshCutover(ctx, *sensorID, *cancelID, cutoff)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "risk fresh cutover: sensor=%s cancel_id=%s accepted_after=%s audited_old_subjects=%d\n", *sensorID, *cancelID, cutoff.UTC().Format(time.RFC3339Nano), count)
	return nil
}

func runRiskMaterialize(args []string) error {
	fs := flag.NewFlagSet("risk materialize", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	sensorID := fs.String("sensor-id", "office-30", "sensor identifier")
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN")
	clickhouseDSN := fs.String("clickhouse-dsn", os.Getenv("PROXY_SENTINEL_CLICKHOUSE_DSN"), "ClickHouse HTTP DSN")
	window := fs.Duration("window", 10*time.Minute, "rolling evidence window")
	interval := fs.Duration("interval", 0, "base materialization interval; incremental workers can run at half the interval when full batches commit quickly")
	limit := fs.Int("event-limit", 200000, "maximum events per rolling window")
	incremental := fs.Bool("incremental", false, "evaluate only confirmed, dirty stream risk subjects")
	claimLimit := fs.Int("claim-limit", 64, "requested dirty subjects per incremental transaction, capped at 8 normally and 24 while draining")
	featureLimit := fs.Int("feature-limit", 20000, "legacy feature read bound; incremental reads use pages of at most 5000 rows and a separate 100000-row/64MiB group guard")
	sharedAccess := fs.Bool("shared-access", os.Getenv("PROXY_SENTINEL_SHARED_ACCESS_ENABLED") == "true", "build scoped shared access evidence for observation policies")
	routerDedicated := fs.Bool("router-observations-dedicated", os.Getenv("PROXY_SENTINEL_ROUTER_OBSERVATIONS_DEDICATED") == "true", "use the healthy incremental recognition owner instead of replaying router observations")
	once := fs.Bool("once", false, "run one materialization and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *interval == 0 {
		if *incremental {
			*interval = time.Second
		} else {
			*interval = time.Minute
		}
	}
	if *incremental && (*interval < 100*time.Millisecond || *interval > time.Second) {
		return errors.New("incremental risk interval must be between 100ms and 1s")
	}
	if *postgresDSN == "" || *clickhouseDSN == "" {
		return fmt.Errorf("--postgres-dsn and --clickhouse-dsn are required")
	}
	backend, err := store.NewDBStore(store.Options{Mode: store.ModeDB, SensorID: *sensorID, CollectorKind: "risk-materializer", PostgresDSN: *postgresDSN, ClickHouseDSN: *clickhouseDSN, RequestTimeout: 2 * time.Minute})
	if err != nil {
		return err
	}
	defer backend.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var bgWG sync.WaitGroup
	defer func() {
		stop()
		bgWG.Wait()
	}()
	var windowLeaseErrors chan error
	if *incremental {
		policyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		cutoff, cutoffErr := backend.StreamRiskFreshCutoff(policyCtx, *sensorID)
		if cutoffErr == nil && (cutoff.IsZero() || cutoff.After(time.Now().UTC())) {
			cutoffErr = errors.New("incremental risk requires an audited fresh cutoff")
		}
		if cutoffErr == nil {
			if *once {
				cutoffErr = backend.CheckStreamRiskWindow(policyCtx, *sensorID, *window)
			} else {
				cutoffErr = backend.RegisterStreamRiskWindow(policyCtx, *sensorID, *window)
			}
		}
		cancel()
		if cutoffErr != nil {
			return cutoffErr
		}
		if !*once {
			windowLeaseErrors = make(chan error, 1)
			bgWG.Add(1)
			go func() {
				defer bgWG.Done()
				ticker := time.NewTicker(15 * time.Second)
				defer ticker.Stop()
				// A single 5s timeout on a busy database used to exit the process and
				// drop the whole rolling window. Keep retrying while the lease can
				// still be renewed, and fail only after a bounded outage.
				const maxConsecutiveLeaseFailures = 8
				failures := 0
				for {
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
						leaseCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
						err := backend.RegisterStreamRiskWindow(leaseCtx, *sensorID, *window)
						cancel()
						if err == nil {
							if failures > 0 {
								fmt.Fprintf(os.Stderr, "risk window lease renewed after %d failed attempts\n", failures)
							}
							failures = 0
							continue
						}
						if ctx.Err() != nil {
							return
						}
						failures++
						if failures < maxConsecutiveLeaseFailures {
							fmt.Fprintf(os.Stderr, "risk window lease renewal attempt %d failed, retrying: %v\n", failures, err)
							continue
						}
						windowLeaseErrors <- fmt.Errorf("renew incremental risk window lease after %d attempts: %w", failures, err)
						stop()
						return
					}
				}
			}()
		}
	}
	if *incremental && !*once {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-ticker.C:
					expiryCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
					err := backend.QueueExpiredStreamRiskSubjects(expiryCtx, *sensorID, now.Add(-*window), min(*claimLimit, 64))
					cancel()
					if err != nil && ctx.Err() == nil {
						fmt.Fprintf(os.Stderr, "risk expiry queue failed: %v\n", err)
					}
				}
			}
		}()
	}
	runOnce := func(drain bool) (bool, error) {
		runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		if *incremental {
			// The batch covers the ClickHouse feature read plus the risk
			// apply transaction; on a loaded host the commit alone can need
			// more than four seconds, and each timeout redoes the whole batch.
			boundedCtx, stopBatch := context.WithTimeout(runCtx, 10*time.Second)
			defer stopBatch()
			started := time.Now()
			result, err := materialize.RunIncrementalOnce(boundedCtx, backend, materialize.IncrementalOptions{SensorID: *sensorID, Window: *window, ClaimLimit: *claimLimit, FeatureLimit: *featureLimit, SkipExpiry: !*once, Drain: drain})
			if err != nil {
				return false, err
			}
			if result.Claims > 0 {
				fmt.Fprintf(os.Stderr, "risk incremental: claims=%d committed=%d retried=%d features=%d evidence=%d snapshots=%d oldest_claim_age=%s claim_ms=%d feature_ms=%d score_ms=%d apply_ms=%d elapsed=%s\n",
					result.Claims, result.Committed, result.Retried, result.Features, result.Evidence, result.Snapshots, result.OldestClaimAge.Round(time.Millisecond),
					result.ClaimElapsed.Milliseconds(), result.FeatureElapsed.Milliseconds(), result.ScoreElapsed.Milliseconds(), result.ApplyElapsed.Milliseconds(), time.Since(started).Round(time.Millisecond))
			}
			return result.FullBatch && result.Committed == result.Claims, nil
		}
		result, err := materialize.RunOnce(runCtx, backend, materialize.Options{SharedAccess: *sharedAccess, RouterDedicated: *routerDedicated, SensorID: *sensorID, Window: *window, Limit: *limit})
		if err != nil {
			return false, err
		}
		fmt.Fprintf(os.Stderr, "risk materialize: events=%d evidence=%d snapshots=%d duration=%s\n", result.Events, result.Evidence, result.Snapshots, result.CompletedAt.Sub(result.StartedAt).Round(time.Millisecond))
		return false, nil
	}
	if *once {
		_, err := runOnce(false)
		return err
	}
	workers := 1
	if *incremental {
		// Distinct subjects are leased with SKIP LOCKED. Two bounded runners
		// absorb real source bursts without sharing one evaluation transaction.
		workers = 2
	}
	runRiskWorkerLoops(ctx, *interval, workers, func(drain bool) bool {
		full, err := runOnce(drain)
		if err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "risk materialize failed: %v\n", err)
		}
		return full
	})
	if windowLeaseErrors != nil {
		select {
		case err := <-windowLeaseErrors:
			return err
		default:
		}
	}
	return nil
}

func riskWorkerSchedule(interval, elapsed time.Duration, full, draining bool) (bool, time.Duration) {
	fastInterval := max(100*time.Millisecond, interval/2)
	budget := fastInterval
	if draining {
		// A larger batch can take longer while reducing cost per subject.
		budget = interval
	}
	drain := full && elapsed <= budget
	if drain {
		interval = fastInterval
	}
	return drain, max(0, interval-elapsed)
}

func runRiskWorkerLoops(ctx context.Context, interval time.Duration, workers int, run func(bool) bool) {
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			timer := time.NewTimer(interval)
			timer.Stop()
			defer timer.Stop()
			drain := false
			for ctx.Err() == nil {
				started := time.Now()
				full := run(drain)
				var delay time.Duration
				drain, delay = riskWorkerSchedule(interval, time.Since(started), full, drain)
				timer.Reset(delay)
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
			}
		}()
	}
	group.Wait()
}

func runRiskRecalculate(args []string) error {
	fs := flag.NewFlagSet("risk recalculate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	postgresDSN := fs.String("postgres-dsn", "", "PostgreSQL DSN")
	window := fs.Duration("window", 7*24*time.Hour, "evidence window to recalculate")
	rulesetVersion := fs.String("ruleset-version", "university-v2", "new risk ruleset version")
	apply := fs.Bool("apply", false, "persist recalculated snapshots after archiving the current snapshots")
	output := fs.String("output", "-", "comparison report path or - for stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *postgresDSN == "" {
		return fmt.Errorf("--postgres-dsn is required")
	}
	postgres, err := store.NewPostgresStore(store.PostgresOptions{DSN: *postgresDSN})
	if err != nil {
		return err
	}
	defer postgres.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	report, err := postgres.RecalculateRisks(ctx, *window, *rulesetVersion, *apply)
	if err != nil {
		return err
	}
	file, closeOutput, err := openOutput(*output)
	if err != nil {
		return err
	}
	defer closeOutput()
	if err := writeJSON(file, report); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "risk recalculate: evidence=%d snapshots=%d changed=%d applied=%t\n", report.EvidenceCount, report.RecalculatedCount, report.ChangedCount, report.Applied)
	return nil
}

func runRiskInspect(args []string) error {
	fs := flag.NewFlagSet("risk inspect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	input := fs.String("input", "", "evidence JSON input path, or - for stdin")
	ip := fs.String("ip", "", "IP address to inspect")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" {
		return fmt.Errorf("--input is required")
	}
	if *ip == "" {
		return fmt.Errorf("--ip is required")
	}

	snapshot, err := risk.InspectFile(*input, risk.InspectOptions{IP: *ip})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "risk inspect: ip=%s score=%d level=%s evidence=%d\n", snapshot.IP, snapshot.Score, snapshot.Level, len(snapshot.EvidenceIDs))
	return writeJSON(os.Stdout, snapshot)
}

func runRiskBatch(args []string) error {
	fs := flag.NewFlagSet("risk batch", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	input := fs.String("input", "", "evidence JSON input path, or - for stdin")
	output := fs.String("output", "", "risk snapshots JSON output path, or - for stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" {
		return fmt.Errorf("--input is required")
	}
	if *output == "" {
		return fmt.Errorf("--output is required")
	}

	result, err := risk.BatchFile(*input, *output)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "risk batch: snapshots=%d\n", len(result.Snapshots))
	return nil
}

func runRiskList(args []string) error {
	fs := flag.NewFlagSet("risk list", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	input := fs.String("input", "", "risk snapshots JSON input path, or - for stdin")
	output := fs.String("output", "-", "risk list JSON output path, or - for stdout")
	minLevel := fs.String("min-level", "suspicious", "minimum risk level: normal, suspicious, high, confirmed")
	limit := fs.Int("limit", 50, "maximum snapshots to output; 0 means unlimited")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" {
		return fmt.Errorf("--input is required")
	}

	result, err := risk.ListFile(*input, *output, risk.ListOptions{MinLevel: *minLevel, Limit: *limit})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "risk list: min_level=%s snapshots=%d\n", result.MinLevel, len(result.Snapshots))
	return nil
}

func runShadow(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing shadow command")
	}
	switch args[0] {
	case "run":
		return runShadowRun(args[1:])
	default:
		return fmt.Errorf("unknown shadow command: %s", args[0])
	}
}

func runShadowRun(args []string) error {
	fs := flag.NewFlagSet("shadow run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	collectorInstanceID := fs.String("collector-instance-id", "", "Suricata collector boot identifier for connection metering")
	eve := fs.String("eve", "/var/log/suricata/eve.json", "Suricata EVE JSONL path")
	zeekDHCP := fs.String("zeek-dhcp", "", "optional Zeek dhcp.log path to append as device events")
	zeekSoftware := fs.String("zeek-software", "", "optional Zeek software.log path to append as device events")
	zeekConn := fs.String("zeek-conn", "", "optional Zeek conn.log path")
	zeekDNS := fs.String("zeek-dns", "", "optional Zeek dns.log path")
	zeekHTTP := fs.String("zeek-http", "", "optional Zeek http.log path")
	zeekSSL := fs.String("zeek-ssl", "", "optional Zeek ssl.log path")
	zeekX509 := fs.String("zeek-x509", "", "optional Zeek x509.log path")
	zeekMDNS := fs.String("zeek-mdns", "", "optional Zeek mDNS log path")
	zeekNBNS := fs.String("zeek-nbns", "", "optional Zeek NBNS log path")
	zeekLLMNR := fs.String("zeek-llmnr", "", "optional Zeek LLMNR log path")
	zeekLLDP := fs.String("zeek-lldp", "", "optional Zeek lldp.log path")
	zeekSSDP := fs.String("zeek-ssdp", "", "optional Zeek ssdp.log path")
	zeekSNMP := fs.String("zeek-snmp", "", "optional sanitized Zeek snmp.log path")
	zeekTTL := fs.String("zeek-ttl", "", "optional Zeek TTL signal log path")
	state := fs.String("state", "data/shadow/state.json", "shadow offset state path")
	outDir := fs.String("out-dir", "data/shadow", "shadow output directory")
	sensorID := fs.String("sensor-id", "office-30", "sensor identifier")
	window := fs.Duration("window", 10*time.Minute, "evidence window, for example 10m or 1h")
	minLevel := fs.String("min-level", "suspicious", "risk list minimum level")
	limit := fs.Int("limit", 50, "risk list maximum snapshots")
	retention := fs.Duration("retention", 7*24*time.Hour, "run directory retention, for example 168h")
	storageMode := fs.String("storage-mode", firstEnv("PROXY_SENTINEL_STORAGE_MODE", "file"), "storage mode: file, db, or dual")
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN for production evidence/risk/audit storage")
	clickHouseDSN := fs.String("clickhouse-dsn", os.Getenv("PROXY_SENTINEL_CLICKHOUSE_DSN"), "ClickHouse HTTP URL for production event/diagnostic storage")
	storeTimeout := fs.Duration("store-timeout", 5*time.Minute, "maximum time for persisting one shadow run")
	if err := fs.Parse(args); err != nil {
		return err
	}

	summary, err := shadow.Run(shadow.Options{
		CollectorInstanceID: *collectorInstanceID,
		EVEPath:             *eve,
		ZeekDHCPPath:        *zeekDHCP,
		ZeekSoftwarePath:    *zeekSoftware,
		ZeekLogs:            map[string]string{"conn": *zeekConn, "dns": *zeekDNS, "http": *zeekHTTP, "ssl": *zeekSSL, "x509": *zeekX509, "mdns": *zeekMDNS, "nbns": *zeekNBNS, "llmnr": *zeekLLMNR, "lldp": *zeekLLDP, "ssdp": *zeekSSDP, "snmp": *zeekSNMP, "ttl": *zeekTTL},
		StatePath:           *state,
		OutDir:              *outDir,
		SensorID:            *sensorID,
		Window:              *window,
		ListMinLevel:        *minLevel,
		ListLimit:           *limit,
		Retention:           *retention,
		StorageMode:         *storageMode,
		PostgresDSN:         *postgresDSN,
		ClickHouseDSN:       *clickHouseDSN,
		StoreTimeout:        *storeTimeout,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "shadow run: normalized=%d evidence=%d risks=%d list=%d run_dir=%s\n",
		summary.Normalized.Emitted,
		summary.EvidenceCount,
		summary.RiskCount,
		summary.RiskListCount,
		summary.RunDir,
	)
	return writeJSON(os.Stdout, summary)
}

func runControlPlane(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing control-plane command")
	}
	switch args[0] {
	case "serve":
		return runControlPlaneServe(args[1:])
	case "bootstrap-admin":
		return runBootstrapAdmin(args[1:])
	default:
		return fmt.Errorf("unknown control-plane command: %s", args[0])
	}
}

func runBootstrapAdmin(args []string) error {
	fs := flag.NewFlagSet("control-plane bootstrap-admin", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	authFile := fs.String("auth-file", "", "local authentication file")
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN for production authentication")
	username := fs.String("username", "admin", "administrator username")
	name := fs.String("name", "系统管理员", "administrator display name")
	passwordEnv := fs.String("password-env", "PROXY_SENTINEL_ADMIN_PASSWORD", "environment variable containing the initial password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*authFile == "") == (*postgresDSN == "") {
		return fmt.Errorf("exactly one of --auth-file or --postgres-dsn is required")
	}
	password := os.Getenv(*passwordEnv)
	if password == "" {
		return fmt.Errorf("%s must contain the initial password", *passwordEnv)
	}
	if *postgresDSN != "" {
		if err := controlplane.BootstrapAdminPostgres(*postgresDSN, *username, *name, password); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "local administrator created in PostgreSQL: username=%s\n", *username)
		return nil
	}
	if err := controlplane.BootstrapAdmin(*authFile, *username, *name, password); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "local administrator created: username=%s auth_file=%s\n", *username, *authFile)
	return nil
}

func runValidate(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing validate command")
	}
	switch args[0] {
	case "known-devices":
		return runValidateKnownDevices(args[1:])
	default:
		return fmt.Errorf("unknown validate command: %s", args[0])
	}
}

func runEvaluate(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing evaluate command")
	}
	switch args[0] {
	case "compare":
		return runEvaluateCompare(args[1:])
	case "routers":
		return runEvaluateRouters(args[1:])
	default:
		return fmt.Errorf("unknown evaluate command: %s", args[0])
	}
}

func runEvaluateRouters(args []string) error {
	fs := flag.NewFlagSet("evaluate routers", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	manifest := fs.String("manifest", "", "router golden manifest path")
	output := fs.String("output", "-", "router evaluation report path, or - for stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *manifest == "" {
		return fmt.Errorf("--manifest is required")
	}
	report, err := evaluation.EvaluateRouters(*manifest)
	if err != nil {
		return err
	}
	out, closeOutput, err := openOutputWithParents(*output)
	if err != nil {
		return err
	}
	defer closeOutput()
	if err := writeJSON(out, report); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "evaluate routers: samples=%d candidate=%d likely=%d confirmed=%d precision=%.4f recall=%.4f failed=%d\n", report.TotalSamples, report.CandidateCount, report.LikelyCount, report.ConfirmedCount, report.RouterPrecision, report.RouterRecall, report.Failed)
	return nil
}

func runEvaluateCompare(args []string) error {
	fs := flag.NewFlagSet("evaluate compare", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	currentPath := fs.String("current", "", "current risk batch JSON")
	legacyPath := fs.String("legacy", "", "legacy JSON or CSV assessments")
	outputPath := fs.String("output", "-", "comparison report path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *currentPath == "" || *legacyPath == "" {
		return fmt.Errorf("--current and --legacy are required")
	}
	currentFile, closeCurrent, err := openInput(*currentPath)
	if err != nil {
		return err
	}
	defer closeCurrent()
	var current risk.BatchResult
	if err := json.NewDecoder(currentFile).Decode(&current); err != nil {
		return err
	}
	legacyFile, closeLegacy, err := openInput(*legacyPath)
	if err != nil {
		return err
	}
	defer closeLegacy()
	legacy, err := evaluation.ReadLegacy(legacyFile)
	if err != nil {
		return err
	}
	output, closeOutput, err := openOutput(*outputPath)
	if err != nil {
		return err
	}
	defer closeOutput()
	return json.NewEncoder(output).Encode(evaluation.Compare(current, legacy))
}

func runValidateKnownDevices(args []string) error {
	fs := flag.NewFlagSet("validate known-devices", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	input := fs.String("input", "", "known devices CSV path, or - for stdin")
	events := fs.String("events", "", "optional normalized identity JSONL path to compare against")
	output := fs.String("output", "-", "validation report JSON path, or - for stdout")
	strict := fs.Bool("strict", false, "require 30-50 sample acceptance coverage and a passing identity comparison")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" {
		return fmt.Errorf("--input is required")
	}

	in, closeInput, err := openInput(*input)
	if err != nil {
		return err
	}
	defer closeInput()
	out, closeOutput, err := openOutput(*output)
	if err != nil {
		return err
	}
	defer closeOutput()

	var report validation.KnownDeviceValidationReport
	if *events != "" {
		normalizedEvents, err := readNormalizedEventsFile(*events)
		if err != nil {
			return err
		}
		report, err = validation.AnalyzeKnownDeviceCSVWithIdentityState(in, store.BuildIdentityState(normalizedEvents))
		if err != nil {
			return err
		}
	} else {
		report, err = validation.AnalyzeKnownDeviceCSV(in)
		if err != nil {
			return err
		}
	}
	if err := writeJSON(out, report); err != nil {
		return err
	}
	comparisonFailed := 0
	if report.Comparison != nil {
		comparisonFailed = report.Comparison.Failed
	}
	fmt.Fprintf(os.Stderr, "validate known-devices: valid=%t samples=%d errors=%d warnings=%d comparison_failed=%d\n",
		report.Valid,
		report.Coverage.Total,
		len(report.Errors),
		len(report.Warnings),
		comparisonFailed,
	)
	if !report.Valid {
		return fmt.Errorf("known devices validation failed with %d structural error(s), %d comparison failure(s)", len(report.Errors), comparisonFailed)
	}
	if *strict && !report.AcceptanceReady {
		return fmt.Errorf("known devices acceptance is not ready: warnings=%d comparison_present=%t", len(report.Warnings), report.Comparison != nil)
	}
	return nil
}

func readNormalizedEventsFile(path string) ([]normalized.Event, error) {
	input, closeInput, err := openInput(path)
	if err != nil {
		return nil, err
	}
	defer closeInput()
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	events := []normalized.Event{}
	line := 0
	for scanner.Scan() {
		line++
		raw := scanner.Bytes()
		if len(raw) == 0 {
			continue
		}
		var event normalized.Event
		if err := json.Unmarshal(raw, &event); err != nil {
			return nil, fmt.Errorf("decode normalized events line %d: %w", line, err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read normalized events: %w", err)
	}
	return events, nil
}

func runControlPlaneServe(args []string) error {
	fs := flag.NewFlagSet("control-plane serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	addr := fs.String("addr", ":8080", "HTTP listen address")
	shadowDir := fs.String("shadow-dir", "/opt/proxy-sentinel/data/shadow", "shadow output directory")
	sensorID := fs.String("sensor-id", "office-30", "sensor identifier")
	frontendDir := fs.String("frontend-dir", "", "optional frontend dist directory to serve")
	sharedObservationEnabled := fs.Bool("shared-observation-enabled", envBool("PROXY_SENTINEL_SHARED_OBSERVATION_ENABLED", false), "materialize sharing and record observe decisions; never dispatch actions")
	readOnly := fs.Bool("read-only", true, "disable mutating review and reload endpoints")
	allowIdentityIngest := fs.Bool("allow-identity-ingest", envBool("PROXY_SENTINEL_ALLOW_IDENTITY_INGEST_IN_READ_ONLY", false), "allow authenticated identity events and snapshots while the global control plane remains read-only")
	storageMode := fs.String("storage-mode", firstEnv("PROXY_SENTINEL_STORAGE_MODE", "file"), "storage mode: file, db, or dual")
	postgresDSN := fs.String("postgres-dsn", os.Getenv("PROXY_SENTINEL_POSTGRES_DSN"), "PostgreSQL DSN for production business storage")
	clickHouseDSN := fs.String("clickhouse-dsn", os.Getenv("PROXY_SENTINEL_CLICKHOUSE_DSN"), "ClickHouse HTTP URL for production event and diagnostic storage")
	eventRetention := fs.Duration("event-retention", 7*24*time.Hour, "normalized event retention target, documented for DB deployments")
	diagnosticRetention := fs.Duration("diagnostic-retention", 30*24*time.Hour, "diagnostic retention target, documented for DB deployments")
	proxyConfigFile := fs.String("proxy-protocol-config", os.Getenv("PROXY_SENTINEL_PROXY_PROTOCOL_CONFIG"), "trusted proxy evidence registration file")
	applicationsEnabled := fs.Bool("applications-enabled", false, "enable independent application observations")
	applicationsDir := fs.String("applications-dir", "", "durable application library and observations directory")
	fingerprintDir := fs.String("device-fingerprint-dir", "/opt/proxy-sentinel/data/device-fingerprints", "device fingerprint library directory")
	fingerprintAutoUpdate := fs.Bool("device-fingerprint-auto-update", false, "check device fingerprint sources weekly (disabled for offline deployments)")
	authFile := fs.String("auth-file", "", "local RBAC user file; empty preserves legacy fixed session")
	authCookieSecure := fs.Bool("auth-cookie-secure", false, "send the session cookie only over HTTPS")
	oidcIssuer := fs.String("oidc-issuer", os.Getenv("PROXY_SENTINEL_OIDC_ISSUER"), "optional OIDC issuer URL")
	oidcClientID := fs.String("oidc-client-id", os.Getenv("PROXY_SENTINEL_OIDC_CLIENT_ID"), "OIDC client ID")
	oidcSecretFile := fs.String("oidc-client-secret-file", os.Getenv("PROXY_SENTINEL_OIDC_CLIENT_SECRET_FILE"), "file containing the OIDC client secret")
	oidcRedirectURL := fs.String("oidc-redirect-url", os.Getenv("PROXY_SENTINEL_OIDC_REDIRECT_URL"), "OIDC callback URL")
	oidcRoleMapping := fs.String("oidc-role-mapping", os.Getenv("PROXY_SENTINEL_OIDC_ROLE_MAPPING"), "JSON mapping from OIDC groups to local roles")
	oidcDefaultRole := fs.String("oidc-default-role", firstEnv("PROXY_SENTINEL_OIDC_DEFAULT_ROLE", "viewer"), "role used when no OIDC group matches")
	exportDir := fs.String("export-dir", firstEnv("PROXY_SENTINEL_EXPORT_DIR", "/opt/proxy-sentinel/data/exports"), "directory for asynchronous CSV exports")
	sharedAccessConfig := fs.String("shared-access-config", os.Getenv("PROXY_SENTINEL_SHARED_ACCESS_CONFIG"), "controlled shared evidence source registration")
	identitySourcesConfig := fs.String("identity-sources-config", os.Getenv("PROXY_SENTINEL_IDENTITY_SOURCES_CONFIG"), "registered identity source scopes and reconciliation intervals")
	identityIngestKey := fs.String("identity-ingest-key", os.Getenv("PROXY_SENTINEL_IDENTITY_INGEST_KEY"), "bearer token for RADIUS/Portal identity event batches (defaults to PROXY_SENTINEL_IDENTITY_INGEST_KEY)")
	productPolicyIngestKey := fs.String("product-policy-ingest-key", os.Getenv("PROXY_SENTINEL_PRODUCT_POLICY_INGEST_KEY"), "bearer token for product-policy snapshots")
	collectorKind := fs.String("collector-kind", os.Getenv("PROXY_SENTINEL_COLLECTOR_KIND"), "collector reported for a sensor that never registered one; the registered sensors row wins")
	collectorInterface := fs.String("collector-interface", os.Getenv("PROXY_SENTINEL_COLLECTOR_INTERFACE"), "capture interface reported for a sensor that never registered one")
	collectorVersion := fs.String("collector-version", firstEnv("PROXY_SENTINEL_COLLECTOR_VERSION", version), "collector version reported for a sensor that never registered one")
	srunDatabasePort := fs.Int("srun4k-database-port", envInt("PROXY_SENTINEL_SRUN4K_DATABASE_PORT", 3506), "deployment-provided 4K authorization database port")
	srunDatabaseName := fs.String("srun4k-database-name", firstEnv("PROXY_SENTINEL_SRUN4K_DATABASE_NAME", "srun4k"), "deployment-provided 4K authorization database name")
	srunDatabaseUsername := fs.String("srun4k-database-username", os.Getenv("PROXY_SENTINEL_SRUN4K_DATABASE_USERNAME"), "deployment-provided read-only 4K database username")
	srunDatabasePassword := fs.String("srun4k-database-password", os.Getenv("PROXY_SENTINEL_SRUN4K_DATABASE_PASSWORD"), "deployment-provided read-only 4K database password")
	srunDatabaseTLS := fs.Bool("srun4k-database-tls", envBool("PROXY_SENTINEL_SRUN4K_DATABASE_TLS", false), "require TLS for the 4K authorization database")
	srunRedisPort := fs.Int("srun4k-redis-port", envInt("PROXY_SENTINEL_SRUN4K_REDIS_PORT", 16380), "deployment-provided 4K Redis port")
	srunRedisCatalogPort := fs.Int("srun4k-redis-catalog-port", envInt("PROXY_SENTINEL_SRUN4K_REDIS_CATALOG_PORT", 16382), "deployment-provided 4K product and control catalog Redis port")
	srunRedisEventPort := fs.Int("srun4k-redis-event-port", envInt("PROXY_SENTINEL_SRUN4K_REDIS_EVENT_PORT", 16384), "deployment-provided 4K event Redis port")
	srunRedisPassword := fs.String("srun4k-redis-password", os.Getenv("PROXY_SENTINEL_SRUN4K_REDIS_PASSWORD"), "deployment-provided read-only 4K Redis password")
	srunRedisTLS := fs.Bool("srun4k-redis-tls", envBool("PROXY_SENTINEL_SRUN4K_REDIS_TLS", false), "require TLS for the 4K Redis connection")
	srunAPIScheme := fs.String("srun4k-api-scheme", firstEnv("PROXY_SENTINEL_SRUN4K_API_SCHEME", "https"), "4K northbound API scheme")
	srunAPIPort := fs.Int("srun4k-api-port", envInt("PROXY_SENTINEL_SRUN4K_API_PORT", 8001), "4K northbound API port")
	srunAPICertificateFile := fs.String("srun4k-api-certificate-file", os.Getenv("PROXY_SENTINEL_SRUN4K_API_CERTIFICATE_FILE"), "deployment-provided trusted 4K northbound certificate PEM file")
	srunMaxSessions := fs.Int("srun4k-max-sessions", envInt("PROXY_SENTINEL_SRUN4K_MAX_SESSIONS", 100000), "maximum authoritative 4K online sessions")
	identityBridgeEventAddr := fs.String("identity-bridge-event-redis-addr", firstEnv("PROXY_SENTINEL_IDENTITY_BRIDGE_EVENT_REDIS_ADDR", "222.204.3.227:16384"), "deployment-provided legacy 4K notification Redis address")
	identityBridgeOnlinePort := fs.Int("identity-bridge-online-port", envInt("PROXY_SENTINEL_IDENTITY_BRIDGE_ONLINE_PORT", 16380), "deployment-provided legacy 4K online Redis port")
	identityBridgeOnlineList := fs.String("identity-bridge-online-list", firstEnv("PROXY_SENTINEL_IDENTITY_BRIDGE_ONLINE_LIST", "list:rad_online"), "legacy 4K authoritative online list")
	identityBridgeEventList := fs.String("identity-bridge-event-list", firstEnv("PROXY_SENTINEL_IDENTITY_BRIDGE_EVENT_LIST", "list:antiproxy:127.0.0.1"), "legacy 4K online/offline notification list")
	identityBridgeReconcile := fs.Int("identity-bridge-reconcile-seconds", envInt("PROXY_SENTINEL_IDENTITY_BRIDGE_RECONCILE_SECONDS", 1800), "legacy 4K complete inventory reconciliation interval")
	operationsFile := fs.String("operations-file", "", "persistent cases, organization and action state file")
	nativeConfig := fs.String("native-actions-config", os.Getenv("PROXY_SENTINEL_NATIVE_ACTIONS_CONFIG"), "private native controller and authoritative inventory configuration")
	actionMasterKey := fs.String("action-master-key", os.Getenv("PROXY_SENTINEL_ACTION_MASTER_KEY"), "base secret used to encrypt northbound connector credentials (defaults to PROXY_SENTINEL_ACTION_MASTER_KEY)")
	postgresMigrationsDir := fs.String("postgres-migrations-dir", "migrations/postgres", "PostgreSQL migrations directory applied transactionally before startup")
	signalFreshness := fs.String("signal-freshness", os.Getenv("PROXY_SENTINEL_SIGNAL_FRESHNESS"), "expected signals as type=maxAge or source:type=maxAge, comma separated (e.g. ttl=10m,dhcp=20m,identity=10m); reported in status and metrics, never fails readiness")
	licenseProject := fs.String("license-project", firstEnv("PROXY_SENTINEL_LICENSE_PROJECT", "srun-dpi"), "license project identifier registered in SRun self-service license portal")
	licenseMachineID := fs.String("license-machine-id", os.Getenv("PROXY_SENTINEL_LICENSE_MACHINE_ID"), "optional machine ID override for license verification")
	licensePublicKeyFile := fs.String("license-public-key-file", os.Getenv("PROXY_SENTINEL_LICENSE_PUBLIC_KEY_FILE"), "optional RSA public key PEM file override for license decryption")
	licenseLegacySalt := fs.String("license-legacy-salt", os.Getenv("PROXY_SENTINEL_LICENSE_LEGACY_SALT"), "optional legacy generic-algorithm salt for backward compatibility")
	licenseStateDir := fs.String("license-state-dir", os.Getenv("PROXY_SENTINEL_LICENSE_STATE_DIR"), "local state directory for license clock guard and fallback persistence")
	licenseEnforce := fs.Bool("license-enforce", envBool("PROXY_SENTINEL_LICENSE_ENFORCE", true), "block business APIs and automated enforcement when license is missing, expired, revoked, or tampered")
	licenseOnlineCheck := fs.Bool("license-online-check", envBool("PROXY_SENTINEL_LICENSE_ONLINE_CHECK", true), "enable periodic online license verification and revocation check against license.srun.com")
	licenseOnlineURL := fs.String("license-online-url", firstEnv("PROXY_SENTINEL_LICENSE_ONLINE_URL", "https://license.srun.com/query"), "online license query endpoint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	signalExpectations, err := controlplane.ParseSignalExpectations(*signalFreshness)
	if err != nil {
		return err
	}
	roleMapping, err := controlplane.ParseOIDCRoleMapping(*oidcRoleMapping)
	if err != nil {
		return err
	}
	oidcSecret := ""
	if strings.TrimSpace(*oidcIssuer) != "" {
		if strings.TrimSpace(*oidcSecretFile) == "" {
			return fmt.Errorf("--oidc-client-secret-file is required when OIDC is enabled")
		}
		secret, err := os.ReadFile(*oidcSecretFile)
		if err != nil {
			return fmt.Errorf("read OIDC client secret file: %w", err)
		}
		oidcSecret = strings.TrimSpace(string(secret))
	}
	srunAPICertificatePEM := ""
	if strings.TrimSpace(*srunAPICertificateFile) != "" {
		certificate, readErr := os.ReadFile(*srunAPICertificateFile)
		if readErr != nil {
			return fmt.Errorf("read 4K northbound certificate file: %w", readErr)
		}
		srunAPICertificatePEM = string(certificate)
	}

	fmt.Fprintf(os.Stderr, "control-plane: addr=%s shadow_dir=%s sensor_id=%s storage_mode=%s read_only=%t identity_ingest=%t event_retention=%s diagnostic_retention=%s\n", *addr, *shadowDir, *sensorID, *storageMode, *readOnly, *allowIdentityIngest, eventRetention.String(), diagnosticRetention.String())
	if *nativeConfig != "" && strings.TrimSpace(*postgresDSN) == "" {
		return fmt.Errorf("native actions require PostgreSQL persistence")
	}
	nativeActions, closeNative, err := controlplane.LoadNativeActions(*nativeConfig)
	if err != nil {
		return err
	}
	defer closeNative()
	if err := controlplane.ValidateNativeTestListener(nativeActions, *addr); err != nil {
		return err
	}
	return controlplane.Serve(controlplane.Options{
		NativeActions:            nativeActions,
		ProxyProtocolConfig:      *proxyConfigFile,
		ApplicationsEnabled:      *applicationsEnabled,
		ApplicationsDir:          *applicationsDir,
		Addr:                     *addr,
		ShadowDir:                *shadowDir,
		SensorID:                 *sensorID,
		FrontendDir:              *frontendDir,
		HideDiscoveryMenu:        deviceDiscoveryMenuHidden(filepath.Join(firstEnv("PROXY_SENTINEL_ROOT", "/opt/proxy-sentinel"), "config", "service-expectations.json")),
		ReadOnly:                 *readOnly,
		SharedObservationEnabled: *sharedObservationEnabled,
		AllowIdentityIngest:      *allowIdentityIngest,
		StorageMode:              *storageMode,
		PostgresDSN:              *postgresDSN,
		ClickHouseDSN:            *clickHouseDSN,
		CollectorKind:            *collectorKind,
		CollectorVer:             *collectorVersion,
		InterfaceName:            *collectorInterface,
		FingerprintDir:           *fingerprintDir,
		FingerprintAutoUpdate:    *fingerprintAutoUpdate,
		AuthFile:                 *authFile,
		AuthCookieSecure:         *authCookieSecure,
		OIDC: controlplane.OIDCOptions{
			Issuer: *oidcIssuer, ClientID: *oidcClientID, ClientSecret: oidcSecret,
			RedirectURL: *oidcRedirectURL, RoleMapping: roleMapping, DefaultRole: *oidcDefaultRole,
		},
		ExportDir:              *exportDir,
		IdentityIngestKey:      *identityIngestKey,
		ProductPolicyIngestKey: *productPolicyIngestKey,
		SRun4K: controlplane.SRun4KDefaults{
			DatabasePort: *srunDatabasePort, DatabaseName: *srunDatabaseName,
			DatabaseUsername: *srunDatabaseUsername, DatabasePassword: *srunDatabasePassword,
			DatabaseTLS: *srunDatabaseTLS, RedisPort: *srunRedisPort, RedisCatalogPort: *srunRedisCatalogPort, EventRedisPort: *srunRedisEventPort, RedisTLS: *srunRedisTLS,
			RedisPassword: *srunRedisPassword, APIScheme: *srunAPIScheme,
			APIPort: *srunAPIPort, APICertificatePEM: srunAPICertificatePEM,
			MaxSessions: *srunMaxSessions, PageSize: 1000,
		},
		IdentityBridge: controlplane.IdentityBridgeDefaults{
			EventRedisAddr: *identityBridgeEventAddr, OnlinePort: *identityBridgeOnlinePort, CatalogRedisPort: *srunRedisCatalogPort, EventRedisPort: *srunRedisEventPort,
			OnlineList: *identityBridgeOnlineList, EventList: *identityBridgeEventList,
			Source: "ncu-srun4k", SensorID: "ncu-auth-redis", CampusID: "ncu", AccessDomain: "campus-auth",
			BatchSize: 500, ReconcileIntervalSeconds: *identityBridgeReconcile,
		},
		IdentitySourcesConfig: *identitySourcesConfig,
		SharedAccessConfig:    *sharedAccessConfig,
		OperationsFile:        *operationsFile,
		ActionMasterKey:       *actionMasterKey,
		PostgresMigrationsDir: *postgresMigrationsDir,
		SignalFreshness:       signalExpectations,
		License: controlplane.LicenseOptions{
			Project:            *licenseProject,
			MachineID:          *licenseMachineID,
			PublicKeyFile:      *licensePublicKeyFile,
			LegacySalt:         *licenseLegacySalt,
			StateDir:           *licenseStateDir,
			Enforce:            *licenseEnforce,
			OnlineCheckEnabled: *licenseOnlineCheck,
			OnlineEndpoint:     *licenseOnlineURL,
		},
	})
}

func deviceDiscoveryMenuHidden(path string) bool {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	var services map[string]string
	if err == nil {
		err = json.Unmarshal(raw, &services)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "read discovery service expectations: %v\n", err)
		return false
	}
	return services["proxy-sentinel-discovery.service"] == "stopped"
}

func usageError() error {
	return fmt.Errorf("usage: proxy-sentinel version\n       proxy-sentinel migrate [--postgres-dir migrations/postgres] [--clickhouse-dir migrations/clickhouse]\n       proxy-sentinel ingest run --eve /var/log/suricata/eve.json --postgres-dsn <dsn> --clickhouse-dsn <dsn>\n       proxy-sentinel read-model run --lane realtime|coarse|recognition|application|identity|inventory|inventory-backfill --postgres-dsn <dsn> --clickhouse-dsn <dsn>\n       proxy-sentinel adapter suricata --input eve.json --output events.jsonl\n       proxy-sentinel adapter zeek --input dhcp.log --output events.jsonl\n       proxy-sentinel adapter zeek --input software.log --output events.jsonl\n       proxy-sentinel adapter identity --source radius --input radius.jsonl --output events.jsonl\n       proxy-sentinel replay --input events.jsonl [--output summary.json]\n       proxy-sentinel airport-replay --input events.jsonl --catalog catalog.json [--truth truth.json] [--output report.json]\n       proxy-sentinel evidence --input events.jsonl [--output evidence.json]\n       proxy-sentinel risk batch --input evidence.json --output risk-snapshots.json\n       proxy-sentinel risk list --input risk-snapshots.json [--min-level suspicious]\n       proxy-sentinel risk inspect --input evidence.json --ip 10.1.2.3\n       proxy-sentinel shadow run --eve /var/log/suricata/eve.json [--zeek-dhcp /opt/proxy-sentinel/data/zeek/logs/current/dhcp.log] [--zeek-software /opt/proxy-sentinel/data/zeek/logs/current/software.log] --state data/shadow/state.json --out-dir data/shadow\n       proxy-sentinel evaluate routers --manifest examples/router/golden/manifest.json --output report.json\n       proxy-sentinel router sample --interface ens1f1 --duration 5m --work-dir data/router-samples\n       proxy-sentinel backfill identity --postgres-dsn <dsn> --clickhouse-dsn <dsn> [--window 7d]\n" +
		"       proxy-sentinel device-census --postgres-dsn <dsn> --clickhouse-dsn <dsn> [--sensor-id office-30] [--window 24h] [--json]\n       proxy-sentinel control-plane serve --addr :8080 --shadow-dir data/shadow --frontend-dir frontend/dist --read-only\n       proxy-sentinel validate known-devices --input examples/known-devices-template.csv [--events normalized-identity.jsonl] [--strict] --output -")
}

func firstEnv(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func envInt(name string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envBool(name string, fallback bool) bool {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func openInput(path string) (*os.File, func() error, error) {
	if path == "-" {
		return os.Stdin, func() error { return nil }, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open input: %w", err)
	}
	return file, file.Close, nil
}

func openOutput(path string) (*os.File, func() error, error) {
	if path == "-" {
		return os.Stdout, func() error { return nil }, nil
	}
	file, err := os.Create(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open output: %w", err)
	}
	return file, file.Close, nil
}

func openOutputWithParents(path string) (*os.File, func() error, error) {
	if path != "-" {
		parent := filepath.Dir(path)
		if parent != "." {
			if err := os.MkdirAll(parent, 0o750); err != nil {
				return nil, nil, fmt.Errorf("create output directory: %w", err)
			}
		}
	}
	return openOutput(path)
}

func writeJSON(output *os.File, value any) error {
	encoder := json.NewEncoder(output)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
