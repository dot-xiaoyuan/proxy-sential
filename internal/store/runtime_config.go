package store

import (
	"os"
	"strconv"
	"strings"
)

// RuntimeFlags centralizes all environment-driven store feature flags and tunables
// so no other file in internal/store performs ad-hoc os.Getenv lookups.
type RuntimeFlags struct {
	ActivityReadModelV3            bool
	ActivityV3Cutover              string
	ApplicationHistoryDisabled     bool
	BrandInferenceEnabled          bool
	DiscoveryCIDRs                 string
	DiscoveryConfigPath            string
	DiscoveryServiceCluesModel     bool
	DiscoveryV2Enabled             bool
	DomainIdentityChunk            int
	DomainRecognitionDisabled      bool
	DomainWorkers                  int
	EventIDIdempotency             string
	EventIDIndexCutover            string
	EventIDIndexV2Cutover          string
	IdentityDeltaEnabled           bool
	IdentityDerivedCutover         string
	IdentityDerivedReady           bool
	IdentityDerivedWorkers         int
	IdentityEventBusRead           bool
	IdentityExportWorkersRaw       string
	IdentityFragmentDerived        bool
	IdentityFragmentWrites         bool
	IdentityHistoryWindowRaw       string
	IdentityInboxMaxRecordsRaw     string
	IdentityPolicyFreshOnly        bool
	IdentityScopedLock             bool
	IdentitySplitProgress          bool
	IdentityStreamEpoch            string
	MirrorInterface                string
	PassiveDiscoveryDHCPOnly       bool
	PassiveDiscoveryDisabled       bool
	PassiveDiscoveryHoldback       string
	PassiveLivePTRDisabled         bool
	PassiveLivePTRStart            string
	PostgresMaxOpenConnsRaw        string
	RecognitionSummaryV1           bool
	DisableLegacyShadowBus         bool
	RunLegacyBackfill              bool
	SharedBehaviorStructuredFilter bool
	SharedObservationEnabled       bool
	SharedStreamRequired           bool
	SharedSubjectIndexAfter        string
	StreamRouterClaimBudgetRaw     string
	StreamRouterDisabled           bool
}

func LoadRuntimeFlags() RuntimeFlags {
	return RuntimeFlags{
		ActivityReadModelV3:            envBool("PROXY_SENTINEL_ACTIVITY_READ_MODEL_V3"),
		ActivityV3Cutover:              envString("PROXY_SENTINEL_ACTIVITY_V3_CUTOVER"),
		ApplicationHistoryDisabled:     envBool("PROXY_SENTINEL_APPLICATION_HISTORY_DISABLED"),
		BrandInferenceEnabled:          os.Getenv("PROXY_SENTINEL_BRAND_INFERENCE_ENABLED") != "false",
		DiscoveryCIDRs:                 os.Getenv("PROXY_SENTINEL_DISCOVERY_CIDRS"),
		DiscoveryConfigPath:            os.Getenv("PROXY_SENTINEL_DISCOVERY_CONFIG"),
		DiscoveryServiceCluesModel:     envBool("PROXY_SENTINEL_DISCOVERY_SERVICE_CLUES_READ_MODEL"),
		DiscoveryV2Enabled:             envBoolExact("PROXY_SENTINEL_DISCOVERY_V2"),
		DomainIdentityChunk:            envIntRange("PROXY_SENTINEL_DOMAIN_IDENTITY_CHUNK", identitySignalBatchSize, identitySignalBatchSize, 5000),
		DomainRecognitionDisabled:      envBool("PROXY_SENTINEL_DOMAIN_RECOGNITION_DISABLED"),
		DomainWorkers:                  envIntRange("PROXY_SENTINEL_DOMAIN_WORKERS", 1, 1, 16),
		EventIDIdempotency:             envString("PROXY_SENTINEL_EVENT_ID_IDEMPOTENCY"),
		EventIDIndexCutover:            envString("PROXY_SENTINEL_EVENT_ID_INDEX_CUTOVER"),
		EventIDIndexV2Cutover:          envString("PROXY_SENTINEL_EVENT_ID_INDEX_V2_CUTOVER"),
		IdentityDeltaEnabled:           envBoolExact("PROXY_SENTINEL_IDENTITY_DELTA_ENABLED"),
		IdentityDerivedCutover:         os.Getenv("PROXY_SENTINEL_IDENTITY_DERIVED_CUTOVER"),
		IdentityDerivedReady:           envBoolExact("PROXY_SENTINEL_IDENTITY_DERIVED_READY"),
		IdentityDerivedWorkers:         envIntBounded("PROXY_SENTINEL_IDENTITY_DERIVED_WORKERS", 1, 1, 6),
		IdentityEventBusRead:           envBool("PROXY_SENTINEL_IDENTITY_EVENTBUS_READ"),
		IdentityExportWorkersRaw:       envString("PROXY_SENTINEL_IDENTITY_EXPORT_WORKERS"),
		IdentityFragmentDerived:        envBoolExact("PROXY_SENTINEL_IDENTITY_FRAGMENT_DERIVED"),
		IdentityFragmentWrites:         envBoolExact("PROXY_SENTINEL_IDENTITY_FRAGMENT_WRITES"),
		IdentityHistoryWindowRaw:       os.Getenv(identityHistoryWindowEnv),
		IdentityInboxMaxRecordsRaw:     os.Getenv("PROXY_SENTINEL_IDENTITY_INBOX_MAX_RECORDS"),
		IdentityPolicyFreshOnly:        envBoolExact("PROXY_SENTINEL_IDENTITY_POLICY_FRESH_ONLY"),
		IdentityScopedLock:             envBool("PROXY_SENTINEL_IDENTITY_SCOPED_WRITE_LOCK"),
		IdentitySplitProgress:          envBoolExact("PROXY_SENTINEL_IDENTITY_SPLIT_PROGRESS"),
		IdentityStreamEpoch:            os.Getenv("PROXY_SENTINEL_IDENTITY_STREAM_EPOCH"),
		MirrorInterface:                envString("PROXY_SENTINEL_MIRROR_INTERFACE"),
		PassiveDiscoveryDHCPOnly:       envBoolExact("PROXY_SENTINEL_PASSIVE_DISCOVERY_DHCP_ONLY"),
		PassiveDiscoveryDisabled:       envBoolExact("PROXY_SENTINEL_PASSIVE_DISCOVERY_DISABLED"),
		PassiveDiscoveryHoldback:       envString("PROXY_SENTINEL_PASSIVE_DISCOVERY_HOLDBACK"),
		PassiveLivePTRDisabled:         envBoolExact("PROXY_SENTINEL_PASSIVE_LIVE_PTR_DISABLED"),
		PassiveLivePTRStart:            envString("PROXY_SENTINEL_PASSIVE_LIVE_PTR_START"),
		PostgresMaxOpenConnsRaw:        envString("PROXY_SENTINEL_POSTGRES_MAX_OPEN_CONNS"),
		RecognitionSummaryV1:           envBool("PROXY_SENTINEL_RECOGNITION_SUMMARY_V1"),
		DisableLegacyShadowBus:         envBool("PROXY_SENTINEL_DISABLE_LEGACY_SHADOW_BUS"),
		RunLegacyBackfill:              envBool("PROXY_SENTINEL_RUN_LEGACY_BACKFILL"),
		SharedBehaviorStructuredFilter: !strings.EqualFold(strings.TrimSpace(os.Getenv("PROXY_SENTINEL_SHARED_BEHAVIOR_STRUCTURED_FILTER")), "false"),
		SharedObservationEnabled:       envParseBool("PROXY_SENTINEL_SHARED_OBSERVATION_ENABLED"),
		SharedStreamRequired:           envBoolExact("PROXY_SENTINEL_STREAM_SHARED_REQUIRED"),
		SharedSubjectIndexAfter:        os.Getenv("PROXY_SENTINEL_SHARED_SUBJECT_INDEX_AFTER"),
		StreamRouterClaimBudgetRaw:     os.Getenv("PROXY_SENTINEL_STREAM_ROUTER_CLAIM_BUDGET"),
		StreamRouterDisabled:           envBoolExact("PROXY_SENTINEL_STREAM_ROUTER_DISABLED"),
	}
}

func envString(name string) string {
	return strings.TrimSpace(os.Getenv(name))
}

func envBool(name string) bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(name)), "true")
}

func envBoolExact(name string) bool {
	return os.Getenv(name) == "true"
}

func envParseBool(name string) bool {
	enabled, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv(name)))
	return enabled
}

func envIntBounded(name string, fallback, minVal, maxVal int) int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name)))
	if err != nil || n < minVal {
		return fallback
	}
	if n > maxVal {
		return maxVal
	}
	return n
}

func envIntRange(name string, fallback, minVal, maxVal int) int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name)))
	if err != nil || n < minVal || n > maxVal {
		return fallback
	}
	return n
}
