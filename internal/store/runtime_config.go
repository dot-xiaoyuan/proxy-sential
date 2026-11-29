package store

import (
	"os"
	"strconv"
	"strings"
)

// RuntimeFlags centralizes environment-driven store feature flags so packages
// do not scatter ad-hoc os.Getenv lookups across hot query and worker paths.
type RuntimeFlags struct {
	ActivityReadModelV3        bool
	ActivityV3Cutover          string
	ApplicationHistoryDisabled bool
	DiscoveryServiceCluesModel bool
	DomainRecognitionDisabled  bool
	DomainWorkers              int
	DomainIdentityChunk        int
	IdentityDeltaEnabled       bool
	IdentityDerivedReady       bool
	IdentityDerivedWorkers     int
	IdentityEventBusRead       bool
	IdentityPolicyFreshOnly    bool
	IdentityScopedLock         bool
	IdentitySplitProgress      bool
	DisableLegacyShadowBus     bool
	RunLegacyBackfill          bool
	SharedObservationEnabled   bool
	SharedStreamRequired       bool
}

func LoadRuntimeFlags() RuntimeFlags {
	return RuntimeFlags{
		ActivityReadModelV3:        envBool("PROXY_SENTINEL_ACTIVITY_READ_MODEL_V3"),
		ActivityV3Cutover:          strings.TrimSpace(os.Getenv("PROXY_SENTINEL_ACTIVITY_V3_CUTOVER")),
		ApplicationHistoryDisabled: envBool("PROXY_SENTINEL_APPLICATION_HISTORY_DISABLED"),
		DiscoveryServiceCluesModel: envBool("PROXY_SENTINEL_DISCOVERY_SERVICE_CLUES_READ_MODEL"),
		DomainRecognitionDisabled:  envBool("PROXY_SENTINEL_DOMAIN_RECOGNITION_DISABLED"),
		DomainWorkers:              envIntRange("PROXY_SENTINEL_DOMAIN_WORKERS", 1, 1, 16),
		DomainIdentityChunk:        envIntRange("PROXY_SENTINEL_DOMAIN_IDENTITY_CHUNK", identitySignalBatchSize, identitySignalBatchSize, 5000),
		IdentityDeltaEnabled:       envBool("PROXY_SENTINEL_IDENTITY_DELTA_ENABLED"),
		IdentityDerivedReady:       envBoolExact("PROXY_SENTINEL_IDENTITY_DERIVED_READY"),
		IdentityDerivedWorkers:     envIntBounded("PROXY_SENTINEL_IDENTITY_DERIVED_WORKERS", 1, 1, 6),
		IdentityEventBusRead:       envBool("PROXY_SENTINEL_IDENTITY_EVENTBUS_READ"),
		IdentityPolicyFreshOnly:    envBool("PROXY_SENTINEL_IDENTITY_POLICY_FRESH_ONLY"),
		IdentityScopedLock:         envBool("PROXY_SENTINEL_IDENTITY_SCOPED_WRITE_LOCK"),
		IdentitySplitProgress:      envBool("PROXY_SENTINEL_IDENTITY_SPLIT_PROGRESS"),
		DisableLegacyShadowBus:     envBool("PROXY_SENTINEL_DISABLE_LEGACY_SHADOW_BUS"),
		RunLegacyBackfill:          envBool("PROXY_SENTINEL_RUN_LEGACY_BACKFILL"),
		SharedObservationEnabled:   envParseBool("PROXY_SENTINEL_SHARED_OBSERVATION_ENABLED"),
		SharedStreamRequired:       envBool("PROXY_SENTINEL_STREAM_SHARED_REQUIRED"),
	}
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
