package store

import (
	"os"
	"strings"
)

// RuntimeFlags centralizes environment-driven store feature flags so packages
// do not scatter ad-hoc os.Getenv lookups across hot query paths.
type RuntimeFlags struct {
	ActivityReadModelV3    bool
	IdentityEventBusRead   bool
	IdentityScopedLock     bool
	DisableLegacyShadowBus bool
}

func LoadRuntimeFlags() RuntimeFlags {
	return RuntimeFlags{
		ActivityReadModelV3:    envBool("PROXY_SENTINEL_ACTIVITY_READ_MODEL_V3"),
		IdentityEventBusRead:   envBool("PROXY_SENTINEL_IDENTITY_EVENTBUS_READ"),
		IdentityScopedLock:     envBool("PROXY_SENTINEL_IDENTITY_SCOPED_WRITE_LOCK"),
		DisableLegacyShadowBus: envBool("PROXY_SENTINEL_DISABLE_LEGACY_SHADOW_BUS"),
	}
}

func envBool(name string) bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(name)), "true")
}
