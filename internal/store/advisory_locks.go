package store

import "strings"

// Advisory lock keys registered centrally to prevent cross-package collisions.
// Prefer scoped/entity-level keys over process-wide global locks on hot paths.
const (
	AdvisoryLockOperationsName    = "proxy-sentinel-operations"
	AdvisoryLockIdentityWriteName = "proxy-sentinel-identity-write"
	AdvisoryLockIdentityWriteSeed = 7137
	AdvisoryLockAppJobsKey        = 710204
)

// IdentityWriteLockName returns a scope-partitioned advisory lock name when
// scoped identity locking is active and a scope is provided, avoiding global
// write serialization across unrelated sensors/campuses.
func IdentityWriteLockName(scope string) string {
	trimmed := strings.TrimSpace(scope)
	if trimmed == "" || !LoadRuntimeFlags().IdentityScopedLock {
		return AdvisoryLockIdentityWriteName
	}
	return AdvisoryLockIdentityWriteName + ":" + trimmed
}
