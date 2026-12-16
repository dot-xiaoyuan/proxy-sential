import { describe, expect, it } from 'vitest'

import { reasonNames } from '../features/policies/reasonMeta'
import { sharedReason } from '../features/shared-access/sharedPolicyLabels'
import {
  currentBehaviorLabel,
  historicalBehaviorLabel,
  type SharedBehavior,
} from '../pages/sharedAccessShared'
import {
  formatBehaviorConflict,
  isConfirmedSharedBasis,
  isPersistentNATBasis,
  isRouterConfirmationBasis,
} from './sharedAccessBasis'

function makeBehavior(overrides: Partial<SharedBehavior> = {}): SharedBehavior {
  return {
    observation_id: 'obs-1',
    ip: '10.133.1.2',
    status: 'confirmed',
    confidence: 90,
    signal_groups: ['router_identity', 'ttl_path', 'tls_stack'],
    reasons: [],
    conflicts: [],
    coverage_state: 'verified',
    first_seen: '2026-12-16T01:00:00Z',
    last_seen: '2026-12-16T02:00:00Z',
    window_start: '2026-12-16T01:00:00Z',
    window_end: '2026-12-16T02:00:00Z',
    rule_version: 'v5',
    event_ids: [],
    score_components: [],
    feature_samples: {},
    known_device_count: 0,
    known_devices: [],
    ...overrides,
  }
}

describe('sharedAccessBasis', () => {
  it('准确识别新增持久化共享与路由器确认依据', () => {
    expect(isRouterConfirmationBasis('authenticated_router')).toBe(true)
    expect(isRouterConfirmationBasis('persistent_router_oui_nat')).toBe(true)
    expect(isRouterConfirmationBasis('persistent_cross_ttl_nat')).toBe(false)

    expect(isPersistentNATBasis('persistent_router_oui_nat')).toBe(true)
    expect(isPersistentNATBasis('persistent_cross_ttl_nat')).toBe(true)
    expect(isPersistentNATBasis('authenticated_router')).toBe(false)

    expect(isConfirmedSharedBasis('persistent_router_oui_nat')).toBe(true)
    expect(isConfirmedSharedBasis('persistent_cross_ttl_nat')).toBe(true)
    expect(isConfirmedSharedBasis('ieee1905_association')).toBe(true)
  })

  it('当前与历史共享标签不再将持久共享确认记录降级为历史疑似', () => {
    const routerNat = makeBehavior({ confirmation_basis: 'persistent_router_oui_nat' })
    expect(currentBehaviorLabel(routerNat)).toBe('已确认路由器共享')
    expect(historicalBehaviorLabel(routerNat)).toBe('已确认路由器共享')

    const crossTtl = makeBehavior({
      confirmation_basis: 'persistent_cross_ttl_nat',
      signal_groups: ['ttl_path', 'tls_stack'],
    })
    expect(currentBehaviorLabel(crossTtl)).toBe('已确认共享')
    expect(historicalBehaviorLabel(crossTtl)).toBe('历史确认共享记录')
  })

  it('新确认依据与冲突码在策略与共享映射中均翻译为中文', () => {
    for (const key of [
      'persistent_router_oui_nat',
      'persistent_cross_ttl_nat',
      'persistent_nat_session_changed_or_expired',
      'authenticated_router_access',
      'confirmed_shared_observation',
      'confirmed_shared_observation_required',
      'shared_evidence_expired',
      'infrastructure_ownership',
    ]) {
      expect(sharedReason(key)).not.toBe(key)
      expect(reasonNames[key]).toBeTruthy()
    }
    expect(formatBehaviorConflict('feature_value_limit')).not.toBe('feature_value_limit')
    expect(formatBehaviorConflict('infrastructure_ownership')).not.toBe('infrastructure_ownership')
  })
})
