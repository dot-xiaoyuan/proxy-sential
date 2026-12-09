import { describe, expect, it } from 'vitest'
import type { Policy } from './api'
import { buildPolicyPayload } from './PolicyStrategyEditor'

const basePolicy: Policy = {
  policy_id: '',
  name: '',
  enabled: false,
  priority: 0,
  mode: 'observe',
  trigger: 'quota_exceeded',
  scope: { campuses: ['ncu'], cidrs: ['10.133.0.0/16'] },
  exempt: {},
  limits: { total: null, mobile: null, pc: null, router: null, sessions: null },
  sustain_seconds: 0,
  window_seconds: 86400,
  recovery_seconds: 0,
  cooldown_seconds: 0,
  stages: [],
}

describe('buildPolicyPayload', () => {
  it('剥离表单辅助字段 actions 并保留原有校区与网段范围，满足后端严格字段校验', () => {
    const payload = buildPolicyPayload(basePolicy, {
      ...basePolicy,
      name: '共享上网分级仅记录策略',
      trigger: 'shared_access',
      record_only: true,
      mode: 'automatic',
      actions: {
        notify_enabled: true,
        notify_after_seconds: 60,
        notify_interval_seconds: 300,
        notify_template: '检测到共享上网',
        disconnect_enabled: true,
        disconnect_basis: 'duration',
        disconnect_value: 300,
      },
    })

    expect('actions' in payload).toBe(false)
    expect(payload.mode).toBe('observe')
    expect(payload.record_only).toBe(true)
    expect(payload.scope.campuses).toEqual(['ncu'])
    expect(payload.scope.cidrs).toEqual(['10.133.0.0/16'])
    expect(payload.stages.map((s) => s.action)).toEqual(['notify', 'disconnect'])
  })

  it('非仅记录的共享上网策略自动将 automatic 降级为 observe，避免触发后端拒绝', () => {
    const payload = buildPolicyPayload(basePolicy, {
      ...basePolicy,
      name: '共享观察策略',
      trigger: 'shared_access',
      record_only: false,
      mode: 'automatic',
      actions: {
        disconnect_enabled: true,
        disconnect_basis: 'duration',
        disconnect_value: 600,
      },
    })

    expect('actions' in payload).toBe(false)
    expect(payload.mode).toBe('observe')
    expect(payload.record_only).toBe(false)
  })
})
