import { sharedPaginationMock } from './sharedPagination'
import { sharedDecisionMock } from './sharedPolicyRecords'
import { proxyProof } from './proxyProtocol'
import { http, HttpResponse } from 'msw'
import type { Policy } from '../features/policies/api'
const items: Policy[] = [
  {
    policy_id: 'staff-device-quota',
    name: '教职工设备配额',
    enabled: false,
    mode: 'observe',
    priority: 10,
    trigger: 'quota_exceeded',
    scope: { groups: ['staff'] },
    exempt: {},
    limits: { total: 3, mobile: null, pc: null },
    sustain_seconds: 60,
    window_seconds: 86400,
    recovery_seconds: 120,
    cooldown_seconds: 600,
    stages: [],
  },
]
items.push({
  policy_id: 'mock:dorm-4stage-record-only',
  name: '宿舍区防代理四级分级策略',
  enabled: true,
  mode: 'observe',
  record_only: true,
  revision: 1,
  priority: 1,
  trigger: 'shared_access',
  scope: {
    groups: ['student-dorm'],
    weekdays: [1, 2, 3, 4, 5, 6, 7],
    start_minute: 480,
    end_minute: 1380,
  },
  exempt: {},
  limits: { total: 2, mobile: null, pc: null },
  sustain_seconds: 300,
  window_seconds: 3600,
  recovery_seconds: 300,
  cooldown_seconds: 600,
  stages: [
    {
      action: 'notify',
      connector_id: 'campus-sms-gateway',
      after_seconds: 300,
      min_episodes: 1,
      duration_seconds: 0,
      rate_kbps: 0,
      template: '检测到您的账号存在多设备共享上网行为，请及时断开私接路由器或热点。',
    },
    {
      action: 'rate_limit',
      connector_id: 'campus-controller',
      after_seconds: 900,
      min_episodes: 1,
      duration_seconds: 1800,
      rate_kbps: 2048,
      template: '',
    },
    {
      action: 'disconnect',
      connector_id: 'campus-controller',
      after_seconds: 1800,
      min_episodes: 1,
      duration_seconds: 0,
      rate_kbps: 0,
      template: '',
    },
    {
      action: 'block',
      connector_id: 'campus-controller',
      after_seconds: 3600,
      min_episodes: 1,
      duration_seconds: 86400,
      rate_kbps: 0,
      template: '',
    },
  ],
})
items.push({
  policy_id: 'shared-4stage-record-only',
  name: '共享上网四级分级策略（仅记录）',
  enabled: true,
  mode: 'observe',
  record_only: true,
  revision: 1,
  priority: 10,
  trigger: 'shared_access',
  scope: {},
  exempt: {},
  limits: { total: null, mobile: null, pc: null },
  sustain_seconds: 0,
  window_seconds: 600,
  recovery_seconds: 0,
  cooldown_seconds: 0,
  stages: [
    {
      action: 'disconnect',
      connector_id: '',
      after_seconds: 0,
      min_episodes: 1,
      duration_seconds: 0,
      rate_kbps: 0,
      template: '',
    },
  ],
})

const importItem = {
  external_type: 'product',
  external_id: 'office-product-001',
  name: '办公室上网产品',
  disposition: 'direct' as const,
  reasons: ['maximum_positive_max_online_num', 'unsupported_fields_preserved_as_reference'],
  policy: {
    policy_id: 'srun4k:srun-office:product:office-product-001:session_quota_exceeded',
    name: '办公室上网产品认证会话上限',
    enabled: true,
    priority: 0,
    mode: 'observe',
    trigger: 'session_quota_exceeded',
    scope: { products: ['office-product-001'] },
    exempt: {},
    limits: { total: null, mobile: null, pc: null, sessions: 4 },
    sustain_seconds: 0,
    window_seconds: 86400,
    recovery_seconds: 0,
    cooldown_seconds: 0,
    stages: [
      {
        action: 'record',
        connector_id: '',
        after_seconds: 0,
        min_episodes: 1,
        duration_seconds: 0,
        rate_kbps: 0,
        template: '',
      },
    ],
  },
}
export const policyHandlers = [
  http.get('/api/v1/policy-executions/:id/approval-preview', () =>
    HttpResponse.json({
      fingerprint: 'preview-v1',
      account_id: 'staff-001',
      stage_index: 0,
      stage: {
        action: 'disconnect',
        connector_id: 'campus-controller',
        duration_seconds: 0,
        rate_kbps: 0,
      },
      evidence_ids: ['evidence-proxy-001'],
      sessions: [
        {
          session_id: 'source-instance:long-account-session-012345678901234567890123456789',
          ip: '192.0.2.7',
          campus_id: '测试园区',
          access_domain: '实验接入域',
        },
      ],
    }),
  ),
  http.post('/api/v1/policy-executions/:id/approve', async ({ request }) => {
    const body = (await request.json()) as { fingerprint: string }
    return body.fingerprint === 'preview-v1'
      ? HttpResponse.json({ state: 'pending_action' })
      : HttpResponse.json({ message: '确认已变化' }, { status: 409 })
  }),
  http.get('/api/v1/policies', () => HttpResponse.json({ items })),
  http.get('/api/v1/policy-executions', () =>
    HttpResponse.json({
      items: [
        {
          execution_id: 'manual-proxy',
          account_id: 'staff-001',
          policy_id: 'explicit-proxy-review',
          state: 'awaiting_approval',
          episode: 1,
          reasons: ['confirmed_proxy_connection_requires_review'],
          stages: [{ index: 0, status: 'awaiting_approval', action_ids: [] }],
          proxy_evidence: [proxyProof],
        },
      ],
    }),
  ),
  http.get('/api/v1/integrations/product-policy/status', () =>
    HttpResponse.json({
      enabled: true,
      active_products: 1,
      active_controls: 2,
      snapshots: 3,
      last_received_at: '2026-09-29T03:00:00Z',
    }),
  ),
  http.get('/api/v1/integrations/product-policy/catalog', () =>
    HttpResponse.json({
      items: [
        {
          source: 'srun-office',
          product_id: 'office-product-001',
          name: '办公室上网产品',
          snapshot_id: 'snapshot-office-001',
          active: true,
          updated_at: '2026-09-29T03:00:00Z',
          document: { control_ids: ['control-1', 'control-2'] },
        },
      ],
    }),
  ),
  http.get('/api/v1/integrations/4k-directory', () =>
    HttpResponse.json({
      source: 'srun4k:portal-gateway',
      products: [{ id: 'office-product-001', name: '办公室上网产品' }],
      groups: [
        { id: 'group-001', name: '办公用户组' },
        { id: 'group-002', name: '网络中心', parent_id: 'group-001', path: '/办公用户组/网络中心' },
      ],
      accounts: [{ id: 'office-user' }],
      vlans: [{ id: '120' }],
      identity_sessions: 1,
      controls: 2,
      product_observed_at: '2026-09-29T03:00:00Z',
      identity_observed_at: '2026-09-29T03:00:00Z',
    }),
  ),
  ...[
    '/api/v1/policy-decisions',
    '/api/v1/policy-decisions/metadata',
    '/api/v1/policy-decisions/position',
  ].map((path) =>
    http.get(path, ({ request }) => {
      const url = new URL(request.url)
      const page =
        url.searchParams.get('trigger') === 'shared_access'
          ? sharedDecisionMock(url)
          : {
              items: [
                {
                  decision_id: 'decision-001',
                  policy_id: 'srun4k:srun-office:product:office-product-001:session_quota_exceeded',
                  policy_revision: 1,
                  account_id: 'staff-001',
                  known: true,
                  violated: true,
                  evaluated_at: '2026-09-29T03:00:05Z',
                  product_ids: ['office-product-001'],
                  group_ids: ['staff'],
                  identity_snapshot_ids: ['identity-snapshot-office-20260929-001'],
                  session_bindings: ['login-generation-001@2026-09-29T02:58:00Z'],
                  reasons: ['session_quota_exceeded'],
                  execution_state: 'shadow_succeeded',
                },
              ],
            }
      return sharedPaginationMock<unknown>(url, page.items, 200, page)
    }),
  ),
  http.post('/api/v1/policy-imports/preview', () =>
    HttpResponse.json(
      {
        batch_id: 'policy-import-001',
        status: 'previewed',
        preview: {
          snapshot_id: 'snapshot-office-001',
          source: 'srun-office',
          items: [importItem],
          summary: { direct: 1 },
        },
      },
      { status: 201 },
    ),
  ),
  http.post('/api/v1/policy-imports/:id/publish', () =>
    HttpResponse.json({
      batch_id: 'policy-import-001',
      status: 'published',
      policies: [importItem.policy],
      replayed: false,
    }),
  ),
  http.post('/api/v1/policies/:id/simulate', async ({ request }) => {
    const body = (await request.json()) as { account_id: string }
    if (body.account_id === 'campus-lab') return HttpResponse.json(sharedSimulation)
    return HttpResponse.json({
      account_id: 'staff-001',
      inventory: {
        state: 'unknown',
        total: 2,
        mobile: 1,
        pc: 1,
        other: 0,
        uncertain_sessions: 1,
        coverage_complete: false,
        devices: [],
        reasons: ['identity_or_device_coverage_incomplete'],
      },
      sessions: [],
      explanations: [{ policy_id: items[0].policy_id, reason: 'disabled', selected: false }],
      evaluations: [
        {
          policy_id: items[0].policy_id,
          input: {
            known: false,
            violated: false,
            reasons: ['identity_or_device_coverage_incomplete'],
          },
        },
      ],
    })
  }),
  http.post('/api/v1/policies', async ({ request }) => {
    const p = (await request.json()) as Policy
    p.policy_id = p.policy_id || 'new-policy'
    p.enabled = false
    p.mode = 'observe'
    items.push(p)
    return HttpResponse.json(p)
  }),
  http.put('/api/v1/policies/:id', async ({ request }) => {
    const p = (await request.json()) as Policy
    const index = items.findIndex((i) => i.policy_id === p.policy_id)
    items[index] = p
    return HttpResponse.json(p)
  }),
]

const sharedSimulation = {
  account_id: 'campus-lab',
  inventory: {
    state: 'unknown',
    total: 1,
    mobile: 1,
    pc: 0,
    other: 0,
    uncertain_sessions: 0,
    coverage_complete: true,
    devices: [],
    reasons: [],
  },
  sessions: [],
  explanations: [],
  evaluations: [
    {
      policy_id: 'shared-observe',
      input: {
        known: true,
        violated: true,
        reasons: ['corroborated_shared_access_basis_requires_review'],
      },
      shared_evaluation: [
        {
          id: 'shared-proof-long-identifier-012345678901234567890123456789',
          state: 'basis_present',
          account_id: 'campus-lab',
          ip: '192.0.2.123',
          sensor_id: 'campus-sensor-long-identifier',
          campus_id: '校园模拟环境',
          access_domain: 'lab-nas',
          from: '2026-09-15T07:00:00Z',
          to: '2026-09-15T07:01:00Z',
          rule_version: 'shared-access/v1',
          config_version: '01234567890123456789012345678901',
          device_lower_bound: 1,
          quantity_known: true,
          signal_groups: ['ua_os', 'ttl_path', 'tls_stack'],
          reasons: ['corroborated_shared_access_basis_requires_review'],
          records: [
            {
              event_id: 'suricata-long-event-0123456789012345678901234567890123456789',
              source: 'suricata',
              collector_instance_id: 'lab-boot-20260915',
            },
          ],
        },
      ],
    },
  ],
}
