import { auxiliaryPaginationHandlers } from './auxiliaryPagination'
import { recognitionDimensionConflict } from '../entities/device/recognitionConflict'
import { ipTrafficObservationHandlers } from './ipTrafficObservations'
import { inventoryTraceHandlers } from './inventoryTrace'
import { sharedAccessHandlers } from './sharedAccess'
import { discoveryHandlers } from './discovery'
import { macOSDevice, macOSProfile, manufacturerReferenceDevices } from './deviceRecognition'
import { proxyProof } from './proxyProtocol'
import { domainOnlyDevice, domainOnlyProfile } from './brandInference'
import { policyHandlers } from './policies'
import {
  behaviorReportHandlers,
  blacklistHandlers,
  destinationTargetHandlers,
  notificationHandlers,
} from './notifications'
import { applicationHandlers } from './applications'
import { routerObservationHandlers } from './routerObservations'
import { violationHandlers } from './violation'
import { fingerprintLibraryHandlers } from './fingerprintLibraryHandlers'
import { srun4kAndBridgeHandlers } from './srun4kAndBridgeHandlers'
import { dpiAndActivityHandlers } from './dpiAndActivityHandlers'
import { mockEventOffset, mockPage, normalizeIp } from './mockHelpers'
import { delay, http, HttpResponse } from 'msw'

import type { CreateLabelRequest, RiskCase, CaseHistoryRow } from '../shared/api/types'
import {
  activityByIp,
  auditLogs,
  deviceInventoriesByIp,
  eventsByIp,
  evidenceByIp,
  ingestDiagnostics,
  ingestEventTypes,
  ingestStatus,
  mockSession,
  proxyReviewResponse,
  riskSnapshots,
  shadowRuns,
} from './fixtures'

const mockCases: RiskCase[] = proxyReviewResponse.items.map((item, index) => ({
  case_id: item.case_id,
  subject_type: 'ip',
  subject_id: item.ip,
  ip: item.ip,
  account_id: item.account_id,
  endpoint_id: item.endpoint_id,
  campus_id: index === 0 ? 'main' : 'north',
  status: index === 0 ? ('investigating' as const) : ('new' as const),
  priority: item.risk_score >= 90 ? ('high' as const) : ('medium' as const),
  risk_score: item.risk_score,
  risk_confidence: Math.min(0.99, Math.max(0.5, item.risk_score / 100)),
  assessment_level: item.risk_score >= 90 ? 'high' : 'suspicious',
  due_at: new Date(Date.now() + (index - 1) * 3_600_000).toISOString(),
  first_seen: item.first_seen,
  last_seen: item.last_seen,
  created_at: item.first_seen,
  updated_at: item.last_seen,
  comments: [],
  timeline: [
    {
      event_id: `timeline-${index}`,
      actor_id: 'system',
      type: 'case.created',
      created_at: item.first_seen,
    },
  ],
  evidence_snapshot: item,
}))

mockCases.unshift({
  case_id: 'router-e2e-current',
  subject_type: 'ip',
  subject_id: '192.0.2.63',
  ip: '192.0.2.63',
  endpoint_id: 'mac:d0:76:e7:fc:03:38',
  risk_kind: 'router_observation',
  status: 'new',
  priority: 'low',
  risk_score: 82,
  risk_confidence: 0.82,
  assessment_level: 'likely',
  due_at: '2026-09-30T12:23:35Z',
  first_seen: '2026-09-30T07:40:00Z',
  last_seen: '2026-09-30T07:55:00Z',
  created_at: '2026-09-30T07:40:00Z',
  updated_at: '2026-09-30T07:55:00Z',
  comments: [],
  timeline: [
    {
      event_id: 'router-timeline-created',
      actor_id: 'system',
      type: 'case.created',
      created_at: '2026-09-30T07:40:00Z',
    },
  ],
  evidence_snapshot: {
    case_id: 'router-e2e-current',
    ip: '192.0.2.63',
    endpoint_id: 'mac:d0:76:e7:fc:03:38',
    access_ids: [],
    destinations: [],
    destination_ips: [],
    destination_domains: [],
    tls_fingerprints: [],
    protocols: [],
    rule_matches: [],
    event_count: 0,
    tls_count: 0,
    quic_count: 0,
    alert_count: 0,
    confidence_level: 'medium',
    first_seen: '2026-09-30T07:40:00Z',
    last_seen: '2026-09-30T07:55:00Z',
    duration_seconds: 0,
    evidence_ids: ['router-evidence-dhcp', 'router-evidence-tls'],
    risk_score: 82,
    risk_level: 'suspicious',
    review_status: 'unreviewed',
    router_observation: {
      assessment_id: 'router-assessment-tplink',
      endpoint_id: 'mac:d0:76:e7:fc:03:38',
      ip: '192.0.2.63',
      mac: 'd0:76:e7:fc:03:38',
      brand: 'TP-Link',
      model: 'Archer',
      role: 'router',
      status: 'likely',
      confidence: 82,
      independent_sources: 2,
      sources: ['dhcp', 'tls'],
      infrastructure: false,
      brand_reference_only: false,
      association_quality: 'stable',
      ambiguous: false,
      confirmed_router: false,
      rule_version: 'router-v3',
      first_seen: '2026-09-30T07:40:00Z',
      last_seen: '2026-09-30T07:55:00Z',
      expires_at: '2026-09-30T08:55:00Z',
      conflicts: [],
      score_components: [
        {
          source_family: 'dhcp',
          evidence_id: 'router-evidence-dhcp',
          score: 45,
          explanation: 'DHCP 厂商类标识与路由设备特征一致',
        },
        {
          source_family: 'tls',
          evidence_id: 'router-evidence-tls',
          score: 37,
          explanation: 'TLS 管理面证据与设备身份一致',
        },
      ],
    },
  },
})

mockCases.unshift({
  case_id: 'shared-e2e-current',
  subject_type: 'ip',
  subject_id: '192.0.2.22',
  ip: '192.0.2.22',
  endpoint_id: 'mac:20:3a:eb:e9:de:10',
  risk_kind: 'shared_access',
  status: 'new',
  priority: 'high',
  risk_score: 90,
  risk_confidence: 0.9,
  assessment_level: 'confirmed',
  due_at: '2026-09-30T11:23:35Z',
  first_seen: '2026-09-30T07:45:00Z',
  last_seen: '2026-09-30T07:55:00Z',
  created_at: '2026-09-30T07:45:00Z',
  updated_at: '2026-09-30T07:55:00Z',
  comments: [],
  timeline: [
    {
      event_id: 'shared-timeline-created',
      actor_id: 'system',
      type: 'case.created',
      created_at: '2026-09-30T07:45:00Z',
    },
  ],
  evidence_snapshot: {
    case_id: 'shared-e2e-current',
    ip: '192.0.2.22',
    endpoint_id: 'mac:20:3a:eb:e9:de:10',
    access_ids: [],
    destinations: [],
    destination_ips: [],
    destination_domains: [],
    tls_fingerprints: [],
    protocols: [],
    rule_matches: [],
    event_count: 2,
    tls_count: 0,
    quic_count: 0,
    alert_count: 0,
    confidence_level: 'high',
    first_seen: '2026-09-30T07:45:00Z',
    last_seen: '2026-09-30T07:55:00Z',
    duration_seconds: 600,
    evidence_ids: ['shared-observation'],
    risk_score: 90,
    risk_level: 'confirmed',
    review_status: 'unreviewed',
    shared_access: {
      observation_id: 'shared-observation',
      generation_id: 'shared-generation',
      status: 'confirmed',
      confidence: 90,
      strong_anchor: 'ieee1905_association',
      device_lower_bound: 2,
      coverage_state: 'verified',
      window_start: '2026-09-30T07:45:00Z',
      window_end: '2026-09-30T07:55:00Z',
      signal_groups: ['confirmed_same_exit_endpoints', 'ieee1905_association'],
      reasons: ['被动 EasyMesh 关联状态确认多个终端同时接入'],
      source_event_ids: ['control-a', 'control-b'],
      anchor_identities: ['aa:aa:aa:aa:aa:aa', 'bb:bb:bb:bb:bb:bb'],
      reference_device_count_24h: 1,
    },
  },
})

const mockOrganization = {
  campuses: [
    { campus_id: 'main', code: 'MAIN', name: '主校区', enabled: true },
    { campus_id: 'north', code: 'NORTH', name: '北校区', enabled: true },
  ],
  buildings: [
    { building_id: 'lib', campus_id: 'main', code: 'LIB', name: '图书馆', enabled: true },
  ],
  network_zones: [
    {
      network_zone_id: 'student-wifi',
      campus_id: 'main',
      name: '学生无线网',
      cidrs: ['10.20.0.0/16'],
      ssids: ['Campus-WiFi'],
      vlans: ['120'],
      enabled: true,
    },
  ],
  access_points: [
    {
      access_point_id: 'ap-lib-01',
      campus_id: 'main',
      building_id: 'lib',
      network_zone_id: 'student-wifi',
      kind: 'ap',
      name: '图书馆一层 AP',
      management_ip: '10.1.1.10',
      enabled: true,
    },
  ],
}

const mockConnectors = [
  {
    connector_type: 'srun4k' as const,
    connector_id: 'portal-gateway',
    name: '4K 认证系统',
    endpoint_url: 'https://192.0.2.190:8001',
    action_mapping: { account_policy_v1: 'supported', 'session.disconnect': 'online-drop' },
    mode: 'shadow' as const,
    enabled: true,
    shadow_ready: false,
    shadow_candidate_count: 12,
    shadow_reviewed_count: 10,
    shadow_accuracy: 0.9,
    updated_at: new Date().toISOString(),
  },
]
const mockActions: Array<Record<string, unknown>> = [
  {
    action_id: 'act-4stage-notify',
    idempotency_key: 'act-4stage-notify',
    action_type: 'notify',
    subject_type: 'account',
    subject_id: '2024010815',
    account_id: '2024010815',
    ip: '10.133.2.88',
    campus_id: 'ncu',
    mode: 'record_only',
    status: 'recorded',
    evidence_review_status: 'rule_verified',
    retry_count: 0,
    evidence_ids: ['shared-4stage-demo'],
    policy_parameters: {
      decision_id: 'dec-4stage-notify',
      policy_id: 'mock:dorm-4stage-record-only',
      policy_revision: 1,
      observation_id: 'shared-4stage-demo',
    },
    created_by: 'policy_engine',
    created_at: '2026-11-30T01:05:02Z',
    updated_at: '2026-11-30T01:05:02Z',
  },
  {
    action_id: 'act-4stage-ratelimit',
    idempotency_key: 'act-4stage-ratelimit',
    action_type: 'rate_limit',
    subject_type: 'account',
    subject_id: '2024010815',
    account_id: '2024010815',
    ip: '10.133.2.88',
    campus_id: 'ncu',
    mode: 'record_only',
    status: 'recorded',
    evidence_review_status: 'rule_verified',
    retry_count: 0,
    evidence_ids: ['shared-4stage-demo'],
    policy_parameters: {
      decision_id: 'dec-4stage-ratelimit',
      policy_id: 'mock:dorm-4stage-record-only',
      policy_revision: 1,
      observation_id: 'shared-4stage-demo',
      rate_kbps: 2048,
      duration_seconds: 1800,
    },
    created_by: 'policy_engine',
    created_at: '2026-11-30T01:15:02Z',
    updated_at: '2026-11-30T01:15:02Z',
  },
  {
    action_id: 'act-4stage-disconnect',
    idempotency_key: 'act-4stage-disconnect',
    action_type: 'disconnect',
    subject_type: 'account',
    subject_id: '2024010815',
    account_id: '2024010815',
    ip: '10.133.2.88',
    campus_id: 'ncu',
    mode: 'record_only',
    status: 'recorded',
    evidence_review_status: 'rule_verified',
    retry_count: 0,
    evidence_ids: ['shared-4stage-demo'],
    policy_parameters: {
      decision_id: 'dec-4stage-disconnect',
      policy_id: 'mock:dorm-4stage-record-only',
      policy_revision: 1,
      observation_id: 'shared-4stage-demo',
    },
    created_by: 'policy_engine',
    created_at: '2026-11-30T01:30:02Z',
    updated_at: '2026-11-30T01:30:02Z',
  },
  {
    action_id: 'act-4stage-block',
    idempotency_key: 'act-4stage-block',
    action_type: 'block',
    subject_type: 'account',
    subject_id: '2024010815',
    account_id: '2024010815',
    ip: '10.133.2.88',
    campus_id: 'ncu',
    mode: 'record_only',
    status: 'recorded',
    evidence_review_status: 'rule_verified',
    retry_count: 0,
    evidence_ids: ['shared-4stage-demo'],
    policy_parameters: {
      decision_id: 'dec-4stage-block',
      policy_id: 'mock:dorm-4stage-record-only',
      policy_revision: 1,
      observation_id: 'shared-4stage-demo',
      duration_seconds: 86400,
    },
    created_by: 'policy_engine',
    created_at: '2026-11-30T02:00:02Z',
    updated_at: '2026-11-30T02:00:02Z',
  },
  {
    action_id: 'shared-record:shared-observe-demo',
    idempotency_key: 'shared-record:shared-observe-demo',
    action_type: 'disconnect',
    subject_type: 'account',
    subject_id: 'campus-student-001',
    account_id: 'campus-student-001',
    ip: '192.0.2.44',
    campus_id: 'ncu',
    mode: 'record_only',
    status: 'recorded',
    evidence_review_status: 'rule_verified',
    retry_count: 0,
    evidence_ids: ['shared-behavior-test'],
    policy_parameters: {
      decision_id: 'shared-observe-demo',
      episode_id: 'shared-observe-demo',
      policy_id: 'builtin:shared-access-observe',
      policy_revision: 1,
      evidence_version: '8e79c1a7fabc0123456789abcdef012345',
      observation_id: 'shared-behavior-test',
    },
    created_by: 'shared_observation',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
]
const mockUsers = [
  {
    user_id: 'admin-1',
    username: 'admin',
    display_name: '系统管理员',
    role: 'admin',
    disabled: false,
  },
  {
    user_id: 'reviewer-1',
    username: 'reviewer',
    display_name: '风险复核员',
    role: 'reviewer',
    disabled: false,
  },
]
const mockCampusExceptions = [
  {
    exception_id: 'exception-webvpn',
    scope_type: 'domain',
    scope_value: 'vpn.henu.edu.cn',
    reason: '学校 WebVPN',
    ruleset_version: 'campus-exceptions-v1',
    valid_from: new Date().toISOString(),
    enabled: true,
    created_by: 'admin-1',
    created_at: new Date().toISOString(),
  },
]

export const handlers = [
  ...auxiliaryPaginationHandlers,
  ...ipTrafficObservationHandlers,
  ...violationHandlers,
  http.get('/api/v1/whitelist', () =>
    HttpResponse.json({
      items: [],
      page: { total: 0, limit: 20 },
      checked_at: new Date().toISOString(),
    }),
  ),
  ...notificationHandlers,
  ...blacklistHandlers,
  ...destinationTargetHandlers,
  ...behaviorReportHandlers,
  ...sharedAccessHandlers,
  ...discoveryHandlers,
  ...routerObservationHandlers,
  http.get('/api/v1/events/proxy-fixture', () =>
    HttpResponse.json({
      event_id: 'proxy-fixture',
      type: 'proxy_transaction',
      source: 'zeek',
      timestamp: proxyProof.response_at,
      proxy_protocol: proxyProof,
    }),
  ),
  ...applicationHandlers,
  http.get('/api/v1/policy-decisions/shared-trend', ({ request }) => {
    const short = new URL(request.url).searchParams.get('window') === '15m'
    const bucketMinutes = short ? 1 : 5
    const count = short ? 15 : 12
    const interval = bucketMinutes * 60_000
    const to = Math.floor(Date.now() / interval) * interval
    const from = to - count * interval
    const time = (value: number) => new Date(value).toISOString()
    return HttpResponse.json({
      from: time(from),
      to: time(to),
      bucket_minutes: bucketMinutes,
      buckets: Array.from({ length: count }, (_, i) => ({
        from: time(from + i * interval),
        matched: i === 8 ? 2 : 0,
        insufficient: 26 + i * 3,
        expired: 12 + (i % 3) * 7,
      })),
    })
  }),
  ...policyHandlers,
  http.get('/api/v1/session', async () => {
    await delay(120)
    return HttpResponse.json(mockSession)
  }),
  http.get('/api/v1/license', () =>
    HttpResponse.json({
      enforced: true,
      valid: true,
      blocked: false,
      state: 'valid',
      project: 'srun-dpi',
      machine_id: '03000200-0400-0500-0006-000700080009',
      machine_id_source: 'dmi_product_uuid',
      algorithm: 'rsa',
      license_type: 'prod',
      issued_at: '2026-12-01T00:00:00Z',
      expires_at: '2027-12-01T23:59:59Z',
      permanent: false,
      days_remaining: 359,
      warning: false,
      warning_days: 15,
      qr_url:
        'https://applink.dingtalk.com/page/link?url=https%3A%2F%2Flicense.srun.com%3Fproject%3Dsrun-dpi%26machine_id%3D03000200-0400-0500-0006-000700080009',
      online_check_enabled: true,
      online_status: 'ok',
      last_online_sync_at: '2026-12-07T04:00:00Z',
      activated_at: '2026-12-01T00:10:00Z',
      activated_by: 'admin',
      clock_status: 'ok',
      checked_at: '2026-12-07T05:30:00Z',
    }),
  ),
  http.post('/api/v1/license/activate', async ({ request }) => {
    const payload = (await request.json()) as { license_code?: string }
    if (!payload.license_code?.trim()) {
      return HttpResponse.json(
        { code: 'license_activate_failed', message: '授权码不能为空' },
        { status: 400 },
      )
    }
    return HttpResponse.json({
      enforced: true,
      valid: true,
      blocked: false,
      state: 'valid',
      project: 'srun-dpi',
      machine_id: '03000200-0400-0500-0006-000700080009',
      machine_id_source: 'dmi_product_uuid',
      algorithm: 'rsa',
      license_type: 'prod',
      issued_at: '2026-12-07T00:00:00Z',
      permanent: true,
      warning: false,
      warning_days: 15,
      qr_url:
        'https://applink.dingtalk.com/page/link?url=https%3A%2F%2Flicense.srun.com%3Fproject%3Dsrun-dpi%26machine_id%3D03000200-0400-0500-0006-000700080009',
      online_check_enabled: true,
      online_status: 'ok',
      activated_at: new Date().toISOString(),
      activated_by: 'admin',
      clock_status: 'ok',
      checked_at: new Date().toISOString(),
    })
  }),
  http.post('/api/v1/license/sync', () =>
    HttpResponse.json({
      enforced: false,
      valid: true,
      blocked: false,
      state: 'valid',
      project: 'srun-dpi',
      machine_id: '03000200-0400-0500-0006-000700080009',
      machine_id_source: 'dmi_product_uuid',
      algorithm: 'rsa',
      license_type: 'prod',
      permanent: true,
      warning: false,
      warning_days: 15,
      qr_url:
        'https://applink.dingtalk.com/page/link?url=https%3A%2F%2Flicense.srun.com%3Fproject%3Dsrun-dpi%26machine_id%3D03000200-0400-0500-0006-000700080009',
      online_check_enabled: true,
      online_status: 'ok',
      last_online_sync_at: new Date().toISOString(),
      clock_status: 'ok',
      checked_at: new Date().toISOString(),
    }),
  ),
  http.get('/api/v1/api-tokens', () =>
    HttpResponse.json({
      items: [
        {
          token_id: 'tok_demo_001',
          name: '校内网管平台只读查询',
          description: '供信息中心工单与排障脚本查询 IP/账号路由器状态',
          token_prefix: 'ps_live_a1b2c3d4...',
          scopes: ['open-api:read', 'mcp:read'],
          status: 'active',
          created_by: 'admin',
          created_at: '2026-12-15T02:00:00Z',
          last_used_at: '2026-12-15T04:10:00Z',
          last_used_ip: '222.204.3.10',
          total_requests: 12,
          error_requests: 0,
        },
      ],
    }),
  ),
  http.get('/api/v1/api-tokens/logs', () =>
    HttpResponse.json({
      items: [
        {
          id: 101,
          token_id: 'tok_demo_001',
          token_name: '校内网管平台只读查询',
          method: 'GET',
          endpoint: '/open/router-status/by-ip',
          target: 'ip=10.133.3.149',
          status_code: 200,
          duration_ms: 14,
          client_ip: '222.204.3.179',
          created_at: '2026-12-15T06:26:37Z',
        },
      ],
    }),
  ),
  http.post('/api/v1/api-tokens', async ({ request }) => {
    const body = (await request.json()) as {
      name?: string
      description?: string
      scopes?: string[]
    }
    const now = new Date().toISOString()
    return HttpResponse.json(
      {
        token: {
          token_id: 'tok_demo_created',
          name: body.name || '新 API Token',
          description: body.description || '',
          token_prefix: 'ps_live_9f8e7d6c...',
          scopes: body.scopes?.length ? body.scopes : ['open-api:read'],
          status: 'active',
          created_by: 'admin',
          created_at: now,
        },
        plain_token: 'ps_live_9f8e7d6c5b4a3210fedcba9876543210abcdef12',
      },
      { status: 201 },
    )
  }),
  http.post('/api/v1/api-tokens/:id/revoke', ({ params }) =>
    HttpResponse.json({
      token_id: String(params.id),
      name: '校内网管平台只读查询',
      token_prefix: 'ps_live_a1b2c3d4...',
      scopes: ['open-api:read', 'mcp:read'],
      status: 'revoked',
      created_by: 'admin',
      created_at: '2026-12-15T02:00:00Z',
      revoked_at: new Date().toISOString(),
      revoked_by: 'admin',
    }),
  ),
  http.delete('/api/v1/api-tokens/:id', ({ params }) =>
    HttpResponse.json({ deleted: true, token_id: String(params.id) }),
  ),
  http.get('/api/v1/open/router-status/by-ip', ({ request }) => {
    const url = new URL(request.url)
    const ip = url.searchParams.get('ip') || '10.133.3.149'
    const days = Number(url.searchParams.get('days') || '7')
    return HttpResponse.json({
      query: { ip, days, include_history: true },
      as_of: '2026-12-15T04:15:00Z',
      using_router: true,
      suspected_router: true,
      using_shared_proxy: false,
      router_verdict: 'confirmed',
      shared_proxy_verdict: 'none',
      verdict_scope: 'current',
      summary: '当前在线且已确认使用 TP-Link TL-XDR3010 路由器（当前绑定账号 416100260049）',
      current: {
        online: true,
        ip,
        ip_family: 'ipv4',
        account_id: '416100260049',
        endpoint_id: 'mac:9c:47:82:fa:15:fa',
        mac: '9c:47:82:fa:15:fa',
        vlan: '3391',
        router_verdict: 'confirmed',
        shared_proxy_verdict: 'none',
        is_router: true,
        device_type: 'router',
        brand: 'TP-Link',
        model: 'TL-XDR3010',
        confidence: 88,
        risk_status: 'confirmed',
        evidence_summary: ['命中路由器协议指纹与 OUI 特征'],
        last_seen: '2026-12-15T04:14:00Z',
      },
      history: {
        window_days: days,
        router_verdict: 'confirmed',
        shared_proxy_verdict: 'none',
        record_count: 1,
        records: [
          {
            source: 'router_assessment',
            record_id: 'ra-demo-1',
            ip,
            account_id: '416100260049',
            mac: '9c:47:82:fa:15:fa',
            vlan: '3391',
            router_verdict: 'confirmed',
            shared_proxy_verdict: 'none',
            brand: 'TP-Link',
            model: 'TL-XDR3010',
            confidence: 88,
            evidence_summary: ['命中特征来源: dhcp / oui'],
            last_seen: '2026-12-15T04:14:00Z',
            matches_current_account: true,
          },
        ],
      },
    })
  }),
  http.get('/api/v1/open/router-status/by-account', ({ request }) => {
    const url = new URL(request.url)
    const accountId = url.searchParams.get('account_id') || '416100260049'
    const days = Number(url.searchParams.get('days') || '7')
    return HttpResponse.json({
      query: { account_id: accountId, days, include_history: true },
      as_of: '2026-12-15T04:15:00Z',
      using_router: true,
      suspected_router: true,
      using_shared_proxy: false,
      router_verdict: 'confirmed',
      shared_proxy_verdict: 'none',
      verdict_scope: 'current',
      summary: '账号当前在线（1 台设备），已确认正在使用路由器',
      online: true,
      campus_id: 'ncu-main',
      online_device_count: 1,
      online_devices: [
        {
          online: true,
          ip: '10.133.3.149',
          ip_family: 'ipv4',
          account_id: accountId,
          endpoint_id: 'mac:9c:47:82:fa:15:fa',
          mac: '9c:47:82:fa:15:fa',
          vlan: '3391',
          router_verdict: 'confirmed',
          shared_proxy_verdict: 'none',
          is_router: true,
          device_type: 'router',
          brand: 'TP-Link',
          model: 'TL-XDR3010',
          confidence: 88,
          risk_status: 'confirmed',
          evidence_summary: ['命中路由器协议指纹与 OUI 特征'],
          last_seen: '2026-12-15T04:14:00Z',
        },
      ],
      history: {
        window_days: days,
        router_verdict: 'confirmed',
        shared_proxy_verdict: 'none',
        record_count: 0,
        records: [],
      },
    })
  }),
  http.get('/api/v1/behavior-anomalies/overview', () =>
    HttpResponse.json({
      enabled: true,
      builtin_pack_version: 'builtin-oss-2026.12.07',
      total_open: 4,
      critical_count: 1,
      high_count: 2,
      medium_count: 1,
      low_count: 0,
      affected_ips: 4,
      affected_accounts: 3,
      category_counts: {
        c2_tunnel: 1,
        malware_mining: 1,
        baseline_abuse: 1,
        compliance_risk: 1,
      },
      status_counts: {
        open: 4,
        confirmed: 0,
        false_positive: 0,
        whitelisted: 0,
      },
      latest_run: {
        run_id: 'ba-run-mock-1',
        trigger: 'scheduled',
        status: 'completed',
        lookback_hours: 24,
        findings_count: 4,
        high_risk_count: 3,
        duration_ms: 1420,
        started_at: '2026-12-07T05:40:00Z',
        finished_at: '2026-12-07T05:40:01Z',
      },
    }),
  ),
  http.get('/api/v1/behavior-anomalies', () =>
    HttpResponse.json({
      items: [
        {
          finding_id: 'ba-mock-1',
          bucket_date: '2026-12-07',
          subject_ip: '10.151.135.29',
          account_id: '2023001841',
          campus_id: 'ncu',
          category: 'c2_tunnel',
          rule_key: 'tunnel_ddns_c2',
          rule_name: '私搭穿透通道暴露校内设备',
          severity: 'high',
          score: 84,
          status: 'open',
          title: '访问了Cloudflare 临时穿透工具：cho-areas-detailed-basics.trycloudflare.com',
          summary: '设备 10.151.135.29 最近访问了 1 个风险网址（共 5 次），属于「Cloudflare 临时穿透工具」。',
          primary_value: 'trycloudflare.com',
          evidence: ['cho-areas-detailed-basics.trycloudflare.com'],
          metrics: { total_hits: 5, unique_domains: 1, indicator: 'Cloudflare 临时穿透工具' },
          first_seen: '2026-12-07T02:10:00Z',
          last_seen: '2026-12-07T05:25:00Z',
          updated_at: '2026-12-07T05:40:01Z',
        },
        {
          finding_id: 'ba-mock-2',
          bucket_date: '2026-12-07',
          subject_ip: '10.202.148.13',
          account_id: '2022004912',
          campus_id: 'ncu',
          category: 'malware_mining',
          rule_key: 'mining_port_activity',
          rule_name: '疑似电脑在偷偷挖矿',
          severity: 'critical',
          score: 90,
          status: 'open',
          title: '成功连上14444 端口（挖矿软件最常用）',
          summary: '设备 10.202.148.13 最近 24 小时多次成功连上「14444 端口（挖矿软件最常用）」（持续出现在 6 个 10 分钟时段内），普通上网一般不会连这个端口。',
          primary_value: '10.202.148.13',
          evidence: ['成功连上 · 端口 14444（持续 6 个时段）'],
          metrics: { dst_port: 14444, proto: 'tcp_synack', buckets_10m: 6, port_label: '14444 端口（挖矿软件最常用）' },
          first_seen: '2026-12-06T20:00:00Z',
          last_seen: '2026-12-07T05:30:00Z',
          updated_at: '2026-12-07T05:40:01Z',
        },
      ],
      total: 2,
      page: 1,
      limit: 20,
    }),
  ),
  http.post('/api/v1/behavior-anomalies/scan', () =>
    HttpResponse.json({
      run_id: `ba-run-${Date.now()}`,
      trigger: 'manual',
      status: 'completed',
      lookback_hours: 24,
      findings_count: 2,
      high_risk_count: 2,
      duration_ms: 980,
      started_at: new Date().toISOString(),
      finished_at: new Date().toISOString(),
    }),
  ),
  http.post('/api/v1/behavior-anomalies/:findingId/review', async ({ params, request }) => {
    const body = (await request.json()) as { status: string; note?: string }
    return HttpResponse.json({
      finding_id: String(params.findingId),
      bucket_date: '2026-12-07',
      subject_ip: '10.151.135.29',
      category: 'c2_tunnel',
      rule_key: 'tunnel_ddns_c2',
      rule_name: '临时内网穿透或动态域名外联',
      severity: 'high',
      score: 84,
      status: body.status,
      title: 'Cloudflare Quick Tunnel',
      summary: '已更新研判状态',
      evidence: [],
      metrics: {},
      first_seen: '2026-12-07T02:10:00Z',
      last_seen: '2026-12-07T05:25:00Z',
      updated_at: new Date().toISOString(),
      reviewed_by: 'admin',
      review_note: body.note ?? '',
    })
  }),
  http.get('/api/v1/behavior-anomalies/rules', () =>
    HttpResponse.json({
      config: {
        enabled: true,
        scan_interval_minutes: 15,
        lookback_hours: 24,
        beacon_min_count: 24,
        beacon_min_span_hours: 3,
        beacon_max_cv: 0.15,
        dns_tunnel_min_subdomains: 30,
        dns_tunnel_min_entropy: 3.6,
        dns_tunnel_min_label_len: 20,
        baseline_min_active_hours: 12,
        baseline_min_peak_hits: 400,
        baseline_burst_ratio: 10,
        late_night_min_hits: 1500,
        late_night_min_ratio: 0.65,
        port_fanout_threshold: 1000,
        mining_port_min_buckets: 6,
        mining_port_max_dst_ips: 3,
        enable_overseas_media: true,
        notify_high_risk: false,
        report_high_risk_northbound: false,
      },
      builtin_pack_version: 'builtin-oss-2026.12.07-v2',
      builtin_domains: 9912,
      builtin_ports: 7,
      builtin_whitelist: 72,
      custom_rules: [],
      recent_runs: [],
    }),
  ),
  http.put('/api/v1/behavior-anomalies/config', async ({ request }) =>
    HttpResponse.json(await request.json()),
  ),
  http.post('/api/v1/behavior-anomalies/rules/import', () => HttpResponse.json({ imported: 1 })),
  http.delete('/api/v1/behavior-anomalies/rules/:ruleId', () => new HttpResponse(null, { status: 204 })),
  http.post('/api/v1/auth/login', () => HttpResponse.json(mockSession)),
  http.post('/api/v1/auth/logout', () => new HttpResponse(null, { status: 204 })),
  http.get('/api/v1/users', () =>
    HttpResponse.json({
      items: mockUsers,
      page: { limit: 20, next_cursor: null, total: mockUsers.length },
    }),
  ),
  http.post('/api/v1/users', async ({ request }) => {
    const payload = (await request.json()) as Record<string, unknown>
    const item = {
      user_id: `user-${Date.now()}`,
      username: String(payload.username),
      display_name: String(payload.display_name),
      role: String(payload.role),
      disabled: false,
    }
    mockUsers.push(item)
    return HttpResponse.json(item, { status: 201 })
  }),
  http.post('/api/v1/users/:userId/:operation', ({ params }) => {
    const item = mockUsers.find((entry) => entry.user_id === params.userId)
    if (!item) return new HttpResponse(null, { status: 404 })
    if (params.operation === 'disable') item.disabled = true
    if (params.operation === 'enable') item.disabled = false
    return HttpResponse.json(item)
  }),
  http.get('/api/v1/campus-exceptions', () =>
    HttpResponse.json({
      items: mockCampusExceptions,
      page: { limit: 20, next_cursor: null, total: mockCampusExceptions.length },
    }),
  ),
  http.post('/api/v1/campus-exceptions', async ({ request }) => {
    const payload = (await request.json()) as Record<string, unknown>
    const item = {
      ...payload,
      exception_id: `exception-${Date.now()}`,
      enabled: true,
      created_by: 'admin-1',
      created_at: new Date().toISOString(),
    }
    mockCampusExceptions.push(item as (typeof mockCampusExceptions)[number])
    return HttpResponse.json(item, { status: 201 })
  }),
  http.post('/api/v1/campus-exceptions/:exceptionId/disable', ({ params }) => {
    const item = mockCampusExceptions.find((entry) => entry.exception_id === params.exceptionId)
    if (!item) return new HttpResponse(null, { status: 404 })
    item.enabled = false
    return HttpResponse.json(item)
  }),
  http.get('/api/v1/cases', ({ request }) => {
    const url = new URL(request.url)
    const includeRouterObservations =
      url.searchParams.get('include_router_observations') !== 'false'
    const result = mockPage(
      mockCases.filter(
        (item) =>
          (includeRouterObservations || item.risk_kind !== 'router_observation') &&
          (!url.searchParams.get('status') || item.status === url.searchParams.get('status')),
      ),
      url,
    )
    return HttpResponse.json(result)
  }),
  http.get('/api/v1/cases/:caseId/history/:kind', ({ params, request }) => {
    const item = mockCases.find((entry) => entry.case_id === params.caseId)
    if (!item) return new HttpResponse(null, { status: 404 })
    const evidence = item.evidence_snapshot
    const rows: CaseHistoryRow[] =
      params.kind === 'evidence'
        ? evidence
          ? Array.from({ length: 45 }, (_, index) => ({
              snapshot_id: `${item.case_id}-snapshot-${45 - index}`,
              evidence,
              ruleset_version: 'review-v1',
              created_at: item.created_at,
            }))
          : []
        : params.kind === 'comments'
          ? (item.comments ?? [])
          : (item.timeline ?? []).slice().reverse()
    return HttpResponse.json(mockPage(rows, new URL(request.url)))
  }),
  http.get('/api/v1/cases/:caseId', ({ params }) => {
    const item = mockCases.find((entry) => entry.case_id === params.caseId)
    return item ? HttpResponse.json(item) : new HttpResponse(null, { status: 404 })
  }),
  http.post('/api/v1/cases/batch', async ({ request }) => {
    const payload = (await request.json()) as {
      case_ids: string[]
      operation: 'assign' | 'close'
      assignee_id?: string
    }
    const items = mockCases.filter((item) => payload.case_ids.includes(item.case_id))
    for (const item of items) {
      if (payload.operation === 'assign')
        Object.assign(item, { assignee_id: payload.assignee_id, status: 'assigned' })
      else Object.assign(item, { status: 'closed' })
    }
    return HttpResponse.json({ items, updated: items.length })
  }),
  http.post('/api/v1/cases/:caseId/:operation', async ({ params, request }) => {
    const item = mockCases.find((entry) => entry.case_id === params.caseId)
    if (!item) return new HttpResponse(null, { status: 404 })
    const payload = (await request.json()) as Record<string, string>
    if (params.operation === 'assign')
      Object.assign(item, { assignee_id: payload.assignee_id, status: 'assigned' })
    if (params.operation === 'status') Object.assign(item, { status: payload.status })
    if (params.operation === 'priority') Object.assign(item, { priority: payload.priority })
    if (params.operation === 'disposition')
      Object.assign(item, { disposition: payload.disposition, status: 'resolved' })
    if (params.operation === 'comments')
      (item.comments ??= []).push({
        comment_id: `comment-${Date.now()}`,
        author_id: mockSession.user.id,
        body: payload.body,
        created_at: new Date().toISOString(),
      })
    return HttpResponse.json(item)
  }),
  http.get('/api/v1/organization', ({ request }) => {
    const url = new URL(request.url)
    const kind = url.searchParams.get('kind') as keyof typeof mockOrganization | null
    if (!kind) return HttpResponse.json(mockOrganization)
    const items = (mockOrganization[kind] ?? []) as Array<Record<string, unknown>>
    const result = mockPage(items, url)
    return HttpResponse.json(result)
  }),
  http.post('/api/v1/organization/:kind', async ({ params, request }) => {
    const payload = (await request.json()) as Record<string, unknown>
    const collection =
      params.kind === 'campuses'
        ? mockOrganization.campuses
        : params.kind === 'buildings'
          ? mockOrganization.buildings
          : params.kind === 'network-zones'
            ? mockOrganization.network_zones
            : params.kind === 'access-points'
              ? mockOrganization.access_points
              : undefined
    if (!collection) return new HttpResponse(null, { status: 404 })
    collection.push(payload as never)
    return HttpResponse.json(payload, { status: 201 })
  }),
  http.get('/api/v1/actions/connectors', () =>
    HttpResponse.json({ items: mockConnectors, global_stop: false, read_only: false }),
  ),
  http.post('/api/v1/actions/connectors', async ({ request }) => {
    const payload = (await request.json()) as (typeof mockConnectors)[number] & { secret?: string }
    const existing = mockConnectors.findIndex((item) => item.connector_id === payload.connector_id)
    const item = {
      ...payload,
      shadow_ready: existing >= 0 ? mockConnectors[existing].shadow_ready : false,
      updated_at: new Date().toISOString(),
    }
    delete item.secret
    if (existing >= 0) mockConnectors[existing] = item
    else mockConnectors.push(item)
    return HttpResponse.json(item)
  }),
  http.post('/api/v1/actions/connectors/:connectorId/test', ({ params }) =>
    HttpResponse.json({
      connector_id: params.connectorId,
      reachable: true,
      checked_at: new Date().toISOString(),
    }),
  ),
  http.post('/api/v1/actions/connectors/:connectorId/4k-sync', ({ params }) =>
    HttpResponse.json({
      connector_id: params.connectorId,
      source: 'srun-office',
      online_total: 16,
      identity_accounts: 12,
      identity_sessions: 16,
      products: 3,
      groups: 2,
      controls: 4,
      capabilities: ['disconnect'],
      directory_ready: true,
    }),
  ),
  ...srun4kAndBridgeHandlers,
  http.get('/api/v1/actions', ({ request }) => {
    const result = mockPage(mockActions, new URL(request.url))
    return HttpResponse.json(result)
  }),
  http.get('/api/v1/actions/:actionId/native-observations', ({ request }) => {
    const older = new URL(request.url).searchParams.has('before')
    return HttpResponse.json({
      items: [
        {
          id: older ? '9007199254740992' : '9007199254740993',
          step_failed: !older,
          recorded_at: '2026-09-15T09:00:00Z',
          result: {
            delivery: older ? 'acknowledged' : 'uncertain',
            observation: older ? 'online' : 'absent',
            reserved_at: '2026-09-15T08:59:00Z',
          },
        },
      ],
      ...(older ? {} : { next_before: '9007199254740993' }),
    })
  }),
  http.post('/api/v1/actions/execute', async ({ request }) => {
    const payload = (await request.json()) as Record<string, string>
    const action = {
      ...payload,
      action_id: `action-${Date.now()}`,
      idempotency_key: 'mock',
      subject_id: payload.ip,
      mode: 'shadow',
      status: 'shadow',
      blockers: [],
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    }
    mockActions.unshift(action)
    return HttpResponse.json(action, { status: 202 })
  }),
  http.post('/api/v1/actions/:actionId/revoke', ({ params }) =>
    HttpResponse.json({
      action_id: params.actionId,
      status: 'revoked',
      updated_at: new Date().toISOString(),
    }),
  ),
  http.post('/api/v1/actions/emergency-stop', () => HttpResponse.json({ global_stop: true })),
  ...dpiAndActivityHandlers,
  http.get('/api/v1/risks/stream-cutover', () =>
    HttpResponse.json({
      active: true,
      status: {
        sensor_id: 'mock-sensor',
        cancel_id: 'mock-audit-2',
        accepted_after: '2026-10-26T06:40:03Z',
        canceled_subjects: 4563,
        prior_canceled_subjects: 40504,
        audited_at: '2026-10-26T06:40:04Z',
        pending_subjects: 18,
        pending_older_than_5s: 3,
        router_gap: {
          cancel_id: 'mock-router-audit',
          indexed_after: '2026-10-26T06:42:00Z',
          canceled_index_rows: 5060,
          prior_processed_events: 58050,
          audited_at: '2026-10-26T06:42:02Z',
        },
        prior_router_canceled_index_rows: 0,
        source_gap: {
          epoch: 'packet-fresh',
          source_owner: 'packet-sidecar',
          canceled_records: 742819,
          canceled_bytes: 567763339,
          audit_batches: 68,
          manifest_sha256: 'a'.repeat(64),
          cutoff_at: '2026-10-26T06:38:56Z',
        },
        source_gaps: [
          {
            epoch: 'handshake-fresh',
            source_owner: 'handshake-sidecar',
            canceled_records: 44764,
            canceled_bytes: 52332842,
            audit_batches: 7,
            manifest_sha256: 'b'.repeat(64),
            cutoff_at: '2026-10-26T06:38:56Z',
          },
          {
            epoch: 'packet-fresh',
            source_owner: 'packet-sidecar',
            canceled_records: 742819,
            canceled_bytes: 567763339,
            audit_batches: 68,
            manifest_sha256: 'a'.repeat(64),
            cutoff_at: '2026-10-26T06:38:56Z',
          },
        ],
      },
    }),
  ),
  http.get('/api/v1/risks', ({ request }) => {
    const url = new URL(request.url)
    const level = url.searchParams.get('level')
    const q = url.searchParams.get('q')?.toLowerCase()
    const limit = Number(url.searchParams.get('limit') ?? 50)
    const filtered = riskSnapshots
      .filter((item) => !level || item.level === level)
      .filter(
        (item) => !q || item.ip.toLowerCase().includes(q) || item.summary.toLowerCase().includes(q),
      )
      .slice(0, limit)

    return HttpResponse.json({
      items: filtered,
      page: { limit, next_cursor: null, total: filtered.length },
    })
  }),
  http.get('/api/v1/ips/:ip/risk', ({ params }) => {
    const ip = normalizeIp(String(params.ip))
    const snapshot = riskSnapshots.find((item) => item.ip === ip)
    return snapshot ? HttpResponse.json(snapshot) : HttpResponse.json(riskSnapshots[3])
  }),
  http.get('/api/v1/ips/:ip/evidence', ({ params }) => {
    const ip = normalizeIp(String(params.ip))
    return HttpResponse.json({ evidence: evidenceByIp[ip] ?? [] })
  }),
  http.get('/api/v1/ips/:ip/activity', ({ params }) => {
    const ip = normalizeIp(String(params.ip))
    return HttpResponse.json(
      activityByIp[ip] ?? {
        ip,
        window: 'latest-run',
        event_count: 0,
        event_type_counts: [],
        protocol_counts: [],
        top_domains: [],
        top_http_hosts: [],
        top_tls_sni: [],
        top_user_agents: [],
        top_tls_fingerprints: [],
        top_dst_ports: [],
        top_dst_ips: [],
        recent_accesses: [],
      },
    )
  }),
  http.get('/api/v1/ips/:ip/devices', ({ params }) => {
    const ip = normalizeIp(String(params.ip))
    return HttpResponse.json(
      deviceInventoriesByIp[ip] ?? {
        ip,
        window: '1h',
        suspected_device_count: 0,
        confidence: 0,
        status: 'insufficient_signal',
        summary: '当前流量记录中没有足够设备识别信号，无法判断该 IP 背后设备数量或品牌',
        devices: [],
        signals: [],
        conflicts: [],
      },
    )
  }),
  http.get('/api/v1/discovery/trends', ({ request }) => {
    const days = Math.min(
      30,
      Math.max(1, Number(new URL(request.url).searchParams.get('days') ?? '7')),
    )
    const base = new Date('2026-11-10T00:00:00Z')
    return HttpResponse.json({
      days: Array.from({ length: days }, (_, index) => {
        const day = new Date(base)
        day.setUTCDate(base.getUTCDate() - (days - 1 - index))
        return {
          date: day.toISOString().slice(0, 10),
          new: (index % 5) + 1,
          typed: (index % 3) + 1,
        }
      }),
      top_types: [
        { device_type: 'mobile', count: 3 },
        { device_type: 'camera', count: 1 },
      ],
      as_of: '2026-11-10T02:00:00Z',
      window_days: days,
    })
  }),
  http.get(
    /\/api\/v1\/(?:devices|device-inventory(?:\/(?:metadata|position))?)$/,
    ({ request }) => {
      const url = new URL(request.url)
      const qRaw = url.searchParams.get('q')?.trim() || ''
      const q = qRaw.toLowerCase()
      const searchType = url.searchParams.get('search_type') || 'all'
      if (!['all', 'account', 'ip', 'mac', 'name'].includes(searchType))
        return HttpResponse.json({ error: 'invalid search_type' }, { status: 400 })
      const ip = url.searchParams.get('ip')
      const brand = url.searchParams.get('brand')?.toLowerCase()
      const osFamily = url.searchParams.get('os_family')?.toLowerCase()
      const ecosystem = url.searchParams.get('ecosystem')?.toLowerCase()
      const limit = Number(url.searchParams.get('limit') ?? 50)
      const cursor = Number(url.searchParams.get('cursor') ?? 0)
      const endpointItems = Object.values(deviceInventoriesByIp).flatMap((inventory) =>
        inventory.devices.map((device) => ({
          endpoint_id: device.endpoint_id || device.device_id,
          primary_mac: device.signals.find((signal) => signal.kind === 'mac')?.normalized_value,
          entity_role: device.entity_role || 'endpoint',
          registration_status: device.endpoint_id ? 'registered' : 'unregistered',
          owner_account: device.account_id || '',
          owner_name: device.account_id ? '样本用户' : '',
          owner_department: device.account_id ? '网络中心' : '',
          asset_tag: device.endpoint_id ? `ASSET-${device.device_id.slice(-4)}` : '',
          ownership_class: device.endpoint_id ? 'school_asset' : 'unknown',
          merge_status: 'active',
          current_account: device.account_id || '',
          current_ip: inventory.ip,
          current_access_id: device.access_id || '',
          accounts: device.account_id ? [device.account_id] : [],
          ips: [inventory.ip],
          access_ids: device.access_id ? [device.access_id] : [],
          brand: device.brand || '',
          vendor: device.vendor || '',
          model: device.model || '',
          vendor_confidence: device.vendor && device.vendor !== 'unknown' ? device.confidence : 0,
          brand_confidence: device.brand && device.brand !== 'unknown' ? device.confidence : 0,
          model_confidence: device.model && device.model !== 'unknown' ? device.confidence : 0,
          device_type_confidence: 0,
          os_family: device.os_family || '',
          os_family_confidence: device.confidence,
          recognition_confidence: device.confidence,
          randomized_mac: false,
          recognition_conflict: false,
          ecosystem_hint: device.model ? 'Microsoft Windows' : '',
          ecosystem_confidence: device.model ? 0.6 : 0,
          ecosystem_conflict: false,
          ecosystem_evidence_count: device.model ? 4 : 0,
          first_seen: device.first_seen || inventory.first_seen,
          last_seen: device.last_seen || inventory.last_seen,
          identity_confidence: device.confidence,
          summary: `${device.brand && device.brand !== 'unknown' ? device.brand + ' ' : ''}${device.model && device.model !== 'unknown' ? device.model + ' ' : ''}终端 ${device.endpoint_id || device.device_id}，观察到 1 个 IP`,
        })),
      )
      const now = Date.now(),
        view = url.searchParams.get('view'),
        window = url.searchParams.get('window') || '24h'
      const cutoff = now - ({ '10m': 600000, '1h': 3600000, '24h': 86400000 }[window] || 86400000)
      const allItems = [
        ...endpointItems,
        domainOnlyDevice,
        macOSDevice,
        ...manufacturerReferenceDevices,
      ].filter(
        (item) =>
          view !== 'recent' ||
          (Date.parse(item.last_seen || '') >= cutoff && Date.parse(item.last_seen || '') <= now),
      )
      const brandValue = (item: (typeof allItems)[number]) => {
        const inference = 'brand_inference' in item ? item.brand_inference : undefined
        if (
          inference?.status === 'inferred' &&
          ((item.brand_confidence ?? 0) < 0.8 || recognitionDimensionConflict(item, 'brand'))
        )
          return inference.brand || 'unknown'
        if (
          !recognitionDimensionConflict(item, 'brand') &&
          (item.brand_confidence ?? 0) >= 0.8 &&
          item.brand &&
          item.brand.toLowerCase() !== 'unknown'
        )
          return item.brand
        if (inference?.status === 'inferred') return inference.brand || 'unknown'
        const reference = 'brand_reference' in item ? item.brand_reference : undefined
        if (
          !recognitionDimensionConflict(item, 'brand') &&
          reference &&
          inference?.status !== 'conflict'
        )
          return reference.brand
        if (
          !recognitionDimensionConflict(item, 'brand') &&
          item.brand &&
          item.brand.toLowerCase() !== 'unknown'
        )
          return item.brand
        return 'unknown'
      }
      const osValue = (item: (typeof allItems)[number]) =>
        !recognitionDimensionConflict(item, 'os_family') && item.os_family
          ? item.os_family
          : 'unknown'
      const facets = {
        brands: [...new Set(allItems.map(brandValue))].sort(),
        os_families: [...new Set(allItems.map(osValue))].sort(),
      }
      const filtered = allItems
        .filter((item) => !brand || brandValue(item).toLowerCase() === brand)
        .filter((item) => !osFamily || osValue(item).toLowerCase() === osFamily)
        .filter((item) => !ip || item.current_ip === ip)
        .filter((item) => {
          const name = 'device_name' in item ? item.device_name?.value || '' : ''
          return (
            !q ||
            (searchType === 'account'
              ? item.current_account === qRaw
              : searchType === 'mac'
                ? (item.primary_mac || '').replace(/[:.-]/g, '').toLowerCase() ===
                  q.replace(/[:.-]/g, '')
                : searchType === 'name'
                  ? name.toLowerCase().includes(q)
                  : /^\d+\.\d+\.\d+\.\d+$/.test(q)
                    ? item.ips.includes(q)
                    : [
                        item.endpoint_id,
                        item.primary_mac,
                        item.current_ip,
                        item.current_account,
                        item.current_access_id,
                        item.owner_account,
                        item.owner_name,
                        name,
                      ]
                        .join(' ')
                        .toLowerCase()
                        .includes(q))
          )
        })
        .filter((item) => !ecosystem || (item.ecosystem_hint || '').toLowerCase() === ecosystem)
      const pageItems = filtered.slice(cursor, cursor + limit).map((item) => ({
        ...item,
        ...(q && /^\d+\.\d+\.\d+\.\d+$/.test(q)
          ? {
              ip_match: {
                ip: q,
                source: 'ip_observation',
                matched_at: item.last_seen,
                is_recent_ip: item.current_ip === q,
              },
            }
          : {}),
      }))
      const nextCursor =
        cursor + pageItems.length < filtered.length ? String(cursor + pageItems.length) : null

      if (url.pathname.endsWith('/metadata'))
        return HttpResponse.json({
          total: filtered.length,
          facets,
          as_of: new Date().toISOString(),
        })
      if (url.pathname.endsWith('/position')) {
        const page = Number(url.searchParams.get('page') ?? 1),
          offset = (page - 1) * limit
        if (
          !Number.isInteger(page) ||
          page < 1 ||
          !Number.isInteger(limit) ||
          limit < 1 ||
          limit > 200 ||
          (page > 1 && offset >= filtered.length)
        )
          return HttpResponse.json(
            { code: 'page_out_of_range', message: '目标页已不存在，请刷新列表' },
            { status: 400 },
          )
        return HttpResponse.json({
          page,
          limit,
          cursor: page === 1 ? '' : String(offset),
          as_of: new Date().toISOString(),
        })
      }

      return HttpResponse.json({
        items: pageItems,
        facets,
        as_of: new Date().toISOString(),
        read_model_updating: false,
        page: {
          limit,
          next_cursor: nextCursor,
          ...(url.searchParams.get('include_metadata') === 'false'
            ? {}
            : { total: filtered.length }),
        },
      })
    },
  ),
  http.get('/api/v1/device-inventory/:endpointId', () =>
    HttpResponse.json({
      profile: {
        ...macOSProfile,
        recognition: {
          ...macOSProfile.recognition,
          source_matches: [
            {
              source_id: 'satori',
              rule_id: 'fixture-dhcp-options',
              version: 'fixture',
              name: 'Hikvision DHCP options',
              strength: 'self_report',
              fields: ['dhcp_options'],
              observed: { dhcp_options: '53,61,12,81' },
              direction: 'client',
            },
          ],
        },
      },
      state: { complete: true },
      associations: [],
    }),
  ),
  ...inventoryTraceHandlers,
  http.get('/api/v1/device-recognition/summary', ({ request }) => {
    const window = new URL(request.url).searchParams.get('window') || '15m'
    const factor = window === 'all' ? 3 : window === '7d' ? 2 : window === '24h' ? 1.5 : 1
    const total = Math.round(121 * factor)
    return HttpResponse.json({
      total_endpoints: total,
      brand_inference_conflicts: 0,
      brand_inference_enabled: true,
      domain_window: '7d',
      coverage: {
        brand_inferred: { known: 1, rate: 1 / total },
        vendor: { known: 52, rate: 52 / total },
        brand: { known: 1, rate: 1 / total },
        model: { known: 1, rate: 1 / total },
        device_type: { known: Math.round(15 * factor), rate: (15 * factor) / total },
        os_family: { known: 15, rate: 15 / total },
        ecosystem: { known: 0, rate: 0 },
      },
      event_count: 3_795_418,
      attributed_event_count: 0,
      event_attribution_rate: 0,
      mac_attributed_event_count: 285_518,
      mac_attribution_rate: 285_518 / 3_795_418,
      top_brands: [
        { brand: '华为', count: Math.round(3 * factor) },
        { brand: 'Hikvision', count: Math.round(2 * factor) },
      ],
      top_type_brands: [
        { device_type: 'camera', brand: 'Hikvision', count: Math.round(2 * factor) },
        { device_type: 'access_point', brand: 'H3C', count: Math.round(1 * factor) },
      ],
      untyped_reasons: [
        { reason: 'Apple 系统线索', count: 2 },
        { reason: '缺少系统与品牌线索', count: 1 },
      ],
      top_models: [{ model: 'LaserJet Pro MFP', brand: 'HP', count: 1 }],
      top_os: [
        { os: 'Apple OS', count: 2 },
        { os: 'Windows', count: 1 },
      ],
      observability: [
        { source_event_type: 'mdns', event_count: 1_402_118, mac_attributed_count: 0 },
        { source_event_type: 'dns', event_count: 964_230, mac_attributed_count: 0 },
        { source_event_type: 'conn', event_count: 821_004, mac_attributed_count: 0 },
        { source_event_type: 'ssdp', event_count: 268_744, mac_attributed_count: 268_744 },
        { source_event_type: 'ttl', event_count: 154_902, mac_attributed_count: 0 },
        { source_event_type: 'llmnr', event_count: 96_411, mac_attributed_count: 0 },
        { source_event_type: 'nbns', event_count: 71_233, mac_attributed_count: 0 },
        {
          source_event_type: 'ieee1905_topology',
          event_count: 12_006,
          mac_attributed_count: 12_006,
        },
        { source_event_type: 'dhcp', event_count: 4_768, mac_attributed_count: 4_768 },
      ],
      ecosystem_matched: 27_124,
      ecosystem_attributed: 0,
      ecosystem_unattributed: 27_124,
      ecosystem_conflicts: 0,
      domain_rule_version: 'offline-20260831-mock',
      backfill_status: 'completed',
      backfill_processed: 10_039_092,
      as_of: new Date().toISOString(),
      window: '24h',
    })
  }),
  http.get('/api/v1/endpoints/:endpointId/name-evidence', () =>
    HttpResponse.json({
      items: [
        {
          value: 'office-mac41.local',
          source: 'dhcp_hostname',
          kind: 'hostname',
          event_id: 'fixture-name-event',
          sensor_id: 'fixture',
          observed_at: new Date().toISOString(),
          valid_until: new Date(Date.now() + 86400000).toISOString(),
          attribution: 'dhcp_mac',
        },
      ],
      total: 1,
    }),
  ),
  http.post('/api/v1/endpoints/:endpointId/name-note', async ({ request }) => {
    const { value } = (await request.json()) as { value: string }
    macOSProfile.device_name = value
      ? { value, source: 'manual', manual: true, status: 'current', multiple_names: false }
      : macOSDevice.device_name
    return HttpResponse.json({ updated: true })
  }),
  http.get('/api/v1/endpoints/:endpointId/identity', ({ params }) => {
    const endpointId = decodeURIComponent(String(params.endpointId))
    const referenceDevice = manufacturerReferenceDevices.find(
      (item) => item.endpoint_id === endpointId,
    )
    if (referenceDevice)
      return HttpResponse.json({
        ...macOSProfile,
        endpoint_id: endpointId,
        endpoint: {
          ...macOSProfile.endpoint,
          endpoint_id: endpointId,
          primary_mac: referenceDevice.primary_mac,
          attributes: { oui_vendor: referenceDevice.vendor },
        },
        recognition: referenceDevice,
      })
    if (endpointId === macOSDevice.endpoint_id) return HttpResponse.json(macOSProfile)
    if (endpointId === domainOnlyDevice.endpoint_id) return HttpResponse.json(domainOnlyProfile)
    for (const inventory of Object.values(deviceInventoriesByIp)) {
      const device = inventory.devices.find(
        (item) => item.endpoint_id === endpointId || item.device_id === endpointId,
      )
      if (!device) {
        continue
      }
      const accountId = device.account_id || '2026000123'
      return HttpResponse.json({
        endpoint_id: endpointId,
        summary: `终端 ${endpointId} 关联 1 个账号、1 个 IP 和 1 个接入位置`,
        endpoint: {
          endpoint_id: endpointId,
          primary_mac: device.signals.find((signal) => signal.kind === 'mac')?.normalized_value,
          entity_role: 'endpoint',
          first_seen: device.first_seen || inventory.first_seen,
          last_seen: device.last_seen || inventory.last_seen,
          identity_confidence: device.confidence,
          attributes: {},
          registration_status: device.endpoint_id ? 'registered' : 'unregistered',
          owner_account: accountId,
          owner_name: '样本用户',
          owner_department: '网络中心',
          asset_tag: `ASSET-${device.device_id.slice(-4)}`,
          ownership_class: 'school_asset',
          registration_note: 'Mock endpoint 登记样本',
          merge_status: 'active',
        },
        accounts: [accountId],
        sessions: [
          {
            session_id: `session-${device.device_id}`,
            account_id: accountId,
            endpoint_id: endpointId,
            ip: inventory.ip,
            mac: device.signals.find((signal) => signal.kind === 'mac')?.normalized_value,
            access_id: device.access_id || 'Dorm-A-AP01',
            source: 'mock',
            started_at: device.first_seen || inventory.first_seen,
            ended_at: device.last_seen || inventory.last_seen,
            identity_confidence: device.confidence,
          },
        ],
        ip_history: [
          {
            event_id: `ip-${device.device_id}`,
            endpoint_id: endpointId,
            account_id: accountId,
            entity_role: 'endpoint',
            ip: inventory.ip,
            mac: device.signals.find((signal) => signal.kind === 'mac')?.normalized_value,
            source: 'mock',
            first_seen: inventory.first_seen,
            last_seen: inventory.last_seen,
            identity_confidence: device.confidence,
            event_ids_sample: [`event-device-${device.device_id}`],
          },
        ],
        access_history: [
          {
            event_id: `access-${device.device_id}`,
            endpoint_id: endpointId,
            account_id: accountId,
            entity_role: 'endpoint',
            access_id: device.access_id || 'Dorm-A-AP01',
            access_type: 'wireless',
            ap: device.access_id || 'Dorm-A-AP01',
            source: 'mock',
            first_seen: inventory.first_seen,
            last_seen: inventory.last_seen,
            identity_confidence: device.confidence,
            event_ids_sample: [`event-access-${device.device_id}`],
          },
        ],
        ecosystem_evidence: device.model
          ? [
              {
                endpoint_id: endpointId,
                domain: 'settings-win.data.microsoft.com',
                ecosystem: 'Microsoft Windows',
                event_source: 'tls',
                attribution_method: 'active_auth_session',
                auth_session_id: `session-${device.device_id}`,
                rule_source: 'NextDNS',
                rule_version: 'offline-mock-v2',
                category: 'telemetry',
                confidence: 0.55,
                first_seen: inventory.first_seen,
                last_seen: inventory.last_seen,
                count: 4,
                event_ids_sample: [`event-domain-${device.device_id}`],
              },
            ]
          : [],
        first_seen: device.first_seen || inventory.first_seen,
        last_seen: device.last_seen || inventory.last_seen,
      })
    }
    return HttpResponse.json({
      endpoint_id: endpointId,
      summary: `终端 ${endpointId} 暂无完整身份历史`,
      endpoint: {
        endpoint_id: endpointId,
        entity_role: 'endpoint',
        first_seen: new Date().toISOString(),
        last_seen: new Date().toISOString(),
        identity_confidence: 0,
        attributes: {},
        registration_status: 'unregistered',
        merge_status: 'active',
      },
      accounts: [],
      sessions: [],
      ip_history: [],
      access_history: [],
      first_seen: new Date().toISOString(),
      last_seen: new Date().toISOString(),
    })
  }),
  http.get('/api/v1/device-signals', () =>
    HttpResponse.json({
      items: Object.values(deviceInventoriesByIp).flatMap((item) => item.signals),
    }),
  ),
  http.get('/api/v1/device-fingerprint-conflicts', () =>
    HttpResponse.json({
      items: Object.values(deviceInventoriesByIp).flatMap((item) => item.conflicts),
    }),
  ),
  http.get('/api/v1/ips/:ip/events', ({ params }) => {
    const ip = normalizeIp(String(params.ip))
    return HttpResponse.json({ events: eventsByIp[ip] ?? [] })
  }),
  http.get('/api/v1/ai-relay/indicators', () =>
    HttpResponse.json({
      version: '2026.10.21',
      updated_at: '2026-10-21',
      sources: [
        {
          id: 'awesome-ai-api-proxy',
          name: 'awesome-ai-api-proxy',
          url: 'https://github.com/howardpen9/awesome-ai-api-proxy',
        },
        { id: 'cctq-doc', name: 'CCTQ 接入文档', url: 'https://doc.cctq.ai/guide/chatbox.html' },
        { id: 'micuapi-doc', name: '米醋接入文档', url: 'https://docs.micuapi.ai/external-compat' },
      ],
      official_domains: ['api.openai.com', 'api.anthropic.com'],
      indicators: [
        {
          domain: 'cctq.ai',
          match_type: 'subdomain',
          category: 'relay',
          name: 'CCTQ',
          name_zh: 'CCTQ 中转站',
          confidence: 0.9,
          status: 'resolved',
          source: 'cctq-doc',
        },
        {
          domain: 'micuapi.ai',
          match_type: 'subdomain',
          category: 'relay',
          name: 'MICU',
          name_zh: '米醋中转站',
          confidence: 0.9,
          status: 'resolved',
          source: 'micuapi-doc',
        },
        {
          domain: 'yunwu.ai',
          match_type: 'subdomain',
          category: 'relay',
          name: '云雾 API',
          name_zh: '云雾 API',
          confidence: 0.8,
          status: 'resolved',
          source: 'awesome-ai-api-proxy',
        },
        {
          domain: 'openrouter.ai',
          match_type: 'subdomain',
          category: 'aggregator',
          name: 'OpenRouter',
          name_zh: 'OpenRouter 聚合站',
          confidence: 0.8,
          status: 'resolved',
          source: 'awesome-ai-api-proxy',
        },
      ],
    }),
  ),

  http.get('/api/v1/events/stream-body', () =>
    HttpResponse.json({
      ...eventsByIp['10.255.0.59'][0],
      event_id: 'mock-stream-event-1',
      timestamp: new Date(Date.now() - 60_000).toISOString(),
    }),
  ),

  http.get('/api/v1/risks/stream-evidence', ({ request }) => {
    const url = new URL(request.url)
    const id = url.searchParams.get('evidence_id')
    if (!id || !riskSnapshots[0].evidence_ids.includes(id))
      return HttpResponse.json(
        { code: 'stream_risk_evidence_not_current', message: 'risk evidence is not current' },
        { status: 404 },
      )
    const account = url.searchParams.get('subject_type') === 'account'
    return HttpResponse.json({
      ...evidenceByIp['10.255.0.59'][1],
      evidence_id: id,
      ip: account ? '' : '192.0.2.8',
      subject_type: account ? 'account' : 'ip',
      subject_id: account ? 'mock-account' : '192.0.2.8',
    })
  }),
  http.get('/api/v1/events/count', ({ request }) =>
    HttpResponse.json({
      total: filterMockEvents(new URL(request.url)).length,
      queried_at: new Date().toISOString(),
    }),
  ),
  http.get('/api/v1/events', ({ request }) => {
    const url = new URL(request.url)
    const limit = Number(url.searchParams.get('limit') ?? 20)
    const cursor = mockEventOffset(url.searchParams.get('cursor'))
    const filtered = filterMockEvents(url)
    const pageItems = filtered.slice(cursor, cursor + limit)
    const nextCursor =
      cursor + pageItems.length < filtered.length ? `event:${cursor + pageItems.length}` : null
    return HttpResponse.json({
      events: pageItems,
      page: { limit, next_cursor: nextCursor, has_more: nextCursor !== null },
    })
  }),
  http.get('/api/v1/events/:eventId', ({ params }) => {
    if (params.eventId === 'ai-relay-mock-1')
      return HttpResponse.json({
        event_id: 'ai-relay-mock-1',
        type: 'tls',
        source: 'replay',
        timestamp: new Date(Date.now() - 10 * 60_000).toISOString(),
        observer: { sensor_id: 'mock-sensor' },
        subject: { ip: '10.20.0.11' },
        flow: {
          src_ip: '10.20.0.11',
          dst_ip: '203.0.113.11',
          dst_port: 443,
          proto: 'tcp',
          direction: 'outbound',
        },
        payload: { sni: 'api.yunwu.ai' },
        confidence: 1,
      })
    const item = Object.values(eventsByIp)
      .flat()
      .find((entry) => entry.event_id === params.eventId)
    return item ? HttpResponse.json(item) : new HttpResponse(null, { status: 404 })
  }),
  http.get('/api/v1/ingest/status', () => HttpResponse.json(ingestStatus)),
  http.get('/api/v1/ingest/runs', () => HttpResponse.json({ runs: shadowRuns })),
  http.get('/api/v1/ingest/diagnostics', ({ request }) => {
    const result = mockPage(ingestDiagnostics, new URL(request.url))
    return HttpResponse.json({ diagnostics: result.items, page: result.page })
  }),
  http.get('/api/v1/ingest/diagnostics/:diagnosticId', ({ params }) => {
    const item = ingestDiagnostics.find((entry) => entry.diagnostic_id === params.diagnosticId)
    return item ? HttpResponse.json(item) : new HttpResponse(null, { status: 404 })
  }),
  http.get('/api/v1/ingest/event-types', () =>
    HttpResponse.json({ event_types: ingestEventTypes }),
  ),
  http.get('/api/v1/ingest/errors', ({ request }) => {
    const result = mockPage(
      ingestDiagnostics.filter((item) => item.severity !== 'info'),
      new URL(request.url),
    )
    return HttpResponse.json({ diagnostics: result.items, page: result.page })
  }),
  http.post('/api/v1/labels', async ({ request }) => {
    const payload = (await request.json()) as CreateLabelRequest
    const created = {
      ...payload,
      label_id: `label-${Date.now()}`,
      created_by: mockSession.user.id,
      created_at: new Date().toISOString(),
    }
    auditLogs.unshift({
      audit_id: `audit-${Date.now()}`,
      actor: mockSession.user.id,
      action: 'labels.create',
      target: `${payload.target_type}:${payload.target_id}`,
      outcome: payload.label,
      created_at: created.created_at,
    })
    return HttpResponse.json(created, { status: 201 })
  }),
  http.get('/api/v1/audit-logs', ({ request }) => {
    const result = mockPage(auditLogs, new URL(request.url))
    return HttpResponse.json({ logs: result.items, page: result.page })
  }),
  http.get('/api/v1/audit-logs/:auditId', ({ params }) => {
    const item = auditLogs.find((entry) => entry.audit_id === params.auditId)
    return item ? HttpResponse.json(item) : new HttpResponse(null, { status: 404 })
  }),
  ...fingerprintLibraryHandlers,
]

function filterMockEvents(url: URL) {
  const q = url.searchParams.get('q')?.toLowerCase()
  const eventType = url.searchParams.get('type')
  const domain = url.searchParams.get('domain')?.toLowerCase()
  const srcIp = url.searchParams.get('src_ip')
  const dstIp = url.searchParams.get('dst_ip')
  const userAgent = url.searchParams.get('user_agent')?.toLowerCase()
  const fingerprint = url.searchParams.get('fingerprint')?.toLowerCase()
  const proto = url.searchParams.get('proto')?.toLowerCase()
  const port = url.searchParams.get('port')
  return Object.values(eventsByIp)
    .flat()
    .filter((event) => !eventType || event.type === eventType)
    .filter(
      (event) =>
        !q ||
        event.event_id.toLowerCase().includes(q) ||
        JSON.stringify(event.subject).toLowerCase().includes(q),
    )
    .filter((event) => !domain || JSON.stringify(event.payload).toLowerCase().includes(domain))
    .filter((event) => !srcIp || event.flow?.src_ip === srcIp || event.subject?.ip === srcIp)
    .filter((event) => !dstIp || event.flow?.dst_ip === dstIp)
    .filter(
      (event) =>
        !userAgent ||
        String(event.payload?.user_agent ?? '')
          .toLowerCase()
          .includes(userAgent),
    )
    .filter(
      (event) =>
        !fingerprint ||
        String(`${event.payload?.ja3 ?? ''} ${event.payload?.ja4 ?? ''}`)
          .toLowerCase()
          .includes(fingerprint),
    )
    .filter((event) => !proto || String(event.flow?.proto ?? '').toLowerCase() === proto)
    .filter((event) => !port || String(event.flow?.dst_port ?? '') === port)
}
