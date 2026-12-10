import { sharedPaginationMock } from './sharedPagination'
import { http, HttpResponse } from 'msw'
export const sharedResult = {
  state: 'basis_present',
  reasons: ['requires_review'],
  signal_groups: ['UA', 'TTL', 'TLS'],
  quantity_known: false,
  device_lower_bound: 0,
  confidence: 0.7,
  from: '2026-09-18T06:00:00Z',
  to: '2026-09-18T06:00:20Z',
}
export const fullPolicyDemoBehavior = {
  observation_id: 'shared-4stage-demo',
  sensor_id: 'ncu-mirror-01',
  campus_id: 'ncu',
  access_domain: 'dorm-east',
  account_id: '2024010815',
  ip: '10.133.2.88',
  mac: '9c:47:82:fa:15:fa',
  endpoint_id: 'mac:9c:47:82:fa:15:fa',
  status: 'confirmed',
  confirmation_basis: 'authenticated_router',
  confidence: 96,
  signal_groups: ['router_identity', 'ua_os', 'ttl_path', 'tls_stack'],
  reasons: ['认证终端已确认接入家用路由器，且持续观测到多终端共享特征'],
  conflicts: [],
  coverage_state: 'verified',
  rule_version: 'shared-behavior/v13',
  current: true,
  strong_anchor: 'router_identity',
  device_lower_bound: 3,
  first_seen: '2026-11-30T01:00:00Z',
  last_seen: '2026-11-30T02:05:00Z',
  window_start: '2026-11-30T01:00:00Z',
  window_end: '2026-11-30T02:05:00Z',
  expires_at: '2026-12-30T02:05:00Z',
  decision_id: 'dec-4stage-block',
  action_id: 'act-4stage-block',
  latest_policy_id: 'policy-shared-dorm',
  latest_decision_result: 'matched',
  latest_action_type: 'disconnect',
  latest_action_mode: 'record_only',
  latest_action_status: 'record_only',
  latest_action_at: '2026-11-30T02:05:10Z',
  router: {
    assessment_id: 'router-demo-xdr3010',
    status: 'confirmed',
    confidence: 96,
    brand: 'TP-Link',
    model: 'TL-XDR3010',
  },
  score_components: [
    { signal: 'router_identity', score: 45, explanation: '终端 MAC 与 DHCP/管理指纹确认接入 TP-Link TL-XDR3010 家用路由器' },
    { signal: 'ua_os', score: 26, explanation: '同一接入地址持续共现 iOS 与 Windows 多类终端请求' },
    { signal: 'ttl_path', score: 25, explanation: '同一接入地址持续观测到多组不同初始 TTL 路径（64 与 128）' },
  ],
  feature_samples: {},
  event_ids: ['evt-4stage-demo-01', 'evt-4stage-demo-02'],
  known_device_count: 3,
  known_device_basis: 'endpoint_inventory_lookup',
  known_device_window: '24h',
  known_devices: [
    {
      identity_id: 'demo-dev-router',
      brand: 'TP-Link',
      model: 'TL-XDR3010',
      os_family: 'Linux',
      device_type: 'router',
      observations: 42,
      first_seen: '2026-11-30T01:00:00Z',
      last_seen: '2026-11-30T02:05:00Z',
    },
    {
      identity_id: 'demo-dev-iphone',
      brand: 'Apple',
      model: 'iPhone 15',
      os_family: 'iOS',
      device_type: 'mobile',
      observations: 19,
      first_seen: '2026-11-30T01:00:30Z',
      last_seen: '2026-11-30T02:04:10Z',
    },
    {
      identity_id: 'demo-dev-laptop',
      brand: 'Honor',
      model: 'MagicBook 14',
      os_family: 'Windows',
      device_type: 'pc',
      observations: 15,
      first_seen: '2026-11-30T01:01:05Z',
      last_seen: '2026-11-30T02:03:50Z',
    },
  ],
}
export const sharedBehavior = {
  observation_id: 'shared-behavior-test',
  sensor_id: 'idle-test',
  campus_id: 'ncu',
  access_domain: 'campus-mirror',
  ip: '172.21.20.171',
  endpoint_id: 'endpoint-test',
  status: 'candidate',
  confidence: 90,
  signal_groups: ['ieee1905_association', 'ua_os', 'tls_stack'],
  reasons: ['EasyMesh 关联可见；路由 / NAT 转发尚未验证'],
  conflicts: [],
  coverage_state: 'verified',
  rule_version: 'shared-behavior/v13',
  current: true,
  strong_anchor: 'ieee1905_association',
  device_lower_bound: 2,
  first_seen: '2026-09-28T10:00:00Z',
  last_seen: '2026-09-28T10:09:30Z',
  window_start: '2026-09-28T10:00:00Z',
  window_end: '2026-09-28T10:10:00Z',
  expires_at: '2026-10-28T10:10:00Z',
  router: {},
  score_components: [
    { signal: 'ua_os', score: 30, explanation: '同一接入地址反复共现多个操作系统 User-Agent' },
    { signal: 'ttl_path', score: 35, explanation: '同一接入地址反复共现多个归一化 TTL 路径' },
    { signal: 'tcp_stack', score: 30, explanation: '同一接入地址反复共现多个 TCP SYN 协议栈指纹' },
  ],
  feature_samples: {
    ieee1905_association: {
      '10:20:30:40:50:60': { count: 1, buckets: [1] },
      '10:20:30:40:50:61': { count: 1, buckets: [1] },
    },
    ua_os: { Android: { count: 3, buckets: [1, 2] }, Windows: { count: 3, buckets: [1, 2] } },
    ttl_path: {
      'initial=64,hops=0,observed=64': { count: 3, buckets: [1, 2] },
      'initial=128,hops=0,observed=128': { count: 3, buckets: [1, 2] },
    },
    tcp_stack: {
      'mss=1380,ws=9,sack=true,ts=true,df=true,opt=2-4-8-1-3': { count: 3, buckets: [1, 2] },
      'mss=1380,ws=6,sack=true,ts=true,df=true,opt=2-1-3-1-1-8-4-0': { count: 3, buckets: [1, 2] },
    },
  },
  event_ids: ['device-' + 'a'.repeat(90), 'zeek-' + 'b'.repeat(90)],
  known_device_count: 2,
  known_device_basis: 'explicit_hardware_model_lower_bound',
  known_device_window: '24h',
  known_devices: [
    {
      identity_id: 'known-1',
      brand: 'Honor',
      model: 'MAA-AN00',
      os_family: 'Android',
      device_type: 'mobile',
      observations: 8,
      first_seen: '2026-09-28T01:00:00Z',
      last_seen: '2026-09-28T10:09:00Z',
    },
    {
      identity_id: 'known-2',
      brand: 'Apple',
      model: 'iPhone18,4',
      os_family: 'iOS',
      device_type: 'mobile',
      observations: 2,
      first_seen: '2026-09-28T02:00:00Z',
      last_seen: '2026-09-28T10:08:00Z',
    },
  ],
}
export const sharedReview = {
  review_id: 'review-office-test',
  account_id: 'yuantong',
  campus_id: 'office-test',
  access_domain: 'office-lan',
  session_generation: 'generation-' + 'a'.repeat(90),
  episode: 1,
  latest_version: 2,
  latest_result: sharedResult,
  coverage_state: 'unknown',
}
const createDefaultMockScoringConfig = () => ({
  version: 1,
  updated_at: '2026-12-10T00:00:00Z',
  updated_by: 'system',
  signals: [
    {
      key: 'ttl_path',
      label: 'TTL 跳数特征',
      category: 'protocol',
      enabled: true,
      weight: 35,
      default_weight: 35,
      min_weight: 0,
      max_weight: 100,
      description: '同一接入地址反复出现多组不同初始 TTL 与跳数路径。',
    },
    {
      key: 'tls_stack',
      label: 'TLS 指纹特征',
      category: 'protocol',
      enabled: true,
      weight: 30,
      default_weight: 30,
      min_weight: 0,
      max_weight: 100,
      description: '同一接入地址观测到多套不同客户端 TLS 握手特征。',
    },
    {
      key: 'tcp_stack',
      label: 'TCP 协议栈特征',
      category: 'protocol',
      enabled: true,
      weight: 30,
      default_weight: 30,
      min_weight: 0,
      max_weight: 100,
      description: '同一接入地址出现多组不同 TCP SYN 协议栈参数组合。',
    },
    {
      key: 'ua_os',
      label: '操作系统 UA 特征',
      category: 'protocol',
      enabled: true,
      weight: 30,
      default_weight: 30,
      min_weight: 0,
      max_weight: 100,
      description: '同一接入地址同时出现多种不同操作系统 User-Agent 特征。',
    },
    {
      key: 'dhcp_stack',
      label: 'DHCP 协议栈特征',
      category: 'protocol',
      enabled: true,
      weight: 25,
      default_weight: 25,
      min_weight: 0,
      max_weight: 100,
      description: '同一接入地址出现多种不同 DHCP 请求指纹或主机名特征。',
    },
    {
      key: 'router_identity',
      label: '路由器画像佐证',
      category: 'device',
      enabled: true,
      weight: 30,
      default_weight: 30,
      min_weight: 0,
      max_weight: 100,
      description: '识别到路由器设备画像或认证终端直连路由器证据。',
    },
    {
      key: 'ieee1905_association',
      label: 'EasyMesh/1905 关联',
      category: 'device',
      enabled: true,
      weight: 90,
      default_weight: 90,
      min_weight: 0,
      max_weight: 100,
      description: '通过组网协议直接关联到多台下挂终端设备。',
    },
  ],
})

let mockScoringConfigState = createDefaultMockScoringConfig()

export const sharedAccessHandlers = [
  http.get('/api/v1/shared-access/devices', () =>
    HttpResponse.json({
      items: [
        {
          profile_id: 'mock-device',
          sensor_id: 'idle-test',
          ip: '192.0.2.22',
          mac: '00:11:22:33:44:55',
          endpoint_id: 'mac:00:11:22:33:44:55',
          brand: 'ZTE',
          model: 'SR7410-20',
          role: 'router',
          router_status: 'confirmed',
          identity_state: 'supported',
          identity_current: true,
          identity_at: new Date().toISOString(),
          identity_expires_at: new Date(Date.now() + 3600000).toISOString(),
          identity_evidence_id: 'mock-dhcp',
          identity_assessment_id: 'mock-router',
          identity_basis: '明确 DHCP 型号提供路由器身份依据',
          latest_account_id: 'student-1',
          account_conflict: false,
          last_observed_at: new Date().toISOString(),
          address_state: 'verified',
          address_last_activity_at: new Date().toISOString(),
          current_shared: false,
          address_only: false,
        },
      ],
      page: { limit: 20, total: 1 },
      checked_at: new Date().toISOString(),
    }),
  ),
  http.get('/api/v1/shared-access/observations', ({ request }) => {
    const url = new URL(request.url)
    const status = url.searchParams.get('status') || ''
    const keyword = (url.searchParams.get('keyword') || '').trim().toLowerCase()
    const minConf = Number(url.searchParams.get('confidence_min') || 0)
    const maxConf = Number(url.searchParams.get('confidence_max') || 100)
    const sort = url.searchParams.get('sort') || 'last_seen'
    const page = Math.max(1, Number(url.searchParams.get('page') || 1) || 1)
    const limit = Math.max(1, Number(url.searchParams.get('limit') || 20) || 20)
    let list = [fullPolicyDemoBehavior, sharedBehavior].filter((item) => {
      if (status && item.status !== status) return false
      if (item.confidence < minConf || item.confidence > maxConf) return false
      if (keyword) {
        const accountId = 'account_id' in item ? item.account_id : ''
        const routerBrand = 'brand' in item.router ? item.router.brand : ''
        const routerModel = 'model' in item.router ? item.router.model : ''
        const text = [accountId, item.ip, routerBrand, routerModel, item.observation_id]
          .filter(Boolean)
          .join(' ')
          .toLowerCase()
        if (!text.includes(keyword)) return false
      }
      return true
    })
    if (sort === 'confidence' || sort === 'confidence_desc') {
      list = [...list].sort((a, b) => b.confidence - a.confidence)
    } else if (sort === 'confidence_asc') {
      list = [...list].sort((a, b) => a.confidence - b.confidence)
    }
    const start = (page - 1) * limit
    const paged = list.slice(start, start + limit)
    return HttpResponse.json({
      items: paged,
      page: {
        limit,
        page,
        total: list.length,
        total_capped: false,
        has_more: start + limit < list.length,
        next_cursor: null,
      },
    })
  }),
  http.get('/api/v1/shared-access/scoring-config', () =>
    HttpResponse.json(mockScoringConfigState),
  ),
  http.put('/api/v1/shared-access/scoring-config', async ({ request }) => {
    const body = (await request.json()) as {
      signals?: { key: string; enabled: boolean; weight: number }[]
    }
    const patchMap = new Map((body.signals ?? []).map((item) => [item.key, item]))
    mockScoringConfigState = {
      ...mockScoringConfigState,
      version: mockScoringConfigState.version + 1,
      updated_at: new Date().toISOString(),
      updated_by: 'admin',
      signals: mockScoringConfigState.signals.map((sig) => {
        const patch = patchMap.get(sig.key)
        return patch ? { ...sig, enabled: patch.enabled, weight: patch.weight } : sig
      }),
    }
    return HttpResponse.json(mockScoringConfigState)
  }),
  http.post('/api/v1/shared-access/scoring-config/reset', () => {
    mockScoringConfigState = createDefaultMockScoringConfig()
    return HttpResponse.json(mockScoringConfigState)
  }),
  http.get('/api/v1/shared-access/observations/summary', () =>
    HttpResponse.json({
      as_of: new Date().toISOString(),
      from: new Date(Date.now() - 900000).toISOString(),
      outlets: 8,
      accounts: 6,
      unattributed: 2,
      coverage_gap_outlets: 1,
      missing_binding_outlets: 1,
      mirror_mismatch_outlets: 0,
      router_pending: 2,
      exempt: 1,
      router: 2,
      multiple: 0,
      cases: 2,
      actions: 5,
      pending_review: 5,
      confirmed: 2,
    }),
  ),
  http.get('/api/v1/shared-access/observations/:id', ({ params }) =>
    HttpResponse.json({
      ...(params.id === fullPolicyDemoBehavior.observation_id
        ? fullPolicyDemoBehavior
        : sharedBehavior),
      history: [],
    }),
  ),
  http.get('/api/v1/shared-access/reviews/metadata', ({ request }) =>
    sharedPaginationMock(new URL(request.url), [sharedReview], 100),
  ),
  http.get('/api/v1/shared-access/reviews/position', ({ request }) =>
    sharedPaginationMock(new URL(request.url), [sharedReview], 100),
  ),
  http.get('/api/v1/shared-access/reviews', ({ request }) =>
    sharedPaginationMock(new URL(request.url), [sharedReview], 100),
  ),
  http.get('/api/v1/shared-access/reviews/:id', () => HttpResponse.json(sharedReview)),
  http.get('/api/v1/shared-access/reviews/:id/evidence/metadata', ({ request }) =>
    sharedPaginationMock(new URL(request.url), [], 100),
  ),
  http.get('/api/v1/shared-access/reviews/:id/evidence/position', ({ request }) =>
    sharedPaginationMock(new URL(request.url), [], 100),
  ),
  http.get('/api/v1/shared-access/reviews/:id/evidence', ({ request }) =>
    sharedPaginationMock(new URL(request.url), [], 100),
  ),
  http.get('/api/v1/shared-access/reviews/:id/executions/metadata', ({ request }) =>
    sharedPaginationMock(new URL(request.url), [], 100),
  ),
  http.get('/api/v1/shared-access/reviews/:id/executions/position', ({ request }) =>
    sharedPaginationMock(new URL(request.url), [], 100),
  ),
  http.get('/api/v1/shared-access/reviews/:id/executions', ({ request }) =>
    sharedPaginationMock(new URL(request.url), [], 100),
  ),
  http.get('/api/v1/shared-access/status', () =>
    HttpResponse.json({
      checked_at: new Date().toISOString(),
      identity: [],
      collection: { state: 'pending', blocker: 'capture_coverage_not_verified' },
      materialization: { state: 'pending', blocker: 'materialization_freshness_not_verified' },
      policy: { state: 'blocked', blocker: 'shared_review_gate_not_verified' },
      controller: { state: 'blocked', blocker: 'manual_action_not_verified' },
    }),
  ),
]
