import { delay, http, HttpResponse } from 'msw'
import {
  eventsByIp,
  evidenceByIp,
  getActivityOverviewByWindow,
  mockDpiProtocolFlows,
  mockDpiTrendPoints,
  mockFingerprintConflicts,
  mockFlowSamples,
  overview,
  proxyReviewResponse,
  riskSnapshots,
  systemStatus,
} from './fixtures'
import { mockEventOffset, mockPage, normalizeIp } from './mockHelpers'

function filterMockFlows(url: URL) {
  const q = url.searchParams.get('q')?.toLowerCase()
  const domain = url.searchParams.get('domain')?.toLowerCase()
  const srcIp = url.searchParams.get('src_ip')
  const dstIp = url.searchParams.get('dst_ip')
  const userAgent = url.searchParams.get('user_agent')?.toLowerCase()
  const fingerprint = url.searchParams.get('fingerprint')?.toLowerCase()
  const proto = url.searchParams.get('proto')?.toLowerCase()
  const port = url.searchParams.get('port')
  const limit = Number(url.searchParams.get('limit') ?? 50)
  const cursor = mockEventOffset(url.searchParams.get('cursor'))
  const filtered = Object.values(mockFlowSamples)
    .flat()
    .filter((flow) => !q || JSON.stringify(flow).toLowerCase().includes(q))
    .filter(
      (flow) =>
        !domain ||
        String(flow.domain ?? flow.tls_sni ?? '')
          .toLowerCase()
          .includes(domain),
    )
    .filter((flow) => !srcIp || flow.src_ip === srcIp)
    .filter((flow) => !dstIp || flow.dst_ip === dstIp)
    .filter(
      (flow) =>
        !userAgent ||
        String(flow.user_agent ?? '')
          .toLowerCase()
          .includes(userAgent),
    )
    .filter(
      (flow) =>
        !fingerprint ||
        String(`${flow.ja3 ?? ''} ${flow.ja4 ?? ''}`)
          .toLowerCase()
          .includes(fingerprint),
    )
    .filter((flow) => !proto || String(flow.protocol ?? '').toLowerCase() === proto)
    .filter((flow) => !port || String(flow.dst_port ?? '') === port)
  const items = filtered.slice(cursor, cursor + limit)
  const nextCursor =
    cursor + items.length < filtered.length ? `event:${cursor + items.length}` : null
  return {
    items,
    page: { limit, next_cursor: nextCursor, has_more: nextCursor !== null },
    total: filtered.length,
  }
}

export const dpiAndActivityHandlers = [
  http.get('/api/v1/overview', async () => {
    await delay(160)
    return HttpResponse.json({ ...overview, statistics_as_of: new Date().toISOString() })
  }),
  http.get('/api/v1/system/status', () => HttpResponse.json(systemStatus)),
  http.get('/api/v1/activity/overview', ({ request }) => {
    const url = new URL(request.url)
    const windowValue = url.searchParams.get('window') ?? '1h'
    return HttpResponse.json({
      ...getActivityOverviewByWindow(windowValue),
      statistics_as_of: new Date().toISOString(),
    })
  }),
  http.get('/api/v1/activity/reports', ({ request }) => {
    const dimension = new URL(request.url).searchParams.get('dimension') ?? 'domain'
    const activity = getActivityOverviewByWindow('1h')
    const source =
      dimension === 'domain'
        ? activity.top_domains
        : dimension === 'http_host'
          ? activity.top_http_hosts
          : dimension === 'tls_sni'
            ? activity.top_tls_sni
            : dimension === 'user_agent'
              ? activity.top_user_agents
              : dimension === 'dst_port'
                ? activity.top_dst_ports
                : dimension === 'dst_ip'
                  ? activity.top_dst_ips
                  : dimension === 'src_ip'
                    ? activity.top_source_ips
                    : dimension === 'ecosystem'
                      ? [
                          { value: 'Apple', count: 120, last_seen: new Date().toISOString() },
                          { value: 'Huawei', count: 72, last_seen: new Date().toISOString() },
                        ]
                      : dimension === 'application'
                        ? [
                            { value: 'http2', count: 220, last_seen: new Date().toISOString() },
                            { value: 'dns', count: 160, last_seen: new Date().toISOString() },
                            { value: '未知', count: 40, last_seen: new Date().toISOString() },
                          ]
                        : dimension === 'campus'
                          ? [
                              { value: '前湖主校区', count: 1420, last_seen: new Date().toISOString() },
                              { value: '青山湖校区', count: 430, last_seen: new Date().toISOString() },
                              { value: '东湖校区', count: 185, last_seen: new Date().toISOString() },
                            ]
                          : dimension === 'department'
                            ? [
                                { value: '信息工程学院', count: 520, last_seen: new Date().toISOString() },
                                { value: '机电工程学院', count: 380, last_seen: new Date().toISOString() },
                                { value: '经管学院', count: 290, last_seen: new Date().toISOString() },
                              ]
                            : activity.protocol_counts
    const total = source.reduce((sum, item) => sum + item.count, 0)
    const unknown = source.find((item) => item.value === '未知')?.count ?? 0
    return HttpResponse.json({
      dimension,
      total,
      classified_count: total - unknown,
      unknown_count: unknown,
      items: source.map((item) => ({
        key: item.value,
        label: item.value,
        count: item.count,
        share: total ? item.count / total : 0,
        last_seen: item.last_seen,
      })),
    })
  }),
  http.get('/api/v1/proxy-reviews', ({ request }) => {
    const url = new URL(request.url)
    const window = url.searchParams.get('window') === '24h' ? '24h' : '7d'
    const page = mockPage(proxyReviewResponse.items, url)
    return HttpResponse.json({ ...proxyReviewResponse, window, items: page.items, page: page.page })
  }),
  http.get('/api/v1/proxy-reviews/:caseId', ({ params }) => {
    const item = proxyReviewResponse.items.find((entry) => entry.case_id === params.caseId)
    return item ? HttpResponse.json(item) : new HttpResponse(null, { status: 404 })
  }),
  http.get('/api/v1/dpi/overview', ({ request }) => {
    const url = new URL(request.url)
    const windowValue = url.searchParams.get('window') ?? '1h'
    const activity = getActivityOverviewByWindow(windowValue)
    return HttpResponse.json({
      sensor_id: activity.sensor_id,
      window: activity.window,
      event_count: activity.event_count,
      active_ip_count: activity.active_ip_count,
      protocol_flow_count: mockDpiProtocolFlows.length,
      fingerprint_conflict_count: mockFingerprintConflicts.length,
      flow_sample_count: Object.values(mockFlowSamples).flat().length,
      first_seen: activity.first_seen,
      last_seen: activity.last_seen,
    })
  }),
  http.get('/api/v1/dpi/trends', () => HttpResponse.json({ points: mockDpiTrendPoints })),
  http.get('/api/v1/dpi/protocol-flows', () => HttpResponse.json({ items: mockDpiProtocolFlows })),
  http.get('/api/v1/dpi/fingerprint-conflicts', () =>
    HttpResponse.json({ items: mockFingerprintConflicts }),
  ),
  http.get('/api/v1/dpi/flows', ({ request }) => {
    const url = new URL(request.url)
    const result = filterMockFlows(url)
    return HttpResponse.json({ items: result.items, page: result.page })
  }),
  http.get('/api/v1/dpi/flows/count', ({ request }) =>
    HttpResponse.json({
      total: filterMockFlows(new URL(request.url)).total,
      queried_at: new Date().toISOString(),
    }),
  ),
  http.get('/api/v1/dpi/flows/:flowId', ({ params }) => {
    const flowId = normalizeIp(String(params.flowId))
    const flow = Object.values(mockFlowSamples)
      .flat()
      .find((item) => item.flow_id === flowId || item.event_id === flowId)
    return flow
      ? HttpResponse.json({
          flow,
          event:
            Object.values(eventsByIp)
              .flat()
              .find((item) => item.event_id === flow.event_id) ?? eventsByIp['10.255.0.59'][0],
          risk: riskSnapshots.find((item) => item.ip === flow.src_ip) ?? riskSnapshots[3],
          evidence: evidenceByIp[flow.src_ip ?? ''] ?? [],
        })
      : HttpResponse.json({ code: 'not_found', message: 'dpi flow not found' }, { status: 404 })
  }),
  http.get('/api/v1/dpi/ips/:ip/flows', ({ params, request }) => {
    const url = new URL(request.url)
    url.searchParams.set('src_ip', normalizeIp(String(params.ip)))
    const result = filterMockFlows(url)
    return HttpResponse.json({ items: result.items, page: result.page })
  }),
]
