import { http, HttpResponse } from 'msw'
import type { DeviceFingerprintLibraryStatus } from '../shared/api/types'
import fingerprintCatalog from './fingerprintCatalog.json'
import { freshRecognition } from './freshRecognition'

const mockFingerprintLibraryStatus: DeviceFingerprintLibraryStatus = {
  domain_available: true,
  brand_eligible_rule_count: 3,
  domain_sources: [
    {
      name: 'Apple enterprise networks',
      version: 'reviewed-2026-09-08',
      rule_count: 3,
      brand_eligible_rule_count: 3,
    },
    { name: 'HaGeZi', version: 'mock-pinned', rule_count: 100, brand_eligible_rule_count: 0 },
  ],
  version: 'offline-20260831-mock',
  status: 'ready',
  source: 'offline-bundle',
  checksum: 'mock',
  offline_mode: true,
  rule_count: 860,
  oui_count: 42000,
  dhcp_rule_count: 310,
  domain_rule_count: 128,
  domain_ecosystem_count: 8,
  domain_source_version: 'abcdef123456',
  domain_backfill_status: 'completed',
  domain_backfill_processed: 3200,
  licenses: ['Apache-2.0', 'ODbL-1.0', 'DbCL-1.0', 'MIT (NextDNS)'],
  backfill_status: 'completed',
  backfill_processed: 110,
}

export const fingerprintLibraryHandlers = [
  http.get('/api/v1/device-fingerprint-library/sources', () =>
    HttpResponse.json({ items: fingerprintCatalog.sources, version: 'mock-converter-1' }),
  ),
  http.get('/api/v1/device-fingerprint-library/rules', ({ request }) => {
    const q = new URL(request.url).searchParams
    const page = Math.max(1, Number(q.get('page') ?? 1))
    const size = Math.min(100, Math.max(1, Number(q.get('page_size') ?? 25)))
    const items = fingerprintCatalog.rules.filter(
      (r) =>
        (!q.get('source') || r.source_id === q.get('source')) &&
        (!q.get('protocol') || r.protocol === q.get('protocol')) &&
        (!q.get('status') || r.status === q.get('status')) &&
        (!q.get('role') || r.role === q.get('role')) &&
        JSON.stringify(r)
          .toLowerCase()
          .includes((q.get('q') ?? '').toLowerCase()),
    )
    return HttpResponse.json({
      items: items.slice((page - 1) * size, page * size),
      total: items.length,
      page,
      page_size: size,
    })
  }),
  http.get('/api/v1/device-fingerprint-library/coverage', () =>
    HttpResponse.json({
      status: 'ready',
      window: '24h',
      as_of: '2026-10-12T08:00:00Z',
      fresh: freshRecognition,
      count_semantics: 'current_rule_endpoint_relationships',
      overlap_endpoints: 2,
      items: [
        {
          source_id: 'recog',
          match_count: 12,
          endpoint_count: 8,
          conflict_count: 1,
          evaluation_match_count: 24,
          realtime_match_count: 18,
          history_match_count: 6,
        },
      ],
    }),
  ),
  http.get('/api/v1/device-fingerprint-library', () =>
    HttpResponse.json(mockFingerprintLibraryStatus),
  ),
  http.post('/api/v1/device-fingerprint-library/update', () =>
    HttpResponse.json(
      { code: 'offline_update_required', message: 'import a verified bundle' },
      { status: 409 },
    ),
  ),
  http.post('/api/v1/device-fingerprint-library/validate', () =>
    HttpResponse.json({
      schema_version: 'device-fingerprint-bundle/v1',
      version: 'offline-20260831-mock',
      created_at: new Date().toISOString(),
      sources: [
        {
          name: 'IEEE MA-L/MA-M/MA-S',
          version: '2026-08-31',
          url: 'https://standards-oui.ieee.org/',
          license: 'IEEE public registry',
        },
        {
          name: 'uap-core',
          version: 'mocksha',
          url: 'https://github.com/ua-parser/uap-core',
          license: 'Apache-2.0',
        },
        {
          name: 'Fingerbank public snapshot',
          version: '6.8.2-20140609',
          url: 'https://github.com/karottc/fingerbank',
          license: 'ODbL-1.0/DbCL-1.0',
        },
      ],
      files: {},
    }),
  ),
  http.post('/api/v1/device-fingerprint-library/import', () =>
    HttpResponse.json({
      version: 'offline-20260831-mock',
      status: 'ready',
      source: 'offline-bundle',
      checksum: 'mock',
      offline_mode: true,
      rule_count: 860,
      oui_count: 42000,
      dhcp_rule_count: 310,
      licenses: ['Apache-2.0', 'ODbL-1.0', 'DbCL-1.0'],
      backfill_status: 'pending',
      backfill_processed: 0,
    }),
  ),
  http.get('/api/v1/rules/status', () =>
    HttpResponse.json({ reload_supported: false, reload_status: 'disabled' }),
  ),
  http.post('/api/v1/rules/reload', () =>
    HttpResponse.json(
      { status: 'disabled', mode: 'shadow', requested_at: new Date().toISOString() },
      { status: 202 },
    ),
  ),
]
