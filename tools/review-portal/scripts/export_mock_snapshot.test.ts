import { writeFileSync, mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, it, expect } from 'vitest'
import { setupServer } from '../../../frontend/node_modules/msw/lib/node/index.mjs'
import { handlers } from '../../../frontend/src/mocks/handlers'

const __dirname = dirname(fileURLToPath(import.meta.url))

const ENDPOINTS = [
  '/api/v1/overview',
  '/api/v1/overview?window=1h',
  '/api/v1/overview?window=24h',
  '/api/v1/activity/overview',
  '/api/v1/activity/reports',
  '/api/v1/activity/reports?window=1h',
  '/api/v1/system/status',
  '/api/v1/shared-access/status',
  '/api/v1/shared-access/observations/summary',
  '/api/v1/shared-access/observations?limit=50',
  '/api/v1/shared-access/observations?limit=50&scope=current',
  '/api/v1/shared-access/observations?limit=50&scope=history',
  '/api/v1/shared-access/reviews?limit=50',
  '/api/v1/shared-access/reviews/metadata',
  '/api/v1/shared-access/devices?limit=50',
  '/api/v1/policy-decisions/shared-trend?window=1h',
  '/api/v1/policy-decisions/shared-trend?window=15m',
  '/api/v1/cases?limit=50',
  '/api/v1/actions?limit=50',
  '/api/v1/actions/connectors',
  '/api/v1/policy-executions?limit=50',
  '/api/v1/behavior-reports/channels',
  '/api/v1/behavior-reports/outbox?limit=50',
  '/api/v1/ai-relay/indicators',
  '/api/v1/ai-relay/usages?limit=50',
  '/api/v1/ai-relay/usages?window=24h&limit=50',
  '/api/v1/device-inventory',
  '/api/v1/device-inventory?limit=50',
  '/api/v1/device-inventory/metadata',
  '/api/v1/device-inventory/position',
  '/api/v1/devices',
  '/api/v1/devices?limit=50',
  '/api/v1/device-signals',
  '/api/v1/device-fingerprint-conflicts',
  '/api/v1/device-recognition/summary',
  '/api/v1/router-observations/summary',
  '/api/v1/router-observations?limit=50',
  '/api/v1/events?limit=50',
  '/api/v1/events/count',
  '/api/v1/risks?limit=50',
  '/api/v1/discovery/devices?limit=50',
  '/api/v1/discovery/devices/metadata',
  '/api/v1/discovery/summary',
  '/api/v1/discovery/sources',
  '/api/v1/discovery/types',
  '/api/v1/discovery/coverage',
  '/api/v1/policies',
  '/api/v1/whitelist?limit=100',
  '/api/v1/blacklist?limit=100',
  '/api/v1/rules/status',
  '/api/v1/device-fingerprint-library',
  '/api/v1/device-fingerprint-library/sources',
  '/api/v1/device-fingerprint-library/rules?limit=50',
  '/api/v1/device-fingerprint-library/coverage',
  '/api/v1/application-library',
  '/api/v1/integrations/identity/bridge',
  '/api/v1/integrations/identity/bridge/runs?limit=20',
  '/api/v1/integrations/srun4k',
  '/api/v1/integrations/4k-directory',
  '/api/v1/ingest/status',
  '/api/v1/ingest/runs?limit=20',
  '/api/v1/ingest/event-types',
  '/api/v1/ingest/diagnostics?limit=50',
  '/api/v1/ingest/errors?limit=50',
  '/api/v1/notifications/templates',
  '/api/v1/notifications/channels',
  '/api/v1/notifications/outbox?limit=50',
  '/api/v1/organization',
  '/api/v1/users',
  '/api/v1/audit-logs?limit=50',
  '/api/v1/risks/stream-current?limit=50',
  '/api/v1/risks/stream-cutover',
  '/api/v1/violation-dashboard',
  '/api/v1/violation-cases',
  '/api/v1/violation-observations',
]

describe('export local demo snapshot', () => {
  it('writes complete contract snapshot from frontend mocks', async () => {
    const server = setupServer(...handlers)
    server.listen({ onUnhandledRequest: 'bypass' })
    try {
      // 先登录 mock 会话，使需要鉴权的全部只读接口返回 200
      const origin = typeof window !== 'undefined' && window.location?.origin ? window.location.origin : 'http://localhost'
      await fetch(origin + '/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'password123456' }),
      }).catch(() => {})

      const endpoints: Record<string, { status: number; body: unknown }> = {}

      const fetchOne = async (path: string) => {
        try {
          const resp = await fetch(origin + path)
          if (resp.ok) {
            const text = await resp.text()
            if (text.trim()) {
              endpoints[path] = { status: resp.status, body: JSON.parse(text) }
            }
          }
        } catch {
          // 忽略未匹配的边缘路径
        }
      }

      for (const ep of ENDPOINTS) {
        await fetchOne(ep)
      }

      // 自动下钻详情接口
      const drill = new Set<string>()
      const addItems = (body: unknown): Record<string, unknown>[] => {
        if (Array.isArray(body)) return body as Record<string, unknown>[]
        if (body && typeof body === 'object') {
          for (const key of ['items', 'records', 'data', 'observations', 'cases', 'devices']) {
            const v = (body as Record<string, unknown>)[key]
            if (Array.isArray(v)) return v as Record<string, unknown>[]
          }
        }
        return []
      }

      for (const item of addItems(endpoints['/api/v1/shared-access/observations?limit=50']?.body).slice(0, 10)) {
        const oid = item.observation_id ?? item.id
        if (oid) drill.add(`/api/v1/shared-access/observations/${encodeURIComponent(String(oid))}`)
        if (item.ip) {
          const ip = encodeURIComponent(String(item.ip))
          drill.add(`/api/v1/ips/${ip}/risk`)
          drill.add(`/api/v1/ips/${ip}/devices`)
          drill.add(`/api/v1/ips/${ip}/activity`)
          drill.add(`/api/v1/ips/${ip}/evidence`)
        }
      }
      for (const item of addItems(endpoints['/api/v1/shared-access/reviews?limit=50']?.body).slice(0, 10)) {
        const rid = item.review_id ?? item.account_id ?? item.id
        if (rid) {
          const q = encodeURIComponent(String(rid))
          drill.add(`/api/v1/shared-access/reviews/${q}`)
          drill.add(`/api/v1/shared-access/reviews/${q}/evidence`)
          drill.add(`/api/v1/shared-access/reviews/${q}/executions`)
        }
      }
      for (const item of addItems(endpoints['/api/v1/router-observations?limit=50']?.body).slice(0, 10)) {
        const aid = item.assessment_id ?? item.id
        if (aid) drill.add(`/api/v1/router-observations/${encodeURIComponent(String(aid))}`)
      }
      for (const listKey of ['/api/v1/device-inventory?limit=50', '/api/v1/device-inventory', '/api/v1/discovery/devices?limit=50', '/api/v1/shared-access/devices?limit=50']) {
        for (const item of addItems(endpoints[listKey]?.body).slice(0, 12)) {
          const eid = item.endpoint_id ?? item.device_id ?? item.id
          if (eid) {
            const q = encodeURIComponent(String(eid))
            drill.add(`/api/v1/device-inventory/${q}`)
            drill.add(`/api/v1/endpoints/${q}/identity`)
            drill.add(`/api/v1/endpoints/${q}/observations`)
            drill.add(`/api/v1/endpoints/${q}/name-evidence`)
          }
        }
      }
      for (const item of addItems(endpoints['/api/v1/cases?limit=50']?.body).slice(0, 10)) {
        const cid = item.case_id ?? item.id
        if (cid) drill.add(`/api/v1/cases/${encodeURIComponent(String(cid))}`)
      }

      for (const ep of drill) {
        await fetchOne(ep)
      }

      const outPath = resolve(__dirname, '../data/snapshot.json')
      mkdirSync(dirname(outPath), { recursive: true })
      const snapshot = {
        schema_version: 'review-snapshot/v1',
        captured_at: new Date().toISOString(),
        source: 'local-demo-seed',
        anonymized_counts: { accounts: 0, person_names: 0 },
        endpoints,
      }
      writeFileSync(outPath, JSON.stringify(snapshot, null, 2), 'utf-8')
      expect(Object.keys(endpoints).length).toBeGreaterThan(20)
    } finally {
      server.close()
    }
  })
})
