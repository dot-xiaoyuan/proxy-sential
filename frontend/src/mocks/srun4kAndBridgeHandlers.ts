import { http, HttpResponse } from 'msw'
import type { SRun4KIntegrationRequest } from '../shared/api/types'

export const mockSRun4KIntegration = (
  connectorId: string,
  values: Record<string, unknown> = {},
) => ({
  connector_id: connectorId,
  host: '192.168.0.190',
  authorization_database_host: '192.168.0.224',
  online_redis_host: '192.168.0.225',
  catalog_redis_host: '192.168.0.226',
  event_redis_host: '192.168.0.227',
  northbound_api_host: '192.168.0.227',
  authorization_ready: true,
  authorization_refreshed_at: new Date().toISOString(),
  source: `srun4k:${connectorId}`,
  sensor_id: `srun4k-direct:${connectorId}`,
  reconcile_interval_hours: 6,
  event_channel_state: 'waiting',
  connection_state: 'healthy',
  channels: {
    authorization_database: 'healthy',
    online_redis: 'healthy',
    catalog_redis: 'healthy',
    event_redis: 'healthy',
    northbound_api: 'healthy',
    event_channel: 'waiting',
  },
  last_synced_at: new Date().toISOString(),
  identity_accounts: 12,
  identity_sessions: 16,
  products: 3,
  groups: 2,
  controls: 4,
  ...values,
})

export const srun4kAndBridgeHandlers = [
  http.get('/api/v1/integrations/srun4k', () =>
    HttpResponse.json({ items: [mockSRun4KIntegration('portal-gateway')] }),
  ),
  http.get('/api/v1/integrations/srun4k/:connectorId', ({ params }) =>
    HttpResponse.json(mockSRun4KIntegration(String(params.connectorId))),
  ),
  http.post('/api/v1/integrations/srun4k', async ({ request }) => {
    const { credentials, ...value } = (await request.json()) as SRun4KIntegrationRequest
    return HttpResponse.json(
      mockSRun4KIntegration('srun4k-mock', {
        ...value,
        ...(credentials && {
          credentials: {
            database_configured: !!credentials.database_password,
            redis_configured: !!credentials.redis_password,
            certificate_configured: !!credentials.northbound_certificate,
          },
        }),
        authorization_ready: false,
        connection_state: 'pending',
        last_synced_at: undefined,
        identity_accounts: 0,
        identity_sessions: 0,
        products: 0,
        groups: 0,
        controls: 0,
      }),
    )
  }),
  http.put('/api/v1/integrations/srun4k/:connectorId', async ({ params, request }) => {
    const { credentials, ...value } = (await request.json()) as SRun4KIntegrationRequest
    return HttpResponse.json(
      mockSRun4KIntegration(String(params.connectorId), {
        ...value,
        ...(credentials && {
          credentials: {
            database_configured: !!credentials.database_password,
            redis_configured: !!credentials.redis_password,
            certificate_configured: !!credentials.northbound_certificate,
          },
        }),
        connection_state: 'pending',
      }),
    )
  }),
  http.post('/api/v1/integrations/srun4k/:connectorId/authorization', ({ params }) =>
    HttpResponse.json(mockSRun4KIntegration(String(params.connectorId))),
  ),
  http.post('/api/v1/integrations/srun4k/:connectorId/test', ({ params }) =>
    HttpResponse.json({
      connector_id: params.connectorId,
      checked_at: new Date().toISOString(),
      online_total: 16,
      channels: {
        authorization_database: 'healthy',
        online_redis: 'healthy',
        catalog_redis: 'healthy',
        event_redis: 'healthy',
        northbound_api: 'healthy',
        event_channel: 'waiting',
      },
      enforcement_ready: false,
    }),
  ),
  http.post('/api/v1/integrations/srun4k/:connectorId/sync', ({ params }) =>
    HttpResponse.json({
      connector_id: params.connectorId,
      source: `srun4k:${params.connectorId}`,
      synced_at: new Date().toISOString(),
      identity_accounts: 12,
      identity_sessions: 16,
      address_records: 18,
      products: 3,
      groups: 2,
      controls: 4,
      event_channel_state: 'waiting',
      enforcement_ready: false,
    }),
  ),
  http.get('/api/v1/integrations/identity/bridge', () =>
    HttpResponse.json({
      config: {
        bridge_id: 'ncu-legacy-4k',
        host: '222.204.3.224',
        config_version: 1,
        online_redis_addr: '222.204.3.224:16380',
        event_redis_addr: '222.204.3.227:16384',
        online_list: 'list:rad_online',
        event_list: 'list:antiproxy:127.0.0.1',
        processing_list: 'list:antiproxy:127.0.0.1:proxy-sentinel-processing',
        source: 'ncu-srun4k',
        sensor_id: 'ncu-auth-redis',
        campus_id: 'ncu',
        access_domain: 'campus-auth',
        batch_size: 500,
        reconcile_interval_seconds: 1800,
      },
      runtime: {
        state: 'healthy',
        active_host: '222.204.3.224',
        active_config_version: 1,
        active_online_redis_addr: '222.204.3.224:16380',
        online_channel_state: 'healthy',
        event_channel_state: 'healthy',
        snapshot_state: 'healthy',
        queue_sampled_at: new Date().toISOString(),
        queue_sample_stale: false,
        quarantine_queue: 0,
        pipeline: {
          statistics_at: new Date().toISOString(),
          accepted_sequence: 20,
          processed_sequence: 20,
          pending_records: 0,
          export_pending_records: 0,
          calibration_state: 'completed',
          last_error: '',
          derived_cursor_at: new Date().toISOString(),
        },
        source_queue: 0,
        processing_queue: 0,
        online_members: 16266,
        online_sessions: 16266,
        committed_messages: 4468,
        bad_messages: 0,
        event_consecutive_failures: 0,
        snapshot_consecutive_failures: 0,
        accounts: 4476,
        sessions: 8088,
        last_event_at: new Date().toISOString(),
        last_snapshot_at: new Date().toISOString(),
      },
      checked_at: new Date().toISOString(),
    }),
  ),
  http.put('/api/v1/integrations/identity/bridge', async ({ request }) => {
    const value = (await request.json()) as { host: string }
    return HttpResponse.json(
      { bridge_id: 'ncu-legacy-4k', host: value.host, config_version: 2, state: 'switching' },
      { status: 202 },
    )
  }),
  http.get('/api/v1/integrations/identity/bridge/runs', () =>
    HttpResponse.json({
      items: [
        {
          run_id: 'snapshot-1',
          kind: 'snapshot',
          status: 'completed',
          records_read: 16266,
          records_emitted: 16266,
          records_skipped: 0,
          records_malformed: 0,
          retry_count: 0,
          duration_ms: 2300,
          started_at: new Date().toISOString(),
          completed_at: new Date().toISOString(),
        },
      ],
      page: { limit: 20, next_cursor: null, total: 1 },
    }),
  ),
]
