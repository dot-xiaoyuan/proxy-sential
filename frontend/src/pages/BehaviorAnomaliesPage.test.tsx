import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { App } from 'antd'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { BehaviorAnomaliesPage } from './BehaviorAnomaliesPage'

const mocks = vi.hoisted(() => ({
  scan: vi.fn(),
  review: vi.fn(),
}))

vi.mock('../shared/api/client', () => ({
  api: {
    session: vi.fn(async () => ({
      user: { id: 'admin', name: '系统管理员' },
      role: 'admin',
      permissions: ['events:read', 'cases:write'],
    })),
    behaviorAnomaliesOverview: vi.fn(async () => ({
      enabled: true,
      builtin_pack_version: 'builtin-oss-2026.12.07',
      total_open: 2,
      critical_count: 1,
      high_count: 1,
      medium_count: 0,
      low_count: 0,
      affected_ips: 2,
      affected_accounts: 2,
      category_counts: {
        c2_tunnel: 1,
        malware_mining: 1,
        baseline_abuse: 0,
        compliance_risk: 0,
      },
      status_counts: { open: 2, confirmed: 0, false_positive: 0, whitelisted: 0 },
    })),
    behaviorAnomaliesList: vi.fn(async () => ({
      items: [
        {
          finding_id: 'ba-1',
          bucket_date: '2026-12-07',
          subject_ip: '10.151.135.29',
          account_id: '2023001841',
          campus_id: 'ncu',
          category: 'c2_tunnel',
          rule_key: 'tunnel_ddns_c2',
          rule_name: '临时内网穿透或动态域名外联',
          severity: 'high',
          score: 84,
          status: 'open',
          title: 'Cloudflare Quick Tunnel：cho-areas-detailed-basics.trycloudflare.com',
          summary: '主机 10.151.135.29 访问临时内网穿透域名 5 次。',
          primary_value: 'trycloudflare.com',
          evidence: ['cho-areas-detailed-basics.trycloudflare.com'],
          metrics: { total_hits: 5 },
          first_seen: '2026-12-07T02:10:00Z',
          last_seen: '2026-12-07T05:25:00Z',
          updated_at: '2026-12-07T05:40:01Z',
        },
      ],
      total: 1,
      page: 1,
      limit: 20,
    })),
    triggerBehaviorAnomalyScan: vi.fn(async () => mocks.scan()),
    reviewBehaviorAnomalyFinding: vi.fn(async (id: string, payload: unknown) =>
      mocks.review(id, payload),
    ),
    behaviorAnomalyRules: vi.fn(async () => ({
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
    })),
  },
}))

afterEach(() => cleanup())

function renderPage() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return render(
    <MemoryRouter>
      <QueryClientProvider client={client}>
        <App>
          <BehaviorAnomaliesPage />
        </App>
      </QueryClientProvider>
    </MemoryRouter>,
  )
}

describe('BehaviorAnomaliesPage', () => {
  it('展示异常线索并支持触发扫描与一键加白研判', async () => {
    mocks.scan.mockResolvedValue({
      run_id: 'run-1',
      trigger: 'manual',
      status: 'completed',
      lookback_hours: 24,
      findings_count: 2,
      high_risk_count: 2,
      duration_ms: 420,
      started_at: '2026-12-07T05:40:00Z',
      finished_at: '2026-12-07T05:40:01Z',
    })
    mocks.review.mockResolvedValue({ finding_id: 'ba-1', status: 'whitelisted' })

    renderPage()

    expect(await screen.findByText('10.151.135.29')).toBeInTheDocument()
    expect(screen.getByText('2023001841')).toBeInTheDocument()
    expect(screen.getByText(/涉及 2 个 IP/)).toBeInTheDocument()
    // 列表默认不直接展开详细推测说明，点击「推测说明」后按需展示
    expect(screen.queryByText('主机 10.151.135.29 访问临时内网穿透域名 5 次。')).not.toBeInTheDocument()
    fireEvent.click(screen.getByText('推测说明'))
    expect(screen.getByText('主机 10.151.135.29 访问临时内网穿透域名 5 次。')).toBeInTheDocument()
    fireEvent.click(screen.getByText('收起说明'))
    expect(screen.queryByText('主机 10.151.135.29 访问临时内网穿透域名 5 次。')).not.toBeInTheDocument()

    fireEvent.click(screen.getByText('立即重新检查'))
    await waitFor(() => {
      expect(mocks.scan).toHaveBeenCalled()
    })

    fireEvent.click(screen.getByText('加白'))
    await waitFor(() => {
      expect(mocks.review).toHaveBeenCalledWith(
        'ba-1',
        expect.objectContaining({ status: 'whitelisted', add_whitelist: true }),
      )
    })
  })
})
