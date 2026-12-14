import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'

import type { DeviceRecognitionSummary } from '../../shared/api/types'
import { EndpointCoverageReport } from './DefenseReports'
import {
  aggregateRecognitionDistribution,
  EndpointRecognitionChart,
} from './EndpointRecognitionChart'

const mockSummaryData = vi.hoisted(() => ({ current: undefined as DeviceRecognitionSummary | undefined }))

vi.mock('../../shared/api/queries', () => ({
  useSession: () => ({ data: { permissions: ['identity:read'] } }),
  useDeviceRecognitionSummary: () => ({
    data: mockSummaryData.current,
    isPending: false,
    isError: false,
  }),
}))

vi.mock('../../shared/ui/AppChart', () => ({
  AppChart: ({ ariaLabel, className }: { ariaLabel?: string; className?: string }) => (
    <div role="img" aria-label={ariaLabel} className={className} />
  ),
}))

const baseSummary: DeviceRecognitionSummary = {
  total_endpoints: 1000,
  coverage: {
    device_type: { known: 320, rate: 0.32 },
    os_family: { known: 155, rate: 0.155 },
    brand: { known: 41, rate: 0.041 },
  },
  event_count: 1000,
  attributed_event_count: 100,
  event_attribution_rate: 0.1,
  ecosystem_matched: 0,
  ecosystem_attributed: 0,
  ecosystem_unattributed: 0,
  ecosystem_conflicts: 0,
  backfill_processed: 0,
  as_of: '2026-12-03T10:00:00+08:00',
  window: '15m',
  top_os: [
    { os: 'Android', count: 80 },
    { os: 'Windows', count: 50 },
    { os: 'unknown', count: 12 },
    { os: '—', count: 3 },
  ],
  top_brands: [
    { brand: 'vivo', count: 102 },
    { brand: 'Vivo', count: 42 },
    { brand: 'HP', count: 95 },
    { brand: 'Realme', count: 5 },
    { brand: 'realme', count: 3 },
    { brand: '未识别', count: 10 },
  ],
}

describe('aggregateRecognitionDistribution', () => {
  it('合并大小写重复项并过滤无效占位值', () => {
    const items = aggregateRecognitionDistribution(
      [
        { name: 'vivo', count: 102 },
        { name: 'Vivo', count: 42 },
        { name: 'HP', count: 95 },
        { name: 'unknown', count: 88 },
        { name: '未知', count: 12 },
        { name: '-', count: 5 },
        { name: '  ', count: 4 },
        { name: 'Realme', count: 5 },
        { name: 'realme', count: 3 },
      ],
      1000,
      6,
    )

    expect(items).toEqual([
      { name: 'vivo', count: 144, percent: 14.4 },
      { name: 'HP', count: 95, percent: 9.5 },
      { name: 'Realme', count: 8, percent: 0.8 },
    ])
  })

  it('按 maxItems 截断 Top 排名', () => {
    const entries = Array.from({ length: 8 }, (_, idx) => ({
      name: `Brand-${idx + 1}`,
      count: 100 - idx * 5,
    }))
    const items = aggregateRecognitionDistribution(entries, 1000, 6)
    expect(items).toHaveLength(6)
    expect(items[0]?.name).toBe('Brand-1')
    expect(items[5]?.name).toBe('Brand-6')
  })
})

describe('EndpointRecognitionChart', () => {
  it('展示覆盖率指标并支持在操作系统与终端厂商分布之间切换', () => {
    render(
      <MemoryRouter>
        <EndpointRecognitionChart summary={baseSummary} />
      </MemoryRouter>,
    )

    expect(screen.getByText('近 15 分钟活跃终端')).toBeVisible()
    expect(screen.getByText('1,000 台')).toBeVisible()
    expect(screen.getByText('类型识别率')).toBeVisible()
    expect(screen.getByText('32.0%')).toBeVisible()
    expect(screen.getByText('系统识别率')).toBeVisible()
    expect(screen.getByText('15.5%')).toBeVisible()
    expect(screen.getByText('厂商识别率')).toBeVisible()
    expect(screen.getByText('4.1%')).toBeVisible()

    // 默认展示操作系统分布，不重复渲染设备类型分布环形图
    expect(screen.getByRole('img', { name: '终端操作系统 Top 分布' })).toBeVisible()
    expect(screen.queryByRole('img', { name: '活跃终端类型分布环形图' })).toBeNull()

    fireEvent.click(screen.getByText('终端厂商'))
    expect(screen.getByRole('img', { name: '终端厂商 Top 分布' })).toBeVisible()
  })

  it('按窗口展示活跃口径并在存在认证在线数据时并列展示认证在线终端链接', () => {
    render(
      <MemoryRouter>
        <EndpointRecognitionChart
          summary={{ ...baseSummary, auth_online_endpoints: 680 }}
          window="24h"
        />
      </MemoryRouter>,
    )

    expect(screen.getByText('近 24 小时活跃终端')).toBeVisible()
    expect(screen.getByText('认证在线终端')).toBeVisible()
    const link = screen.getByRole('link', { name: '680 台' })
    expect(link.getAttribute('href')).toBe('/devices?tab=terminal&view=history&auth_online=true')
  })

  it('缺少部分覆盖率字段时不输出占位符且操作系统为空时回退展示厂商分布', () => {
    render(
      <MemoryRouter>
        <EndpointRecognitionChart
          summary={{
            ...baseSummary,
            coverage: { device_type: { known: 100, rate: 0.1 } },
            top_os: [],
          }}
        />
      </MemoryRouter>,
    )

    expect(screen.getByText('类型识别率')).toBeVisible()
    expect(screen.queryByText('系统识别率')).toBeNull()
    expect(screen.queryByText('厂商识别率')).toBeNull()
    expect(screen.queryByText('—')).toBeNull()
    expect(screen.queryByText('未识别')).toBeNull()
    expect(screen.getByRole('img', { name: '终端厂商 Top 分布' })).toBeVisible()
  })

  it('系统与厂商均无有效数据时展示空态引导', () => {
    render(
      <MemoryRouter>
        <EndpointRecognitionChart
          summary={{
            ...baseSummary,
            top_os: [],
            top_brands: [],
          }}
        />
      </MemoryRouter>,
    )

    expect(screen.getByText(/当前窗口暂无可展示的操作系统或厂商分布/)).toBeVisible()
    expect(screen.getByRole('link', { name: /终端列表/ })).toHaveAttribute(
      'href',
      '/devices?tab=terminal',
    )
  })
})

describe('EndpointCoverageReport', () => {
  it('统计报表展示识别覆盖率与系统/厂商分布，不再重复渲染设备类型环形图', () => {
    mockSummaryData.current = baseSummary
    render(
      <MemoryRouter>
        <EndpointCoverageReport />
      </MemoryRouter>,
    )

    expect(
      screen.getByRole('heading', { name: '终端识别覆盖率与系统/厂商分布' }),
    ).toBeVisible()
    expect(screen.getByRole('img', { name: '终端操作系统 Top 分布' })).toBeVisible()
    expect(screen.queryByRole('img', { name: '当前在线终端类型分布环形图' })).toBeNull()
  })
})
