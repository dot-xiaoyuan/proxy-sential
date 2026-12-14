import { useMemo, useState } from 'react'
import { Segmented } from 'antd'
import { Link } from 'react-router-dom'

import type { DeviceRecognitionSummary } from '../../shared/api/types'
import { AppChart, type AppChartOption } from '../../shared/ui/AppChart'

export type RecognitionRankItem = {
  name: string
  count: number
  percent: number
}

const INVALID_LABELS = new Set([
  'unknown',
  'other_unknown',
  'n/a',
  'none',
  '-',
  '—',
  '未知', // guardrail-allow: placeholder-sanitizer
  '未识别', // guardrail-allow: placeholder-sanitizer
  '未获取', // guardrail-allow: placeholder-sanitizer
  '未关联', // guardrail-allow: placeholder-sanitizer
  '未观测', // guardrail-allow: placeholder-sanitizer
])

type RawEntry = {
  name?: string
  count?: number
}

// 清洗并按忽略大小写的键合并操作系统或厂商计数，过滤无效占位值后返回 Top 排名。
export function aggregateRecognitionDistribution(
  entries?: RawEntry[],
  totalEndpoints = 0,
  maxItems = 6,
): RecognitionRankItem[] {
  const merged = new Map<string, { name: string; bestCount: number; total: number }>()
  for (const entry of entries ?? []) {
    const trimmed = (entry.name ?? '').trim()
    const count = entry.count ?? 0
    if (!trimmed || count <= 0) continue
    const key = trimmed.toLowerCase()
    if (INVALID_LABELS.has(key)) continue
    const existing = merged.get(key)
    if (!existing) {
      merged.set(key, { name: trimmed, bestCount: count, total: count })
      continue
    }
    existing.total += count
    const preferNewLabel =
      count > existing.bestCount ||
      (count === existing.bestCount &&
        /[A-Z]/.test(trimmed) &&
        !/[A-Z]/.test(existing.name))
    if (preferNewLabel) {
      existing.name = trimmed
      existing.bestCount = count
    }
  }

  const sorted = Array.from(merged.values()).sort(
    (a, b) => b.total - a.total || a.name.localeCompare(b.name),
  )
  const validSum = sorted.reduce((acc, item) => acc + item.total, 0)
  const denominator = Math.max(totalEndpoints, validSum, 1)

  return sorted.slice(0, maxItems).map((item) => ({
    name: item.name,
    count: item.total,
    percent: Math.round((item.total / denominator) * 1000) / 10,
  }))
}

type DimensionKey = 'os' | 'brand'

function RecognitionRankBarChart({
  ariaLabel,
  items,
  tone,
}: {
  ariaLabel: string
  items: RecognitionRankItem[]
  tone: DimensionKey
}) {
  const option = useMemo<AppChartOption>(() => {
    const rev = [...items].reverse()
    const palette =
      tone === 'os'
        ? ['#0f766e', '#0ea5e9', '#38bdf8']
        : ['#2257a7', '#3b82f6', '#60a5fa']
    return {
      animation: false,
      tooltip: {
        trigger: 'axis',
        appendToBody: true,
        confine: true,
        axisPointer: { type: 'none' },
        backgroundColor: '#ffffff',
        borderColor: '#e2e8f0',
        borderWidth: 1,
        textStyle: { color: '#0f172a', fontSize: 12 },
        extraCssText:
          'box-shadow: 0 8px 24px rgba(15, 23, 42, 0.12); border-radius: 8px; padding: 8px 12px;',
        formatter: (params: unknown) => {
          const item = Array.isArray(params) ? params[0] : params
          const row = item as { dataIndex?: number; name?: string; value?: unknown }
          if (!row?.name) return ''
          const detail = typeof row.dataIndex === 'number' ? rev[row.dataIndex] : undefined
          const percentText =
            detail && Number.isFinite(detail.percent)
              ? ` <span style="color:#64748b;margin-left:4px;">(${detail.percent.toFixed(1)}%)</span>`
              : ''
          return `${row.name}：<strong>${Number(row.value ?? 0).toLocaleString('zh-CN')}</strong> 台${percentText}`
        },
      },
      grid: { left: 96, right: 48, top: 6, bottom: 6, containLabel: false },
      xAxis: { type: 'value', show: false },
      yAxis: {
        type: 'category',
        data: rev.map((item) => item.name),
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: { color: '#334155', fontSize: 12, width: 88, overflow: 'truncate' },
      },
      series: [
        {
          type: 'bar',
          barWidth: 14,
          showBackground: true,
          backgroundStyle: { color: '#f1f5f9', borderRadius: 4 },
          data: rev.map((item, i) => ({
            value: item.count,
            itemStyle: {
              borderRadius: 4,
              color:
                i === rev.length - 1
                  ? palette[0]
                  : i >= rev.length - 3
                    ? palette[1]
                    : palette[2],
            },
          })),
          label: {
            show: true,
            position: 'right',
            distance: 8,
            color: '#0f172a',
            fontSize: 12,
            fontWeight: 600,
            formatter: (p: { value?: unknown }) => Number(p.value ?? 0).toLocaleString('zh-CN'),
          },
        },
      ],
    }
  }, [items, tone])

  return (
    <AppChart ariaLabel={ariaLabel} className="report-brand-echarts" option={option} />
  )
}

const ACTIVE_WINDOW_LABELS: Record<string, string> = {
  auth_online: '认证在线终端',
  '15m': '近 15 分钟活跃终端',
  '1h': '近 1 小时活跃终端',
  '24h': '近 24 小时活跃终端',
  '7d': '近 7 天活跃终端',
  '30d': '近 30 天活跃终端',
  all: '累计台账终端',
}

// 统计报表专用的终端识别覆盖率与系统/厂商分布面板，与总览页的设备类型环形图互补去重。
export function EndpointRecognitionChart({
  summary,
  window = 'auth_online',
}: {
  summary?: DeviceRecognitionSummary
  window?: string
}) {
  const totalEndpoints = summary?.total_endpoints ?? 0
  const authOnlineAccounts = summary?.auth_online_accounts ?? 0
  const isAuthOnline = window === 'auth_online'
  const activeLabel = ACTIVE_WINDOW_LABELS[window] ?? '认证在线终端'
  const typeRate = summary?.coverage?.device_type?.rate
  const osRate = summary?.coverage?.os_family?.rate ?? summary?.coverage?.os?.rate
  const brandRate = summary?.coverage?.brand?.rate

  const osItems = useMemo(
    () =>
      aggregateRecognitionDistribution(
        (summary?.top_os ?? []).map((entry) => ({ name: entry.os, count: entry.count })),
        totalEndpoints,
        6,
      ),
    [summary?.top_os, totalEndpoints],
  )

  const brandItems = useMemo(
    () =>
      aggregateRecognitionDistribution(
        (summary?.top_brands ?? []).map((entry) => ({ name: entry.brand, count: entry.count })),
        totalEndpoints,
        6,
      ),
    [summary?.top_brands, totalEndpoints],
  )

  const [selectedDimension, setSelectedDimension] = useState<DimensionKey>('os')
  const activeDimension: DimensionKey =
    selectedDimension === 'os' && osItems.length === 0 && brandItems.length > 0
      ? 'brand'
      : selectedDimension === 'brand' && brandItems.length === 0 && osItems.length > 0
        ? 'os'
        : selectedDimension

  const activeItems = activeDimension === 'os' ? osItems : brandItems
  const hasAnyDistribution = osItems.length > 0 || brandItems.length > 0

  return (
    <div className="ps-type-dist">
      <dl className="report-facts report-facts-4">
        {isAuthOnline && authOnlineAccounts > 0 && (
          <div>
            <dt>认证在线账号</dt>
            <dd>
              <Link to="/devices?tab=terminal">
                {authOnlineAccounts.toLocaleString('zh-CN')} 个
              </Link>
            </dd>
          </div>
        )}
        <div>
          <dt>{activeLabel}</dt>
          <dd>{totalEndpoints.toLocaleString('zh-CN')} 台</dd>
        </div>
        {typeof typeRate === 'number' && (
          <div>
            <dt>类型识别率</dt>
            <dd>{(typeRate * 100).toFixed(1)}%</dd>
          </div>
        )}
        {typeof osRate === 'number' && (
          <div>
            <dt>系统识别率</dt>
            <dd>{(osRate * 100).toFixed(1)}%</dd>
          </div>
        )}
        {(!isAuthOnline || authOnlineAccounts === 0) && typeof brandRate === 'number' && (
          <div>
            <dt>厂商识别率</dt>
            <dd>{(brandRate * 100).toFixed(1)}%</dd>
          </div>
        )}
      </dl>

      {hasAnyDistribution ? (
        <div className="report-brand-ranking">
          <div className="report-ranking-head">
            <h3>{activeDimension === 'os' ? '操作系统 Top 分布' : '终端厂商 Top 分布'}</h3>
            <Segmented<DimensionKey>
              className="report-segmented"
              size="small"
              aria-label="切换终端分布维度"
              value={activeDimension}
              onChange={setSelectedDimension}
              options={[
                { label: '操作系统', value: 'os', disabled: osItems.length === 0 },
                { label: '终端厂商', value: 'brand', disabled: brandItems.length === 0 },
              ]}
            />
          </div>
          <RecognitionRankBarChart
            ariaLabel={
              activeDimension === 'os' ? '终端操作系统 Top 分布' : '终端厂商 Top 分布'
            }
            items={activeItems}
            tone={activeDimension}
          />
        </div>
      ) : (
        <div className="ps-type-dist-empty">
          <span>
            当前窗口暂无可展示的操作系统或厂商分布，可前往
            <Link to="/devices?tab=terminal"> 终端列表 </Link>
            查看明细。
          </span>
        </div>
      )}
    </div>
  )
}
