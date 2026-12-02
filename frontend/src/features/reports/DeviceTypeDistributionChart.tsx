import { useMemo } from 'react'
import { Tag } from 'antd'
import { Link } from 'react-router-dom'
import type { DeviceRecognitionSummary } from '../../shared/api/types'
import {
  formatDeviceTypeLabel,
  normalizeDeviceTypeKey,
} from '../../entities/device/deviceTypeLabels'
import { renderDeviceTypeIcon } from '../../shared/ui'
import { AppChart, type AppChartOption } from '../../shared/ui/AppChart'

export type TypeDistItem = {
  key: string
  label: string
  count: number
  percent: number
}

const TYPE_PALETTE = [
  '#2257a7',
  '#0ea5e9',
  '#10b981',
  '#f59e0b',
  '#6366f1',
  '#14b8a6',
  '#f97316',
  '#64748b',
] as const

export function aggregateDeviceTypeDistribution(
  summary?: DeviceRecognitionSummary,
  maxItems = 6,
): { items: TypeDistItem[]; totalKnown: number; totalEndpoints: number } {
  const totalEndpoints = summary?.total_endpoints ?? 0
  const map = new Map<string, number>()
  for (const entry of summary?.top_type_brands ?? []) {
    const key = normalizeDeviceTypeKey(entry.device_type)
    if (!key || !entry.count || entry.count <= 0) continue
    map.set(key, (map.get(key) ?? 0) + entry.count)
  }
  const sorted = Array.from(map.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
  const sumTop = sorted.reduce((acc, [, c]) => acc + c, 0)
  const knownTotal = summary?.coverage?.device_type?.known ?? sumTop
  const denominator = Math.max(totalEndpoints, knownTotal, sumTop, 1)

  const head = sorted.slice(0, maxItems)
  const tailSum = sorted.slice(maxItems).reduce((acc, [, c]) => acc + c, 0)

  const items: TypeDistItem[] = head.map(([key, count]) => ({
    key,
    label: formatDeviceTypeLabel(key),
    count,
    percent: Math.round((count / denominator) * 1000) / 10,
  }))
  if (tailSum > 0) {
    items.push({
      key: 'other',
      label: '其他已识别类型',
      count: tailSum,
      percent: Math.round((tailSum / denominator) * 1000) / 10,
    })
  }
  return { items, totalKnown: knownTotal, totalEndpoints }
}

type DeviceTypeDistributionChartProps = {
  summary?: DeviceRecognitionSummary
  compact?: boolean
}

// 采用与 204 资产发现统一的 ECharts 环形图 + 带色点图例，呈现当前在线终端结构与识别覆盖率。
export function DeviceTypeDistributionChart({
  summary,
  compact = false,
}: DeviceTypeDistributionChartProps) {
  const { items, totalKnown, totalEndpoints } = aggregateDeviceTypeDistribution(
    summary,
    compact ? 6 : 7,
  )
  const typeRate = summary?.coverage?.device_type?.rate
  const brandRate = summary?.coverage?.brand?.rate
  const osRate = summary?.coverage?.os_family?.rate ?? summary?.coverage?.os?.rate

  const donutOption = useMemo<AppChartOption>(() => {
    const seriesData: Array<{ name: string; value: number; itemStyle: { color: string } }> =
      items.map((item, idx) => ({
        name: item.label,
        value: item.count,
        itemStyle: { color: TYPE_PALETTE[idx % TYPE_PALETTE.length] },
      }))
    const remainder = Math.max(0, totalEndpoints - items.reduce((acc, cur) => acc + cur.count, 0))
    if (remainder > 0 && seriesData.length > 0) {
      seriesData.push({
        name: '其余终端',
        value: remainder,
        itemStyle: { color: '#dce4ee' },
      })
    }
    return {
      animation: false,
      tooltip: {
        trigger: 'item',
        appendToBody: true,
        confine: true,
        backgroundColor: '#ffffff',
        borderColor: '#e2e8f0',
        borderWidth: 1,
        textStyle: { color: '#0f172a', fontSize: 12 },
        extraCssText:
          'box-shadow: 0 8px 24px rgba(15, 23, 42, 0.12); border-radius: 8px; padding: 8px 12px;',
        formatter: (params: unknown) => {
          const item = params as {
            name?: string
            value?: number
            percent?: number
            color?: string
          }
          if (!item?.name) return ''
          const dotColor = typeof item.color === 'string' ? item.color : '#2257a7'
          const countText = Number(item.value ?? 0).toLocaleString('zh-CN')
          return `<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${dotColor};margin-right:6px;"></span><span style="color:#475569;">${item.name}</span> <strong style="color:#0f172a;margin-left:6px;">${countText} 台</strong> <span style="color:#64748b;margin-left:4px;">(${item.percent ?? 0}%)</span>`
        },
      },
      title: {
        text: totalEndpoints.toLocaleString('zh-CN'),
        subtext: '在线终端(台)',
        left: 'center',
        top: '38%',
        itemGap: 4,
        textStyle: { fontSize: 20, fontWeight: 700, color: '#0f172a' },
        subtextStyle: { fontSize: 11, color: '#64748b' },
      },
      series: [
        {
          type: 'pie',
          radius: ['62%', '84%'],
          center: ['50%', '50%'],
          avoidLabelOverlap: false,
          itemStyle: { borderColor: '#ffffff', borderWidth: 2, borderRadius: 3 },
          label: { show: false },
          emphasis: { scale: true, scaleSize: 3 },
          data: seriesData,
        },
      ],
    }
  }, [items, totalEndpoints])

  return (
    <div className={`ps-type-dist${compact ? ' is-compact' : ''}`}>
      {!compact && (
        <dl className="report-facts">
          <div>
            <dt>在线设备总数</dt>
            <dd>{totalEndpoints.toLocaleString('zh-CN')} 台</dd>
          </div>
          {typeof typeRate === 'number' && (
            <div>
              <dt>类型识别率</dt>
              <dd>{(typeRate * 100).toFixed(1)}%</dd>
            </div>
          )}
          {typeof brandRate === 'number' && (
            <div>
              <dt>厂商识别率</dt>
              <dd>{(brandRate * 100).toFixed(1)}%</dd>
            </div>
          )}
          {typeof osRate === 'number' && (
            <div>
              <dt>系统识别率</dt>
              <dd>{(osRate * 100).toFixed(1)}%</dd>
            </div>
          )}
        </dl>
      )}
      {items.length > 0 ? (
        <div className="ps-type-donut-layout">
          <div className="ps-type-donut-canvas">
            <AppChart
              ariaLabel="当前在线终端类型分布环形图"
              className="ps-type-donut-chart"
              option={donutOption}
            />
          </div>
          <div className="ps-type-donut-legend" role="list">
            {items.map((item, idx) => (
              <div className="ps-type-legend-row" key={item.key} role="listitem">
                <div className="ps-type-legend-left">
                  <span className={`ps-type-dot ps-type-dot-${idx % TYPE_PALETTE.length}`} />
                  {renderDeviceTypeIcon(item.key)}
                  <span className="ps-type-legend-name">{item.label}</span>
                  {item.key === 'router' && <Tag color="red">关注</Tag>}
                </div>
                <div className="ps-type-legend-right">
                  <strong>{item.count.toLocaleString('zh-CN')}</strong>
                  <span>{item.percent.toFixed(1)}%</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <div className="ps-type-dist-empty">
          <span>
            当前累计识别 {totalKnown.toLocaleString('zh-CN')} 台终端，详情可前往
            <Link to="/devices?tab=terminal"> 终端列表 </Link>
            查看设备品牌与系统信息。
          </span>
        </div>
      )}
    </div>
  )
}
