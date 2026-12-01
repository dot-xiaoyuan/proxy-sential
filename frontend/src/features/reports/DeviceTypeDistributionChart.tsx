import { Progress, Tag } from 'antd'
import { Link } from 'react-router-dom'
import type { DeviceRecognitionSummary } from '../../shared/api/types'
import {
  formatDeviceTypeLabel,
  normalizeDeviceTypeKey,
} from '../../entities/device/deviceTypeLabels'
import { renderDeviceTypeIcon } from '../../shared/ui'

export type TypeDistItem = {
  key: string
  label: string
  count: number
  percent: number
}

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
      label: '其他类型',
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

// 展示当前在线终端的类型构成占比，用于总览与报表页直观呈现设备结构。
export function DeviceTypeDistributionChart({
  summary,
  compact = false,
}: DeviceTypeDistributionChartProps) {
  const { items, totalKnown, totalEndpoints } = aggregateDeviceTypeDistribution(
    summary,
    compact ? 5 : 8,
  )
  const typeRate = summary?.coverage?.device_type?.rate
  const brandRate = summary?.coverage?.brand?.rate
  const osRate = summary?.coverage?.os?.rate

  return (
    <div className={`ps-type-dist${compact ? ' is-compact' : ''}`}>
      {!compact && (
        <div className="ps-type-dist-rates">
          <div className="ps-type-dist-rate-item">
            <span>在线设备总数</span>
            <strong>{totalEndpoints.toLocaleString('zh-CN')} 台</strong>
          </div>
          {typeof typeRate === 'number' && (
            <div className="ps-type-dist-rate-item">
              <span>设备类型识别率</span>
              <strong>{(typeRate * 100).toFixed(1)}%</strong>
            </div>
          )}
          {typeof brandRate === 'number' && (
            <div className="ps-type-dist-rate-item">
              <span>厂商识别率</span>
              <strong>{(brandRate * 100).toFixed(1)}%</strong>
            </div>
          )}
          {typeof osRate === 'number' && (
            <div className="ps-type-dist-rate-item">
              <span>操作系统识别率</span>
              <strong>{(osRate * 100).toFixed(1)}%</strong>
            </div>
          )}
        </div>
      )}
      {items.length > 0 ? (
        <div className="ps-type-dist-bars">
          {items.map((item) => (
            <div className="ps-type-dist-row" key={item.key}>
              <div className="ps-type-dist-label">
                <span className="ps-type-dist-name">
                  {renderDeviceTypeIcon(item.key)}
                  <span>{item.label}</span>
                  {item.key === 'router' && <Tag color="red">关注对象</Tag>}
                </span>
                <strong>
                  {item.count.toLocaleString('zh-CN')} 台（{item.percent.toFixed(1)}%）
                </strong>
              </div>
              <Progress percent={Math.min(100, item.percent)} showInfo={false} size="small" />
            </div>
          ))}
        </div>
      ) : (
        <div className="ps-type-dist-empty">
          <span>
            当前累计识别 {totalKnown.toLocaleString('zh-CN')} 台终端，详情可前往
            <Link to="/devices?tab=terminal"> 终端列表 </Link>
            按品牌与系统查看。
          </span>
        </div>
      )}
    </div>
  )
}
