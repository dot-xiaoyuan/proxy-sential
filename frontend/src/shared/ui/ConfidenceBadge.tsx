import { Progress, Tag } from 'antd'

export function normalizeConfidencePercent(value?: number): number | undefined {
  if (value === undefined || value === null || !Number.isFinite(value)) return undefined
  const normalized = value > 0 && value < 1 ? value * 100 : value
  return Math.max(0, Math.min(100, Math.round(normalized)))
}

export type ConfidenceTier = 'high' | 'medium' | 'low'

export function confidenceTier(percent: number): ConfidenceTier {
  if (percent >= 80) return 'high'
  if (percent >= 60) return 'medium'
  return 'low'
}

export function confidenceTierLabel(percent: number): string {
  if (percent >= 80) return '高置信'
  if (percent >= 60) return '高度疑似'
  return '疑似线索'
}

export function confidenceRangeMatchesFilter(value: number | undefined, range: string): boolean {
  if (!range || range === 'all') return true
  const pct = normalizeConfidencePercent(value) ?? 0
  if (range === 'high') return pct >= 80
  if (range === 'medium') return pct >= 60 && pct <= 79
  if (range === 'low') return pct < 60
  return true
}

type ConfidenceBadgeProps = {
  value?: number
  statusText?: string
  showTierLabel?: boolean
  compact?: boolean
  danger?: boolean
}

// 统一百分比置信度组件：展示百分比数值、微型进度条及分档色阶。
export function ConfidenceBadge({
  value,
  statusText,
  showTierLabel = false,
  compact = false,
  danger = false,
}: ConfidenceBadgeProps) {
  const percent = normalizeConfidencePercent(value)
  if (percent === undefined) return null
  const tier = confidenceTier(percent)
  const badgeTone = danger && tier === 'high' ? 'danger' : tier
  const tierLabel = statusText || (showTierLabel ? confidenceTierLabel(percent) : '')

  return (
    <div
      className={`ps-confidence-badge ps-confidence-badge--${badgeTone}${compact ? ' is-compact' : ''}`}
      aria-label={`置信度 ${percent}%`}
    >
      <div className="ps-confidence-row">
        <strong className="ps-confidence-value">{percent}%</strong>
        {tierLabel && (
          <Tag
            className="ps-confidence-tag"
            color={
              badgeTone === 'danger'
                ? 'red'
                : tier === 'high'
                  ? 'blue'
                  : tier === 'medium'
                    ? 'orange'
                    : 'default'
            }
          >
            {tierLabel}
          </Tag>
        )}
      </div>
      <Progress
        className={`ps-confidence-bar ps-confidence-bar--${badgeTone}`}
        percent={percent}
        showInfo={false}
        size="small"
      />
    </div>
  )
}
