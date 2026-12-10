import { Progress, Space, Tag, Typography } from 'antd'
import {
  computeSuspiciousRatioSummary,
  FEATURE_DIMENSIONS,
  summarizeFeatureDimensions,
  type SharedBehaviorReport,
} from '../entities/device/endpointBehaviorTagUtils'
import type { SharedBehavior } from './sharedAccessShared'

// 共享上网排查顶部多维识别特征与可疑占比摘要条。
export function SharedBehaviorFeatureSummary({
  items,
  summary,
  todaySummary,
  isHistory,
}: {
  items: SharedBehavior[]
  summary?: SharedBehaviorReport
  todaySummary?: SharedBehaviorReport
  isHistory: boolean
}) {
  const ratio = computeSuspiciousRatioSummary(items, isHistory ? undefined : summary)
  const dimensions = summarizeFeatureDimensions(items)

  if (ratio.totalOutlets === 0 && dimensions.length === 0) {
    return null
  }

  return (
    <section className="surface shared-feature-summary" aria-label="多维识别特征与可疑占比摘要">
      <div className="shared-feature-ratio-row">
        <div className="shared-feature-ratio-stats">
          <div className="shared-feature-stat-item">
            <span className="shared-feature-stat-label">
              {ratio.fromSummaryApi
                ? '当前在线（15 分钟）'
                : isHistory
                  ? '本页历史记录'
                  : '本页监测总数'}
            </span>
            <strong className="shared-feature-stat-value">
              {ratio.totalOutlets}
              {ratio.fromSummaryApi && typeof todaySummary?.outlets === 'number' && (
                <span className="shared-feature-stat-pct">
                  （今日累计 {todaySummary.outlets.toLocaleString('zh-CN')}）
                </span>
              )}
            </strong>
          </div>
          <div className="shared-feature-stat-item">
            <span className="shared-feature-stat-label">已确认共享</span>
            <strong className="shared-feature-stat-value is-confirmed">
              {ratio.confirmedCount}
              <span className="shared-feature-stat-pct">（{ratio.confirmedRatio}%）</span>
            </strong>
          </div>
          <div className="shared-feature-stat-item">
            <span className="shared-feature-stat-label">疑似待核验</span>
            <strong className="shared-feature-stat-value">
              {ratio.pendingCount}
              <span className="shared-feature-stat-pct">（{ratio.pendingRatio}%）</span>
            </strong>
          </div>
          <div className="shared-feature-stat-item">
            <span className="shared-feature-stat-label">路由器线索</span>
            <strong className="shared-feature-stat-value">{ratio.routerCount}</strong>
          </div>
          {ratio.exemptCount > 0 && (
            <div className="shared-feature-stat-item">
              <span className="shared-feature-stat-label">白名单豁免</span>
              <strong className="shared-feature-stat-value">{ratio.exemptCount}</strong>
            </div>
          )}
        </div>
        <div className="shared-feature-ratio-bar">
          <div className="shared-feature-ratio-bar-head">
            <Typography.Text type="secondary">
              {ratio.fromSummaryApi ? '可疑及确认占比' : '已确认占本页比例'}
            </Typography.Text>
            <strong className="shared-feature-ratio-pct">
              {ratio.fromSummaryApi ? ratio.suspiciousRatio : ratio.confirmedRatio}%
            </strong>
          </div>
          <Progress
            percent={ratio.fromSummaryApi ? ratio.suspiciousRatio : ratio.confirmedRatio}
            success={
              ratio.fromSummaryApi ? { percent: ratio.confirmedRatio, strokeColor: '#dc2626' } : undefined
            }
            strokeColor={ratio.fromSummaryApi ? '#d97706' : '#dc2626'}
            railColor="#e2e8f0"
            showInfo={false}
            size="small"
          />
        </div>
      </div>

      {dimensions.length > 0 && (
        <div className="shared-feature-tags-row">
          <span className="shared-feature-tags-caption">本页多维特征分布</span>
          <Space wrap size={[6, 6]}>
            {dimensions.slice(0, 10).map((entry) => {
              const dimMeta = FEATURE_DIMENSIONS.find((d) => d.key === entry.dimension)
              return (
                <Tag key={entry.key} className="ps-dimension-summary-tag">
                  {dimMeta && <span className="ps-dimension-prefix">{dimMeta.shortLabel}</span>}
                  <span>{entry.label}</span>
                  <span className="ps-dimension-count">
                    {entry.count} ({entry.sharePercent}%)
                  </span>
                </Tag>
              )
            })}
          </Space>
        </div>
      )}
    </section>
  )
}
