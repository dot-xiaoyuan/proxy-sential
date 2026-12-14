import { ProxyProtocolView } from './ProxyProtocolView'
import { Tag, Typography } from 'antd'

import type { Evidence } from '../../shared/api/types'
import { formatDateTime } from '../../shared/ui'
import { severityText } from '../../shared/ui/status'

const maxVisibleEvidence = 6
const maxSamplesPerEvidence = 3

const evidenceTypeLabels: Record<string, string> = {
  router_shared_access: '认证路由器共享确认',
  shared_access_observation: '共享上网行为观测',
  router_protocol_fact: '路由器协议证据',
}

const evidenceWindowLabels: Record<string, string> = {
  current: '实时在线',
  '24h': '近 24 小时',
  active: '有效期内',
}

export function EvidenceList({ evidence }: { evidence: Evidence[] }) {
  if (evidence.length === 0) {
    return <Typography.Text type="secondary">暂无有效风险证据。</Typography.Text>
  }

  const visibleEvidence = evidence.slice(0, maxVisibleEvidence)
  const hiddenCount = evidence.length - visibleEvidence.length

  return (
    <div className="evidence-compact-list">
      {visibleEvidence.map((item) => (
        <article className="evidence-compact-card" key={item.evidence_id}>
          {item.proxy_protocol ? (
            <ProxyProtocolView evidence={item.proxy_protocol} />
          ) : (
            <div className="evidence-compact-main">
              <div className="evidence-item__head">
                <Typography.Text className="evidence-type-title">
                  {evidenceTypeLabels[item.type] ?? item.type}
                </Typography.Text>
                <Tag className="compact-tag" color={severityColor(item.severity)}>
                  {severityText(item.severity)}
                </Tag>
                <Typography.Text className="evidence-meta-text">
                  {item.score} 分 · 信号可信度 {Math.round(item.confidence * 100)}% ·{' '}
                  {evidenceWindowLabels[item.window] ?? item.window}
                  {item.created_at ? ` · ${formatDateTime(item.created_at)}` : ''}
                </Typography.Text>
              </div>
              <Typography.Text className="evidence-reason-text wrap-text">
                {item.reason}
              </Typography.Text>
            </div>
          )}
          <div className="sample-list evidence-sample-preview">
            {item.samples.slice(0, maxSamplesPerEvidence).map((sample) => (
              <code className="sample-token" key={sample}>
                {sample}
              </code>
            ))}
            {item.samples.length > maxSamplesPerEvidence && (
              <code className="sample-token">+{item.samples.length - maxSamplesPerEvidence}</code>
            )}
          </div>
        </article>
      ))}
      {hiddenCount > 0 && (
        <Typography.Text className="compact-muted-row" type="secondary">
          已收起 {hiddenCount} 条较早的证据，完整审计可在事件检索中按 IP 或账号下钻。
        </Typography.Text>
      )}
    </div>
  )
}

function severityColor(severity: string) {
  if (severity === 'high') return 'red'
  if (severity === 'medium') return 'orange'
  return 'blue'
}
