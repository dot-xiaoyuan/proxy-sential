import '../styles/pages/devices.css'
import '../styles/pages/shared-access.css'
import { Notice as Alert } from '../shared/ui/Notice'
import { safeReturnTo } from '../shared/routing/returnTo'
import { useUrlState } from '../shared/ui/useUrlState'
import { IpTrafficObservations } from '../widgets/IpTrafficObservations'

import { Link, useLocation, useParams, useSearchParams } from 'react-router-dom'
import { Descriptions, Progress, Skeleton, Space, Statistic, Tabs, Tag, Typography } from 'antd'

import { deviceTypeLabel } from '../entities/device/DeviceInventoryCells'
import { EvidenceList } from '../entities/evidence/EvidenceList'
import { RiskLevelTag } from '../entities/risk/RiskLevelTag'
import { RiskScore } from '../entities/risk/RiskScore'
import { ReviewStatusTag } from '../entities/risk/ReviewStatusTag'
import { LabelPanel } from '../features/labels/LabelPanel'
import {
  useIpDevices,
  useIpEvidence,
  useIpEvents,
  useIpRisk,
  useSession,
} from '../shared/api/queries'
import type {
  DeviceConflict,
  DeviceSignal,
  IpDeviceInventory,
  NegativeEvidence,
  DeviceQuery,
  NormalizedEventSummary,
  ObservedDevice,
} from '../shared/api/types'
import { can } from '../shared/auth/permissions'
import { displayField, statusText } from '../shared/ui/status'
import { AppErrorAlert, AppFactBar, formatDateTime } from '../shared/ui'

export function IpDetailsPage() {
  const ip = useParams().ip ?? ''
  const location = useLocation()
  const [params] = useSearchParams()
  const [activeTab, setActiveTab] = useUrlState('tab', 'devices', ['devices', 'evidence'])
  const session = useSession()
  const risk = useIpRisk(ip)
  const evidence = useIpEvidence(
    ip,
    { limit: 20 },
    activeTab === 'evidence' && can(session.data, 'evidence:read'),
  )
  const devices = useIpDevices(
    ip,
    {
      window: (params.get('window') || '24h') as DeviceQuery['window'],
      sensor_id: params.get('sensor_id') || undefined,
      campus_id: params.get('campus_id') || undefined,
    },
    activeTab === 'devices' && can(session.data, 'identity:read'),
  )
  const events = useIpEvents(ip, 20, activeTab === 'evidence' && can(session.data, 'events:read'))
  const canLabel = can(session.data, 'labels:create')

  if (risk.isLoading) {
    return <Skeleton active />
  }

  if (risk.isError || !risk.data) {
    return <AppErrorAlert title="IP 详情读取失败" />
  }

  const evidenceItems = evidence.data?.evidence ?? []
  const eventItems = events.data?.events ?? []
  const deviceInventory = devices.data
  const hasRiskAssessment = Boolean(risk.data.window) && risk.data.window !== 'none'
  const currentReturnTo = `${location.pathname}${location.search}`

  return (
    <main className="page ip-details-page">
      <div className="page-header">
        <div>
          <Typography.Title className="page-title mono" level={3}>
            {ip}
          </Typography.Title>
          <Typography.Text type="secondary">
            共享风险解释、终端识别、流量观测和路由器与共享证据。
          </Typography.Text>
        </div>
        <Space wrap>
          <Link to={safeReturnTo(params.get('return_to'))}>返回来源列表</Link>
          {hasRiskAssessment && <RiskLevelTag level={risk.data.level} />}
          {hasRiskAssessment && <RiskScore score={risk.data.score} />}
        </Space>
      </div>

      <section className="details-grid">
        <div className="surface">
          <Typography.Title level={4}>共享风险摘要</Typography.Title>
          <Descriptions column={1} size="small">
            {hasRiskAssessment && (
              <>
                <Descriptions.Item label="共享置信度">
                  <Typography.Text strong className="text-light-blue">
                    {Math.round(risk.data.confidence * 100)}%
                  </Typography.Text>
                </Descriptions.Item>
                <Descriptions.Item label="窗口">
                  {risk.data.window === 'current'
                    ? '实时在线'
                    : risk.data.window === '24h'
                      ? '近 24 小时'
                      : risk.data.window}
                </Descriptions.Item>
                <Descriptions.Item label="检测依据">
                  <Space wrap>
                    <Tag>
                      {
                        (
                          {
                            explicit_tunnel: '明确隧道协议',
                            shared_device_divergence: '共享设备分歧',
                            behavioral_only: '仅行为线索',
                          } as Record<string, string>
                        )[risk.data.detection_basis ?? 'behavioral_only']
                      }
                    </Tag>
                    {(risk.data.independent_signal_groups ?? []).map((group) => (
                      <Tag key={group} title={group}>
                        {(
                          {
                            protocol_rule: '协议规则',
                            ttl_path: 'TTL 路径线索',
                            tls_client_stack: 'TLS 客户端线索',
                            tls_stack: 'TLS 客户端线索',
                            ua_os: '软件系统线索',
                            router_identity: '路由器身份证据',
                            ieee1905_association: 'IEEE 1905 组网线索',
                            device_profile_reference: '设备特征线索',
                            identity_mac_reference: 'MAC 身份线索',
                            identity_access_reference: '接入身份线索',
                          } as Record<string, string>
                        )[group] ?? group}
                      </Tag>
                    ))}
                  </Space>
                </Descriptions.Item>
                {(risk.data.raw_score || risk.data.raw_level) && (
                  <Descriptions.Item label="原始风险">
                    <Space wrap>
                      {risk.data.raw_level && <RiskLevelTag level={risk.data.raw_level} />}
                      {typeof risk.data.raw_score === 'number' && (
                        <RiskScore score={risk.data.raw_score} />
                      )}
                    </Space>
                  </Descriptions.Item>
                )}
                <Descriptions.Item label="建议动作">
                  {risk.data.recommended_action && (
                    <Tag>{statusText(risk.data.recommended_action)}</Tag>
                  )}
                </Descriptions.Item>
                <Descriptions.Item label="复核状态">
                  <Space wrap>
                    <ReviewStatusTag
                      reason={risk.data.review_reason}
                      status={risk.data.review_status}
                    />
                    {risk.data.reviewed_by && (
                      <Typography.Text type="secondary">
                        {risk.data.reviewed_by}
                        {risk.data.reviewed_at ? ` / ${formatDateTime(risk.data.reviewed_at)}` : ''}
                      </Typography.Text>
                    )}
                  </Space>
                </Descriptions.Item>
                <Descriptions.Item label="更新时间">
                  {risk.data.updated_at && Number.isFinite(Date.parse(risk.data.updated_at))
                    ? formatDateTime(risk.data.updated_at)
                    : ''}
                </Descriptions.Item>
              </>
            )}
            <Descriptions.Item label="证据解释">
              <Typography.Text className="wrap-text">{risk.data.summary}</Typography.Text>
            </Descriptions.Item>
          </Descriptions>
          {renderNegativeEvidence(risk.data.negative_evidence ?? [])}
        </div>
        <div className="surface">
          <Typography.Title level={4}>人工标注控制台</Typography.Title>
          {!canLabel && (
            <Alert
              showIcon
              className="margin-bottom-md"
              title="当前会话没有 labels:create 权限"
              type="warning"
            />
          )}
          {risk.data.evidence_ids.length === 0 ? (
            <Alert showIcon type="warning" title="当前对象没有可关联证据 ID，暂不能提交复核标注" />
          ) : (
            <LabelPanel
              disabled={!canLabel}
              evidenceIds={risk.data.evidence_ids}
              targetId={risk.data.ip}
            />
          )}
        </div>
      </section>

      <section className="surface details-tab-shell">
        <Tabs
          activeKey={activeTab}
          onChange={setActiveTab}
          items={[
            { key: 'devices', label: '终端识别与流量观察' },
            { key: 'evidence', label: '共享与路由证据' },
          ]}
        />
      </section>

      {activeTab === 'devices' && (
        <section className="surface">
          <Typography.Title level={4}>IP 维度终端识别</Typography.Title>
          {devices.isLoading ? (
            <Skeleton active paragraph={{ rows: 4 }} />
          ) : devices.isError ? (
            <Alert showIcon title="终端识别读取失败" type="warning" />
          ) : deviceInventory ? (
            renderDeviceInventory(deviceInventory, currentReturnTo)
          ) : null}
        </section>
      )}

      {activeTab === 'devices' && can(session.data, 'events:read') && (
        <IpTrafficObservations
          key={ip}
          ip={ip}
          sensorId={params.get('sensor_id') || undefined}
          identityLastSeen={deviceInventory?.last_seen}
        />
      )}

      {activeTab === 'evidence' && (
        <section className="surface">
          <Typography.Title level={4}>共享与路由证据</Typography.Title>
          {evidence.isLoading ? (
            <Skeleton active paragraph={{ rows: 4 }} />
          ) : evidence.isError ? (
            <Alert showIcon title="证据摘要读取失败" type="warning" />
          ) : eventItems.length === 0 ? (
            <EvidenceList evidence={evidenceItems} />
          ) : (
            <Tabs
              className="audit-sample-tabs"
              items={[
                {
                  key: 'evidence',
                  label: `证据摘要 ${evidenceItems.length}`,
                  children: <EvidenceList evidence={evidenceItems} />,
                },
                {
                  key: 'events',
                  label: `流量记录 ${eventItems.length}`,
                  children: events.isLoading ? (
                    <Skeleton active paragraph={{ rows: 4 }} />
                  ) : events.isError ? (
                    <Alert showIcon title="流量记录样本读取失败" type="warning" />
                  ) : (
                    renderEventSamples(eventItems)
                  ),
                },
              ]}
            />
          )}
        </section>
      )}
    </main>
  )
}

function renderNegativeEvidence(items: NegativeEvidence[]) {
  if (items.length === 0) {
    return null
  }
  return (
    <div className="negative-evidence-list">
      <Typography.Text className="negative-evidence-title" strong>
        排除依据命中
      </Typography.Text>
      {items.map((item) => (
        <div className="negative-evidence-item" key={`${item.source}-${item.type}`}>
          <Space wrap>
            <Tag className="table-tag" color="green">
              {negativeEvidenceLabel(item.type)}
            </Tag>
            <Typography.Text className="mono" type="secondary">
              {item.score_delta}
            </Typography.Text>
            {item.level_cap && (
              <Typography.Text type="secondary">上限 {item.level_cap}</Typography.Text>
            )}
          </Space>
          <Typography.Text className="wrap-text" type="secondary">
            {item.reason}
          </Typography.Text>
        </div>
      ))}
    </div>
  )
}

function negativeEvidenceLabel(type: NegativeEvidence['type']) {
  const labels: Record<NegativeEvidence['type'], string> = {
    manual_false_positive: '人工误报',
    manual_benign: '人工良性',
    needs_more_data: '需补数据',
    whitelist: '白名单',
    test_device: '测试终端',
    infrastructure: '基础设施',
    known_application: '已知应用',
  }
  return labels[type] ?? type
}

function renderDeviceInventory(inventory: IpDeviceInventory, returnTo: string) {
  const confidencePercent = Math.round(inventory.confidence * 100)
  const hasStrongIdentitySignal = inventory.signals.some(
    (signal) =>
      signal.strength === 'strong' &&
      (signal.source === 'dhcp' ||
        signal.source === 'auth_session' ||
        signal.source === 'router_protocol'),
  )
  return (
    <Space className="full-width" orientation="vertical" size="middle">
      {inventory.last_seen && (
        <Typography.Text type="secondary">
          设备识别摘要最后观测：{formatDateTime(inventory.last_seen)}
        </Typography.Text>
      )}
      <Alert
        showIcon
        description={inventory.summary}
        title={deviceStatusText(inventory.status)}
        type={
          inventory.status === 'multi_candidate'
            ? 'warning'
            : inventory.status === 'weak_signals_only'
              ? 'info'
              : inventory.status === 'single_candidate'
                ? 'success'
                : 'info'
        }
      />
      <div className="metric-grid">
        {inventory.suspected_device_count > 0 && (
          <div className="surface metric-card">
            <Statistic title="终端候选数" value={inventory.suspected_device_count} />
          </div>
        )}
        {inventory.confidence > 0 && (
          <div className="surface metric-card">
            <Statistic suffix="%" title="设备识别度" value={confidencePercent} />
          </div>
        )}
        <div className="surface metric-card">
          <Statistic title="识别信号" value={inventory.signals.length} />
        </div>
        <div className="surface metric-card">
          <Statistic title="冲突信号" value={inventory.conflicts.length} />
        </div>
      </div>

      {!hasStrongIdentitySignal && (
        <AppFactBar
          label="终端识别信号"
          items={[
            '终端候选主要来自 UA、TLS 或 TCP 栈推断',
            'UA 可伪造，建议等待 Zeek DHCP、mDNS、NBNS 等局域网强信号后再确认',
          ]}
        />
      )}

      {inventory.devices.length === 0 ? (
        <Typography.Text type="secondary">当前 IP 没有足够信号生成终端候选。</Typography.Text>
      ) : (
        <div className="device-card-grid">
          {inventory.devices.map((device) => renderObservedDevice(device, returnTo))}
        </div>
      )}

      {inventory.conflicts.length > 0 && (
        <div>
          <Typography.Title level={5}>冲突信号</Typography.Title>
          <div className="device-conflict-list">
            {inventory.conflicts.map((conflict) => renderDeviceConflict(conflict))}
          </div>
        </div>
      )}
    </Space>
  )
}

function renderObservedDevice(device: ObservedDevice, returnTo: string) {
  const historicalHint = (signal: DeviceSignal) =>
    (signal.source === 'dhcp' || signal.source === 'software') &&
    (((signal.kind === 'os_family' || signal.kind === 'device_hint') &&
      !displayField(device.os_family)) ||
      (signal.kind === 'device_type' && !displayField(device.device_type)))
  const endpointId =
    device.endpoint_id || (device.device_id.startsWith('mac:') ? device.device_id : '')
  const typeText = displayField(device.device_type) ? deviceTypeLabel(device.device_type) : ''
  return (
    <div className="device-card" key={device.device_id}>
      <div className="device-card-header">
        <div className="device-card-title">
          <Typography.Text className="wrap-text" strong>
            {displayField(device.label)}
          </Typography.Text>
          {endpointId && (
            <Link
              to={`/devices/${encodeURIComponent(endpointId)}?return_to=${encodeURIComponent(returnTo)}`}
            >
              查看终端档案
            </Link>
          )}
        </div>
        <Progress
          className="device-confidence"
          percent={Math.round(device.confidence * 100)}
          size="small"
        />
      </div>
      <div className="device-attribute-grid">
        <DeviceAttribute label="品牌" value={device.brand} />
        <DeviceAttribute label="厂商" value={device.vendor} />
        <DeviceAttribute label="系统" value={device.os_family} />
        <DeviceAttribute label="类型" value={typeText} />
        <DeviceAttribute label="型号" value={device.model} />
      </div>
      <Typography.Paragraph className="device-summary" type="secondary">
        {device.summary}
      </Typography.Paragraph>
      <div className="device-signal-stats">
        <Typography.Text type="secondary">原始信号</Typography.Text>
        <Tag color="green">强 {device.strong_signal_count}</Tag>
        <Tag color="blue">中 {device.medium_signal_count}</Tag>
        <Tag color="default">弱 {device.weak_signal_count}</Tag>
      </div>
      {device.signals.some(historicalHint) && (
        <Typography.Paragraph className="device-summary" type="secondary">
          下方系统、类型提示保留为历史参考，当前识别结果没有采用该结论。
        </Typography.Paragraph>
      )}
      <div className="device-signal-list">
        {device.signals.map((signal) => renderDeviceSignal(signal, historicalHint(signal)))}
      </div>
    </div>
  )
}

function DeviceAttribute({ label, value }: { label: string; value: string }) {
  const content = displayField(value)
  if (!content) return null
  return (
    <div className="device-attribute">
      <Typography.Text type="secondary">{label}</Typography.Text>
      <Typography.Text className="wrap-text">{content}</Typography.Text>
    </div>
  )
}

function renderDeviceSignal(signal: DeviceSignal, historicalInference = false) {
  return (
    <span className="device-signal-token" key={signal.signal_id}>
      <Tag color={historicalInference ? undefined : signalStrengthColor(signal.strength)}>
        {historicalInference ? '历史推测' : signalStrengthText(signal.strength)}
      </Tag>
      <Tag>{signalSourceText(signal.source)}</Tag>
      {signal.seen_count ? (
        <Tag title="同类信号的累计观测次数，不代表报文数或设备数">
          累计观测 {signal.seen_count} 次
        </Tag>
      ) : null}
      <Typography.Text
        className="mono wrap-text"
        title={signal.event_ids.join(' / ') || undefined}
        type={historicalInference ? 'secondary' : undefined}
      >
        {signal.kind}: {signal.value}
      </Typography.Text>
      {signal.last_seen && (
        <Typography.Text className="device-signal-last-seen" type="secondary">
          最后观测 {formatDateTime(signal.last_seen)}
        </Typography.Text>
      )}
    </span>
  )
}

function renderDeviceConflict(conflict: DeviceConflict) {
  return (
    <div className="device-conflict-card" key={conflict.conflict_id}>
      <Space wrap>
        <Tag color={signalStrengthColor(conflict.strength)}>
          {signalStrengthText(conflict.strength)}
        </Tag>
        <Tag>{conflict.type}</Tag>
        <Typography.Text type="secondary">
          信号权重 {Math.round(conflict.confidence * 100)}%
        </Typography.Text>
      </Space>
      <Typography.Paragraph
        className="device-summary"
        type={conflict.strength === 'strong' ? undefined : 'secondary'}
      >
        {conflict.summary}
      </Typography.Paragraph>
      <div className="device-signal-list">
        {conflict.samples.map((sample) => (
          <span className="sample-token" key={`${conflict.conflict_id}-${sample}`}>
            <Typography.Text className="mono wrap-text">{sample}</Typography.Text>
          </span>
        ))}
      </div>
    </div>
  )
}

function renderEventSamples(events: NormalizedEventSummary[]) {
  if (events.length === 0) {
    return <Typography.Text type="secondary">暂无流量记录样本。</Typography.Text>
  }
  const visibleEvents = events.slice(0, 6)
  const hiddenCount = events.length - visibleEvents.length
  return (
    <div className="event-compact-list">
      {visibleEvents.map((event) => (
        <article className="event-compact-card" key={event.event_id}>
          <div className="event-compact-head">
            <Tag className="compact-tag" color="blue">
              {event.type}
            </Tag>
            <Typography.Text type="secondary">{formatDateTime(event.timestamp)}</Typography.Text>
            <Typography.Text type="secondary">
              confidence {Math.round(event.confidence * 100)}%
            </Typography.Text>
          </div>
          <div className="event-compact-grid">
            <EventField label="访问对象" value={eventTarget(event)} />
            <EventField label="目的" value={eventDestination(event)} />
            <EventField label="来源" value={eventSource(event)} />
          </div>
          <Link className="evidence-meta-text" to={`/events/${encodeURIComponent(event.event_id)}`}>
            查看原始事件
          </Link>
        </article>
      ))}
      {hiddenCount > 0 && (
        <Typography.Text className="compact-muted-row" type="secondary">
          已收起 {hiddenCount} 条流量记录样本，完整字段请在事件检索中查看。
        </Typography.Text>
      )}
    </div>
  )
}

function EventField({ label, value }: { label: string; value: string }) {
  return (
    <div className="event-compact-field">
      <Typography.Text type="secondary">{label}</Typography.Text>
      <Typography.Text className="mono wrap-text">{value || ''}</Typography.Text>
    </div>
  )
}

function eventTarget(event: NormalizedEventSummary) {
  return (
    firstString(event.payload, ['query', 'host', 'sni', 'url', 'device_hint']) ||
    firstString(event.flow, ['dst_ip'])
  )
}

function eventDestination(event: NormalizedEventSummary) {
  const ip = firstString(event.flow, ['dst_ip'])
  const port = firstString(event.flow, ['dst_port'])
  if (!ip) {
    return ''
  }
  return port ? `${ip}:${port}` : ip
}

function eventSource(event: NormalizedEventSummary) {
  const ip = firstString(event.flow, ['src_ip']) || firstString(event.subject, ['ip'])
  const port = firstString(event.flow, ['src_port'])
  if (!ip) {
    return ''
  }
  return port ? `${ip}:${port}` : ip
}

function firstString(values: Record<string, unknown> | undefined, keys: string[]) {
  if (!values) {
    return ''
  }
  for (const key of keys) {
    const value = values[key]
    if (typeof value === 'string' && value !== '') {
      return value
    }
    if (typeof value === 'number') {
      return String(value)
    }
  }
  return ''
}

function signalStrengthColor(strength: string) {
  if (strength === 'strong') return 'green'
  if (strength === 'medium') return 'blue'
  return 'default'
}

function signalStrengthText(strength: string) {
  if (strength === 'strong') return '强'
  if (strength === 'medium') return '中'
  return '弱'
}

function signalSourceText(source: string) {
  if (source === 'dhcp' || source === 'device') return 'DHCP'
  if (source === 'auth_session') return '认证会话'
  if (source === 'router_protocol') return '路由协议'
  if (source === 'endpoint_profile') return '终端画像'
  if (source === 'http_ua') return 'UA'
  if (source === 'tls_fingerprint') return 'TLS'
  if (source === 'tcp_stack') return 'TCP'
  return source.toUpperCase()
}

function deviceStatusText(status: string) {
  switch (status) {
    case 'non_endpoint_or_weak':
      return '仅有协议或基础设施线索'
    case 'multi_candidate':
      return '发现多个终端候选'
    case 'single_candidate':
      return '单终端候选'
    case 'weak_signals_only':
      return '仅有弱信号'
    default:
      return '终端信号不足'
  }
}
