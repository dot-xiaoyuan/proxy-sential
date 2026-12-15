import '../styles/pages/devices.css'
import { Notice as Alert } from '../shared/ui/Notice'
import { detailPath, safeReturnTo } from '../shared/routing/returnTo'
import { DiscoveryEvidence } from '../entities/device/DiscoveryEvidence'
import { deviceRecognitionConfidence } from '../entities/device/deviceConfidence'
import { DeviceBrandSummary, deviceTypeLabel } from '../entities/device/DeviceInventoryCells'
import { DeviceNamePanel, DeviceNameView } from '../entities/device/DeviceNameView'
import { BrandInferenceDetails } from '../entities/device/BrandInferenceView'
import { useState } from 'react'
import {
  AssociationOverview,
  EndpointTracePanel,
  formatAccessLocation,
} from '../entities/device/EndpointTracePanel'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { Button, Descriptions, Progress, Skeleton, Space, Tabs, Tag, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'

import {
  useInventoryDetail,
  useDeviceSignals,
  useEndpointIdentity,
  useSession,
} from '../shared/api/queries'
import type {
  DeviceSignal,
  EndpointDomainEvidence,
  EndpointIdentityProfile,
} from '../shared/api/types'
import { can } from '../shared/auth/permissions'
import {
  AppErrorAlert,
  AppServerPagination,
  AppTable,
  formatDateTime,
} from '../shared/ui'
import { EndpointTrafficPanel } from './EndpointTrafficPanel'

const ecosystemColumns: ColumnsType<EndpointDomainEvidence> = [
  {
    title: '生态',
    dataIndex: 'ecosystem',
    width: 130,
    render: (value: string) => <Tag>{value}</Tag>,
  },
  {
    title: '命中域名',
    dataIndex: 'domain',
    width: 250,
    render: (value: string) => (
      <Typography.Text className="list-cell-nowrap mono" copyable title={value}>
        {value}
      </Typography.Text>
    ),
  },
  {
    title: '事件 / 归属',
    key: 'source',
    width: 210,
    render: (_, row) => (
      <Typography.Text
        className="list-cell-nowrap"
        title={`${row.event_source} / ${row.attribution_method}`}
      >
        {row.event_source} / {attributionText(row.attribution_method)}
      </Typography.Text>
    ),
  },
  {
    title: '规则来源',
    key: 'rule',
    width: 220,
    render: (_, row) => (
      <Typography.Text
        className="list-cell-nowrap mono"
        title={`${row.rule_source} / ${row.rule_version}`}
      >
        {row.rule_source} / {row.rule_version}
      </Typography.Text>
    ),
  },
  { title: '次数', dataIndex: 'count', width: 80 },
  {
    title: '首次 / 最近',
    key: 'seen',
    width: 280,
    render: (_, row) => (
      <Typography.Text className="list-cell-nowrap">
        {formatTime(row.first_seen)} / {formatTime(row.last_seen)}
      </Typography.Text>
    ),
  },
]

function attributionText(value: string) {
  return value === 'explicit_endpoint'
    ? '事件显式终端'
    : value === 'active_auth_session'
      ? '有效认证会话'
      : value === 'identity_history'
        ? '唯一身份历史'
        : value
}

const recognitionLayers: Record<string, string> = {
  model_catalog: '型号精确表',
  fingerbank_dhcp: 'DHCP 精确表',
  device_rule: '字段规则',
  protocol_catalog: '协议目录',
  explicit_standard_field: '直接设备属性',
}
const recognitionStages: Record<string, string> = {
  product_family: '产品族',
  vendor: '厂商线索',
  brand: '品牌',
  device_type: '设备类型',
  model: '型号',
  os_family: '系统线索',
}
const recognitionReasons: Record<string, string> = {
  no_current_signal: '当前没有可用设备信号',
  unattributed: '协议信号无法可靠归属到此终端',
  insufficient_specificity: '现有信号不足以确认更具体的设备信息',
  conflict: '不同来源的设备证据存在冲突',
  processing: '识别处理中',
  stale: '识别结果已过期',
}

const recognitionProtocolLabels: Record<string, string> = {
  dhcp: 'DHCP',
  ssdp: 'SSDP/UPnP',
  upnp: 'SSDP/UPnP',
  http: 'HTTP',
  https: 'HTTPS',
  tls: 'TLS',
  snmp: 'SNMP',
  lldp: 'LLDP',
  cdp: 'CDP',
  mdns: 'mDNS',
  nbns: 'NBNS',
  ieee1905: 'IEEE 1905',
}

function renderOnlineRiskTag(status?: string, reason?: string) {
  switch (status) {
    case 'confirmed':
      return <Tag color="red">{reason || '确认共享'}</Tag>
    case 'router':
      return <Tag color="orange">{reason || '挂接路由器'}</Tag>
    case 'suspected':
      return <Tag color="gold">{reason || '疑似共享'}</Tag>
    case 'exempt':
      return <Tag color="blue">{reason || '白名单豁免'}</Tag>
    default:
      return <Tag color="green">正常</Tag>
  }
}

export function EndpointDetailsPage() {
  const [params, setParams] = useSearchParams()
  const returnTo = params.get('return_to') || ''
  const back = safeReturnTo(returnTo, '/devices')
  const endpointId = useParams().endpointId ?? ''
  const activeTab = params.get('tab') || 'overview'
  const [signalPage, setSignalPage] = useState(1)
  const [signalPageSize, setSignalPageSize] = useState(20)
  const [ecosystemPage, setEcosystemPage] = useState(1)
  const [ecosystemPageSize, setEcosystemPageSize] = useState(20)
  const setActiveTab = (tab: string) =>
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        next.set('tab', tab)
        return next
      },
      { replace: true },
    )
  const detail = useInventoryDetail(endpointId)
  const identity = { ...detail, data: detail.data?.profile }
  const recognitionEvidence = useEndpointIdentity(
    endpointId,
    { limit: 20 },
    activeTab === 'recognition',
  )
  const session = useSession()

  const fallbackProfile = fallbackEndpointProfile(endpointId)
  const profile: EndpointIdentityProfile = identity.data
    ? {
        ...fallbackProfile,
        ...identity.data,
        endpoint: identity.data.endpoint ?? fallbackProfile.endpoint,
        accounts: identity.data.accounts ?? [],
        sessions: identity.data.sessions ?? [],
        ip_history: identity.data.ip_history ?? [],
        access_history: identity.data.access_history ?? [],
      }
    : fallbackProfile
  const canUpdateRegistration = can(session.data, 'endpoints:write')
  const latestIP = profile?.recognition?.current_ip ?? profile?.ip_history?.[0]?.ip ?? ''
  const latestAccess = profile?.recognition?.current_access_id ?? ''
  // 旧终端信号只按 IP 有界匹配。MAC 证据由上方流量观测独立查询。
  const signals = useDeviceSignals(
    {
      window: '24h',
      ip: latestIP,
      include_weak: true,
      limit: 50,
    },
    activeTab === 'signals' && Boolean(latestIP),
  )
  const signalItems = signals.data?.items ?? []
  const signalPageCount = Math.max(1, Math.ceil(signalItems.length / signalPageSize))
  const visibleSignalPage = Math.min(signalPage, signalPageCount)
  const visibleSignals = signalItems.slice(
    (visibleSignalPage - 1) * signalPageSize,
    visibleSignalPage * signalPageSize,
  )
  const ecosystemItems = recognitionEvidence.data?.ecosystem_evidence ?? []
  const ecosystemPageCount = Math.max(1, Math.ceil(ecosystemItems.length / ecosystemPageSize))
  const visibleEcosystemPage = Math.min(ecosystemPage, ecosystemPageCount)
  const visibleEcosystem = ecosystemItems.slice(
    (visibleEcosystemPage - 1) * ecosystemPageSize,
    visibleEcosystemPage * ecosystemPageSize,
  )
  const recognition = recognitionEvidence.data?.recognition ?? profile.recognition
  const recognitionConfidence = deviceRecognitionConfidence(recognition)
  const recognitionPercent =
    recognitionConfidence !== undefined
      ? Math.round(recognitionConfidence <= 1 ? recognitionConfidence * 100 : recognitionConfidence)
      : undefined
  const boundAccount =
    recognition?.current_account ||
    profile.recognition?.current_account ||
    profile.accounts?.[0] ||
    profile.endpoint.owner_account ||
    ''
  const knownRecognition = (value?: string) =>
    Boolean(value && !/^(unknown|未知|未识别)$/i.test(value.trim()))
  const recognitionType = knownRecognition(recognition?.device_type)
    ? recognition!.device_type!
    : ''
  const tentativeBrand =
    knownRecognition(recognition?.brand) && (recognition?.brand_confidence ?? 0) < 0.8
      ? recognition!.brand!
      : ''
  const tentativeModel =
    knownRecognition(recognition?.model) && (recognition?.model_confidence ?? 0) < 0.8
      ? recognition!.model!
      : ''
  const hasRecognition = Boolean(
    recognitionType ||
    knownRecognition(recognition?.brand) ||
    knownRecognition(recognition?.model) ||
    knownRecognition(recognition?.os_family) ||
    recognition?.brand_inference?.brand ||
    recognition?.brand_reference?.brand ||
    recognition?.discovery?.capabilities?.length ||
    recognition?.recognition_conflict,
  )
  const associationCounts = detail.data?.state?.complete
    ? detail.data.association_counts
    : undefined
  const onlineStatus = detail.data?.online_status
  const currentDetailReturnTo = `/devices/${encodeURIComponent(endpointId)}?${params.toString()}`

  if (identity.isLoading) {
    return <Skeleton active />
  }
  if (identity.isError && !identity.data)
    return (
      <main className="page">
        <AppErrorAlert title="终端摘要读取失败" message={identity.error.message} />
        <Button onClick={() => void identity.refetch()}>重试</Button>
        <Link to={back}>返回终端列表</Link>
      </main>
    )

  return (
    <main className="page endpoint-details-page">
      <div className="page-header">
        <div>
          <Typography.Title className="page-title mono" level={3}>
            {[profile.device_names_disabled ? '' : profile.device_name?.value, latestIP]
              .filter(Boolean)
              .join(' · ') ||
              profile.endpoint.primary_mac ||
              '终端详情'}
          </Typography.Title>
          <Typography.Text type="secondary">
            账号历史、IP 历史、接入位置和终端信号。
          </Typography.Text>
        </div>
        <Space wrap>
          <Link to={back}>返回认证在线 IP</Link>
          {profile.recognition?.current_account_conflict && (
            <Tag color="orange">最新关联账号冲突</Tag>
          )}
        </Space>
      </div>

      {activeTab !== 'identity' && (
        <section className="surface endpoint-summary" aria-label="终端关联摘要">
          <div className="endpoint-summary-item">
            <span>关联账号</span>
            <strong>{associationCounts?.account ?? (detail.data?.state?.complete ? 0 : '')}</strong>
          </div>
          <div className="endpoint-summary-item">
            <span>历史 IP</span>
            <strong>{associationCounts?.ip ?? (detail.data?.state?.complete ? 0 : '')}</strong>
          </div>
          <div className="endpoint-summary-item">
            <span>接入位置</span>
            <strong>{associationCounts?.access ?? (detail.data?.state?.complete ? 0 : '')}</strong>
          </div>
          <div className="endpoint-summary-item">
            <span>认证绑定</span>
            <strong>{boundAccount ? `已绑定 · ${boundAccount}` : '未绑定'}</strong>
          </div>
        </section>
      )}

      <section className="surface details-tab-shell">
        <Tabs
          activeKey={activeTab}
          onChange={setActiveTab}
          items={[
            { key: 'overview', label: '概览' },
            { key: 'recognition', label: '终端识别' },
            { key: 'signals', label: '技术信号' },
            { key: 'identity', label: '身份溯源' },
          ]}
        />
      </section>

      {activeTab === 'overview' && (
        <>
          {identity.isError && (
            <Alert
              className="endpoint-detail-alert"
              showIcon
              title="终端身份历史暂不可用，当前展示最小 endpoint 视图"
              type="warning"
            />
          )}
          <section className="endpoint-overview-grid">
            <section className="surface endpoint-overview-card">
              <div className="endpoint-overview-card-head">
                <Typography.Title level={4}>终端识别</Typography.Title>
                <Button type="link" onClick={() => setActiveTab('recognition')}>
                  查看识别依据
                </Button>
              </div>
              {!profile.device_names_disabled && profile.device_name?.value && (
                <div className="endpoint-recognition-name">
                  <span>设备名称</span>
                  <DeviceNameView name={profile.device_name} />
                </div>
              )}
              {recognition && <DeviceBrandSummary device={recognition} />}
              {recognition && hasRecognition && (
                <Descriptions column={1} size="small" className="endpoint-recognition-facts">
                  {recognitionType && (
                    <Descriptions.Item label="类型">
                      {deviceTypeLabel(recognitionType)}
                      {(recognition.device_type_confidence ?? 0) < 0.8 && (
                        <Tag className="device-inference-tag">类型线索</Tag>
                      )}
                    </Descriptions.Item>
                  )}
                  {tentativeBrand && (
                    <Descriptions.Item label="品牌">
                      {tentativeBrand}
                      <Tag className="device-inference-tag">品牌线索</Tag>
                    </Descriptions.Item>
                  )}
                  {tentativeModel && (
                    <Descriptions.Item label="型号">
                      {tentativeModel}
                      <Tag className="device-inference-tag">型号线索</Tag>
                    </Descriptions.Item>
                  )}
                  {recognitionPercent !== undefined && recognitionPercent > 0 && (
                    <Descriptions.Item label="设备识别度">
                      {recognitionPercent}%
                    </Descriptions.Item>
                  )}
                  {recognition.vendor && (
                    <Descriptions.Item label="注册厂商">{recognition.vendor}</Descriptions.Item>
                  )}
                  {recognition.ecosystem_hint && (
                    <Descriptions.Item label="生态线索">{recognition.ecosystem_hint}</Descriptions.Item>
                  )}
                  {recognition.recognition_source && (
                    <Descriptions.Item label="识别来源">
                      {recognitionSourceText(recognition.recognition_source)}
                    </Descriptions.Item>
                  )}
                  {recognition.fingerprint_version && (
                    <Descriptions.Item label="规则版本">
                      {recognition.fingerprint_version}
                    </Descriptions.Item>
                  )}
                </Descriptions>
              )}
              {!hasRecognition && (
                <Typography.Text type="secondary">
                  尚无足够识别结果，可查看识别依据或技术信号。
                </Typography.Text>
              )}
            </section>
            <section className="surface endpoint-overview-card">
              <div className="endpoint-overview-card-head">
                <Typography.Title level={4}>观测摘要</Typography.Title>
              </div>
              <Descriptions column={1} size="small">
                {profile.endpoint.primary_mac && (
                  <Descriptions.Item label="MAC">{profile.endpoint.primary_mac}</Descriptions.Item>
                )}
                {(profile.recognition?.current_account ||
                  profile.recognition?.current_account_conflict) && (
                  <Descriptions.Item label="最新观测账号">
                    {profile.recognition?.current_account || ''}
                    {profile.recognition?.current_account_conflict && (
                      <>
                        <Tag color="orange">同时间多账号冲突</Tag>
                        {(profile.recognition.current_account_candidates ?? []).join(' / ')}
                      </>
                    )}
                  </Descriptions.Item>
                )}
                {latestIP && (
                  <Descriptions.Item label="最近观测 IP">
                    <Link
                      className="mono"
                      to={detailPath(
                        `/ips/${encodeURIComponent(latestIP)}`,
                        `/devices/${encodeURIComponent(endpointId)}?${params.toString()}`,
                      )}
                    >
                      {latestIP}
                    </Link>
                  </Descriptions.Item>
                )}
                {latestAccess && (
                  <Descriptions.Item label="最近观测接入">
                    <span title={latestAccess}>{formatAccessLocation(latestAccess)}</span>
                  </Descriptions.Item>
                )}
                {formatTime(profile.first_seen) && (
                  <Descriptions.Item label="首次发现">
                    {formatTime(profile.first_seen)}
                  </Descriptions.Item>
                )}
                {formatTime(profile.last_seen) && (
                  <Descriptions.Item label="最近观测">
                    {formatTime(profile.last_seen)}
                  </Descriptions.Item>
                )}
              </Descriptions>
            </section>
            <section className="surface endpoint-overview-card">
              <div className="endpoint-overview-card-head">
                <Typography.Title level={4}>共享与在线状态</Typography.Title>
                <Tag color={onlineStatus?.online ? 'green' : 'default'}>
                  {onlineStatus?.online ? '当前认证在线' : '当前未在线'}
                </Tag>
              </div>
              {onlineStatus?.online ? (
                <Descriptions column={1} size="small">
                  <Descriptions.Item label="共享监控">
                    {renderOnlineRiskTag(onlineStatus.risk_status, onlineStatus.risk_reason)}
                  </Descriptions.Item>
                  {onlineStatus.account_id && (
                    <Descriptions.Item label="在线账号">
                      <Link
                        className="mono"
                        to={detailPath(
                          `/accounts/${encodeURIComponent(onlineStatus.account_id)}`,
                          currentDetailReturnTo,
                        )}
                      >
                        {onlineStatus.account_id}
                      </Link>
                    </Descriptions.Item>
                  )}
                  {!!onlineStatus.ips?.length && (
                    <Descriptions.Item label="在线 IP">
                      <div className="endpoint-online-status-ips">
                        {onlineStatus.ips.map((ipAddr) => (
                          <Link
                            key={ipAddr}
                            className="mono"
                            to={detailPath(`/ips/${encodeURIComponent(ipAddr)}`, currentDetailReturnTo)}
                          >
                            {ipAddr}
                          </Link>
                        ))}
                      </div>
                    </Descriptions.Item>
                  )}
                  {(onlineStatus.vlan || onlineStatus.nas_ip) && (
                    <Descriptions.Item label="当前接入">
                      <span className="mono">
                        {[
                          onlineStatus.vlan ? `VLAN ${onlineStatus.vlan}` : '',
                          onlineStatus.nas_ip,
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      </span>
                    </Descriptions.Item>
                  )}
                  {formatTime(onlineStatus.started_at) && (
                    <Descriptions.Item label="认证上线">
                      {formatTime(onlineStatus.started_at)}
                    </Descriptions.Item>
                  )}
                  {formatTime(onlineStatus.last_finding_at) && (
                    <Descriptions.Item label="最近共享命中">
                      {formatTime(onlineStatus.last_finding_at)}
                    </Descriptions.Item>
                  )}
                </Descriptions>
              ) : (
                <div className="endpoint-online-offline-body">
                  <Typography.Text type="secondary">
                    该终端当前未在认证在线列表中，下方保留历史档案与关联记录。
                  </Typography.Text>
                  {latestIP && (
                    <div>
                      <Link
                        to={detailPath(`/ips/${encodeURIComponent(latestIP)}`, currentDetailReturnTo)}
                      >
                        查看最近 IP 详情（{latestIP}）
                      </Link>
                    </div>
                  )}
                </div>
              )}
            </section>
          </section>
          <AssociationOverview detail={detail.data} />
        </>
      )}

      {activeTab === 'recognition' && (
        <>
          <section className="surface">
            <Typography.Title level={4}>终端识别</Typography.Title>
            <Descriptions
              column={{ xs: 1, md: 2 }}
              size="small"
              className="endpoint-recognition-descriptions"
            >
              <Descriptions.Item label="识别摘要">
                {recognition && <DeviceBrandSummary device={recognition} />}
              </Descriptions.Item>
              {recognition?.vendor && (
                <Descriptions.Item
                  label={
                    recognition.product_candidates?.some(
                      (candidate) => candidate.source === 'snmp_sysoid',
                    ) &&
                    !recognition.product_candidates.some(
                      (candidate) => candidate.source === 'ieee_oui',
                    )
                      ? 'SNMP 企业号厂商'
                      : 'MAC 注册厂商'
                  }
                >
                  {recognition.vendor}
                </Descriptions.Item>
              )}
              {recognition?.brand_reference && (
                <Descriptions.Item label="MAC 品牌参考">
                  {recognition.brand_reference.explanation}
                </Descriptions.Item>
              )}
              <Descriptions.Item label="随机 MAC">
                {recognition?.randomized_mac ? '是（随机隐私地址）' : '否'}
              </Descriptions.Item>
              <Descriptions.Item label="识别状态">
                {recognition?.recognition_conflict ? (
                  <Tag color="orange">
                    存在冲突
                    {recognition.conflict_dimensions?.length
                      ? `（${recognition.conflict_dimensions
                          .map((field) => recognitionStages[field] ?? field)
                          .join('、')}）`
                      : ''}
                  </Tag>
                ) : (
                  <Tag color="green">
                    {recognition?.recognition_diagnostics?.reason
                      ? (recognitionReasons[recognition.recognition_diagnostics.reason] ?? '正常')
                      : '正常'}
                  </Tag>
                )}
              </Descriptions.Item>
              {(recognition?.ecosystem_hint || recognition?.ecosystem_conflict) && (
                <Descriptions.Item label="生态线索">
                  {recognition.ecosystem_conflict ? '存在冲突' : recognition.ecosystem_hint}
                  {recognition.ecosystem_hint &&
                    `（${confidenceText(recognition.ecosystem_confidence)}）`}
                </Descriptions.Item>
              )}
              {recognition?.recognition_diagnostics?.stage &&
                recognition.recognition_diagnostics.stage !== 'none' && (
                  <Descriptions.Item label="识别层级">
                    {recognitionStages[recognition.recognition_diagnostics.stage] ??
                      recognition.recognition_diagnostics.stage}
                  </Descriptions.Item>
                )}
              {!!recognition?.recognition_diagnostics?.protocols?.length && (
                <Descriptions.Item label="可用协议">
                  {recognition.recognition_diagnostics.protocols
                    .map(
                      (proto) =>
                        recognitionProtocolLabels[proto.toLowerCase()] ?? proto.toUpperCase(),
                    )
                    .join('、')}
                </Descriptions.Item>
              )}
              {recognition?.product_family &&
                !recognition.conflict_dimensions?.includes('product_family') && (
                  <Descriptions.Item label="产品族">{recognition.product_family}</Descriptions.Item>
                )}
            </Descriptions>
            {!!recognition?.dimension_evidence?.length && (
              <div className="recognition-dimensions-section">
                <Typography.Text type="secondary" className="recognition-dimensions-label">
                  分维度识别依据
                </Typography.Text>
                <div className="recognition-dimension-cards">
                  {recognition.dimension_evidence.map((entry, index) => {
                    const val =
                      entry.dimension === 'device_type'
                        ? deviceTypeLabel(entry.value)
                        : entry.value
                    return (
                      <div className="recognition-dimension-card" key={index}>
                        <strong>
                          {recognitionStages[entry.dimension] ?? entry.dimension}：{val}
                        </strong>
                        <span className="recognition-dimension-meta">
                          {recognitionLayers[entry.layer] ?? entry.layer} ·{' '}
                          {confidenceText(entry.confidence)}
                        </span>
                      </div>
                    )
                  })}
                </div>
              </div>
            )}
            <details className="shared-trace-tech-details">
              <summary>技术明细（供开发/排障展开）</summary>
              <div className="endpoint-tech-details-body">
                <p className="shared-access-muted">
                  终端 ID：<span className="mono">{profile.endpoint_id}</span>
                  {recognition?.fingerprint_version
                    ? ` · 特征库版本：${recognition.fingerprint_version}`
                    : ''}
                  {recognition?.recognition_diagnostics
                    ? ` · 分层处理：有效信号 ${recognition.recognition_diagnostics.accepted_signals} 条 / 候选规则 ${recognition.recognition_diagnostics.candidate_rules} 条`
                    : ''}
                  {recognition?.evidence_refs?.length
                    ? ` · 关联信号事件 ${recognition.evidence_refs.length} 条`
                    : ''}
                </p>
                {!!recognition?.recognition_evidence?.length && (
                  <div className="endpoint-tech-block">
                    <Typography.Text strong>原始识别证据</Typography.Text>
                    <ul className="endpoint-tech-evidence-list">
                      {recognition.recognition_evidence.map((ev, idx) => (
                        <li key={idx} className="mono">
                          {ev}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {!!recognition?.product_candidates?.length && (
                  <div className="endpoint-tech-block">
                    <Typography.Text strong>产品候选</Typography.Text>
                    <div className="recognition-evidence-grid">
                      {recognition.product_candidates.map((candidate, index) => (
                        <div className="fingerprint-ident" key={index}>
                          {[
                            candidate.family,
                            candidate.brand,
                            candidate.model,
                            candidate.vendor,
                            candidate.device_type ? deviceTypeLabel(candidate.device_type) : '',
                          ]
                            .filter(Boolean)
                            .join(' · ')}
                          <Typography.Text type="secondary">
                            {' '}
                            · {recognitionLayers[candidate.source] ?? candidate.source}
                          </Typography.Text>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {!!recognition?.source_matches?.length && (
                  <div className="endpoint-tech-block">
                    <Typography.Text strong>多来源指纹依据</Typography.Text>
                    <div className="endpoint-scroll-list">
                      {recognition.source_matches.map((m) => (
                        <details
                          key={`${m.source_id}:${m.rule_id}`}
                          className="fingerprint-evidence"
                        >
                          <summary>
                            {m.name} · {m.source_id}
                            {m.strength === 'auxiliary' ? ' · 辅助线索' : ''}
                          </summary>
                          <Descriptions
                            column={1}
                            size="small"
                            items={[
                              {
                                key: 'rule',
                                label: '规则',
                                children: <span className="fingerprint-ident">{m.rule_id}</span>,
                              },
                              {
                                key: 'version',
                                label: '版本',
                                children: <span className="fingerprint-ident">{m.version}</span>,
                              },
                              { key: 'fields', label: '依据字段', children: m.fields.join('、') },
                              {
                                key: 'observed',
                                label: '匹配内容节选',
                                children: Object.entries(m.observed ?? {}).map(([field, value]) => (
                                  <div key={field} className="fingerprint-ident">
                                    {field}：{value}
                                  </div>
                                )),
                              },
                              {
                                key: 'side',
                                label: '归属',
                                children:
                                  m.direction === 'server'
                                    ? '服务端'
                                    : m.direction === 'client'
                                      ? '客户端'
                                      : '终端',
                              },
                            ]}
                          />
                        </details>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </details>
          </section>
          {(() => {
            const brandInf = profile.brand_inference ?? recognition?.brand_inference
            const shouldShowBrandInference =
              Boolean(brandInf) &&
              (brandInf?.status !== 'insufficient' || !knownRecognition(recognition?.brand))
            return shouldShowBrandInference ? <BrandInferenceDetails value={brandInf} /> : null
          })()}
          {profile.discovery && <DiscoveryEvidence endpointId={endpointId} />}
          {!profile.device_names_disabled && (
            <DeviceNamePanel
              key={endpointId}
              endpointId={endpointId}
              name={profile.device_name}
              canEdit={canUpdateRegistration}
            />
          )}
          {(ecosystemItems.length > 0 ||
            Boolean(recognition?.ecosystem_hint) ||
            Boolean(recognition?.ecosystem_conflict)) && (
            <section className="surface">
              <div className="surface-title-row">
                <Typography.Title className="surface-title" level={4}>
                  生态线索证据
                </Typography.Title>
                <Typography.Text className="surface-subtitle" type="secondary">
                  仅展示已记录的生态特征命中，不作为单独定性依据
                </Typography.Text>
              </div>
              <div className="endpoint-tab-table-wrap">
                <AppTable<EndpointDomainEvidence>
                  className="compact-list-table"
                  columns={ecosystemColumns}
                  dataSource={visibleEcosystem}
                  locale={{ emptyText: '暂无可归属的生态线索' }}
                  pagination={false}
                  rowKey={(row) => `${row.rule_version}:${row.domain}:${row.event_source}`}
                  scroll={{ x: 1100 }}
                />
              </div>
              {ecosystemItems.length > 0 && (
                <AppServerPagination
                  page={visibleEcosystemPage}
                  pageSize={ecosystemPageSize}
                  total={ecosystemItems.length}
                  onChange={(nextPage, nextSize) => {
                    setEcosystemPageSize(nextSize)
                    setEcosystemPage(nextPage)
                  }}
                  totalText={`共 ${ecosystemItems.length} 条`}
                />
              )}
            </section>
          )}
        </>
      )}

      {activeTab === 'identity' && <EndpointTracePanel endpointId={endpointId} />}

      {activeTab === 'signals' && (
        <>
          {can(session.data, 'events:read') && (
            <EndpointTrafficPanel
              recentIP={latestIP}
              primaryMac={profile.endpoint.primary_mac}
              identityLastSeen={profile.last_seen}
            />
          )}
          {latestIP && (
            <section className="surface">
              <div className="surface-title-row">
                <Typography.Title className="surface-title" level={4}>
                  终端信号
                </Typography.Title>
                <Typography.Text className="surface-subtitle" type="secondary">
                  按最近观测 IP 查询近 24 小时的 DHCP、TLS/HTTP 握手、指纹等线索
                </Typography.Text>
              </div>
              {signals.isError ? (
                <Alert showIcon title="终端信号读取失败" type="warning" />
              ) : (
                <>
                  <div className="endpoint-tab-table-wrap">
                    <AppTable<DeviceSignal>
                      columns={signalColumns}
                      dataSource={visibleSignals}
                      loading={signals.isFetching}
                      locale={{
                        emptyText: '近 24 小时暂无该 IP 的终端信号，可在身份溯源中查看历史关联',
                      }}
                      pagination={false}
                      rowKey="signal_id"
                      scroll={{ x: 920 }}
                    />
                  </div>
                  {signalItems.length > 0 && (
                    <AppServerPagination
                      page={visibleSignalPage}
                      pageSize={signalPageSize}
                      total={signalItems.length}
                      onChange={(nextPage, nextSize) => {
                        setSignalPageSize(nextSize)
                        setSignalPage(nextPage)
                      }}
                      totalText={`共 ${signalItems.length} 条`}
                    />
                  )}
                </>
              )}
            </section>
          )}
        </>
      )}
    </main>
  )
}

const signalColumns: ColumnsType<DeviceSignal> = [
  { title: '来源', dataIndex: 'source', width: 130 },
  { title: '类型', dataIndex: 'kind', width: 150 },
  {
    title: '值',
    dataIndex: 'value',
    minWidth: 260,
    render: (value: string) => <Typography.Text className="wrap-text">{value}</Typography.Text>,
  },
  {
    title: '强度',
    dataIndex: 'strength',
    width: 100,
    render: (value: string) => <Tag color={signalStrengthColor(value)}>{value}</Tag>,
  },
  {
    title: '信号权重',
    dataIndex: 'confidence',
    width: 130,
    render: (value: number) => <Progress percent={Math.round(value * 100)} size="small" />,
  },
  { title: '最近出现', dataIndex: 'last_seen', width: 180, render: formatTime },
]

function recognitionSourceText(value: string) {
  return (
    (
      {
        dhcp_hostname_hint: 'DHCP 主机名线索',
        passive_discovery: '被动发现',
        ieee_oui: 'MAC 厂商库',
        fingerprint: '指纹库',
        fixture: '测试数据',
      } as Record<string, string>
    )[value] ?? value
  )
}

function confidenceText(value?: number) {
  return `${Math.round((value ?? 0) * 100)}%`
}

function signalStrengthColor(value: string) {
  switch (value) {
    case 'strong':
      return 'green'
    case 'medium':
      return 'blue'
    default:
      return 'default'
  }
}

function formatTime(value?: string) {
  return formatDateTime(value)
}

function fallbackEndpointProfile(endpointId: string): EndpointIdentityProfile {
  const now = new Date().toISOString()
  return {
    endpoint_id: endpointId,
    summary: `终端 ${endpointId} 暂无完整身份历史`,
    endpoint: {
      endpoint_id: endpointId,
      entity_role: 'endpoint',
      first_seen: now,
      last_seen: now,
      identity_confidence: 0,
      attributes: {},
      registration_status: 'unregistered',
      ownership_class: 'unknown',
      merge_status: 'active',
    },
    accounts: [],
    sessions: [],
    ip_history: [],
    access_history: [],
    first_seen: now,
    last_seen: now,
  }
}
