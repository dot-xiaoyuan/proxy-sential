import { useMemo } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { Descriptions, Space, Tag } from 'antd'
import type { RouterAssessment } from '../../shared/api/types'
import { detailPath } from '../../shared/routing/returnTo'
import { isRouterConfirmationBasis } from '../../shared/sharedAccessBasis'
import {
  AppDetailDrawer,
  ConfidenceBadge,
  DeviceTypeChips,
  formatDateTime,
} from '../../shared/ui'
import { summarizeDeviceTypes } from '../../entities/device/deviceTypeLabels'
import { routerDeviceRecognitionPercent } from '../../entities/device/deviceConfidence'
import { routerLibraryLabels } from '../../entities/device/libraryLabels'
import {
  routerConflictLabels,
  routerRoleLabels,
  routerSourceLabels,
  routerStatusLabels,
} from '../../pages/routerLabels'
import { routerVerdictExplanation } from '../../pages/routerVerdictExplanation'
import {
  LatestPolicyActionCell,
  SharedTimelineList,
  useSharedTraceData,
  type SharedTimelineEvent,
} from './SharedTraceDrawer'

type RouterEnforcementSectionProps = {
  item: RouterAssessment
  open?: boolean
}

// 在路由器详情页与路由器抽屉之间共享：下挂终端明细 + 路由器至策略动作完整时间线。
export function RouterEnforcementSection({ item, open = true }: RouterEnforcementSectionProps) {
  const sharedSummary = item.shared_summary
  const observationId = sharedSummary?.observation_id || ''

  const routerExtraEvents = useMemo<SharedTimelineEvent[]>(() => {
    const events: SharedTimelineEvent[] = []
    if (item.first_seen) {
      events.push({
        key: `router-first-${item.assessment_id}`,
        time: item.first_seen,
        color: item.status === 'confirmed' ? 'red' : 'blue',
        stage: '设备发现',
        title: `首次捕获${routerRoleLabels[item.role] || '网络设备'}特征（${item.confidence}%）`,
        description:
          item.sources.length > 0
            ? `依据来源：${item.sources.map((s) => routerSourceLabels[s] || s).join('、')}`
            : routerVerdictExplanation(item),
      })
    }
    const authAccounts = Array.from(
      new Set((item.auth_bindings ?? []).map((b) => b.account_id).filter(Boolean)),
    )
    if (authAccounts.length > 0) {
      events.push({
        key: `router-auth-${item.assessment_id}`,
        time: item.auth_bindings?.[0]?.started_at || item.first_seen || item.last_seen,
        color: 'orange',
        stage: '账号归属',
        title: `精确匹配认证账号：${authAccounts.join('、')}`,
        description: '仅基于物理地址或终端标识精确匹配，未按 IP 模糊归属',
      })
    }
    return events
  }, [item])

  const trace = useSharedTraceData({
    open,
    observationId,
    extraEvents: routerExtraEvents,
  })

  const fallbackDevices = useMemo(
    () =>
      (sharedSummary?.known_devices ?? []).map((d, index) => ({
        identity_id: `${item.assessment_id}-dev-${index}`,
        device_type: d.device_type,
        brand: d.brand,
        model: d.model,
        os_family: d.os_family,
        first_seen: d.first_seen,
        last_seen: d.last_seen,
      })),
    [item.assessment_id, sharedSummary?.known_devices],
  )
  const effectiveDevices = trace.knownDevices.length > 0 ? trace.knownDevices : fallbackDevices
  const hasRouterAuth =
    isRouterConfirmationBasis(sharedSummary?.confirmation_basis) ||
    trace.hasRouterAuth ||
    (item.status === 'confirmed' && (item.auth_bindings?.length ?? 0) > 0)

  return (
    <>
      <section className="app-detail-section">
        <h3 className="app-detail-section-title">
          下挂已识别设备类型{effectiveDevices.length > 0 ? `（${effectiveDevices.length} 台）` : ''}
        </h3>
        {effectiveDevices.length > 0 || sharedSummary?.device_type_counts ? (
          <Space orientation="vertical" size={10} className="router-detail-devices-stack">
            <DeviceTypeChips
              mode="summary"
              devices={effectiveDevices}
              counts={sharedSummary?.device_type_counts}
              totalCount={Math.max(
                effectiveDevices.length,
                sharedSummary?.known_device_count ?? 0,
                sharedSummary?.device_lower_bound ?? 0,
              )}
              hasRouterAuth={hasRouterAuth}
              routerDetail={[item.brand, item.model].filter(Boolean).join(' ')}
            />
            {effectiveDevices.length > 0 && (
              <DeviceTypeChips
                mode="detail"
                devices={effectiveDevices}
                hasRouterAuth={hasRouterAuth}
                routerDetail={[item.brand, item.model].filter(Boolean).join(' ')}
              />
            )}
          </Space>
        ) : (
          <DeviceTypeChips
            mode="detail"
            devices={[]}
            totalCount={sharedSummary?.device_lower_bound ?? 0}
            hasRouterAuth={hasRouterAuth}
            routerDetail={[item.brand, item.model].filter(Boolean).join(' ')}
          />
        )}
      </section>

      <section className="app-detail-section">
        <h3 className="app-detail-section-title">路由器共享与打击时间线</h3>
        <SharedTimelineList items={trace.timelineItems} />
      </section>
    </>
  )
}

type RouterTraceDrawerProps = {
  open: boolean
  onClose: () => void
  item: RouterAssessment | null
  hasPrev?: boolean
  hasNext?: boolean
  onPrev?: () => void
  onNext?: () => void
}

export function RouterTraceDrawer({
  open,
  onClose,
  item,
  hasPrev,
  hasNext,
  onPrev,
  onNext,
}: RouterTraceDrawerProps) {
  const location = useLocation()
  const sharedSummary = item?.shared_summary
  const typeSummary = summarizeDeviceTypes(
    sharedSummary?.known_devices,
    sharedSummary?.device_type_counts,
  )
  const accounts = Array.from(
    new Set((item?.auth_bindings ?? []).map((b) => b.account_id).filter(Boolean)),
  )

  return (
    <AppDetailDrawer
      open={open}
      onClose={onClose}
      title={
        item
          ? [item.brand, item.model || item.series, item.ip || item.mac]
              .filter(Boolean)
              .join(' · ') || item.assessment_id
          : ''
      }
      subtitle={item?.last_seen ? `最近观测：${formatDateTime(item.last_seen)}` : undefined}
      badges={
        item ? (
          <Space wrap size={[6, 6]}>
            <Tag className={`router-role router-role-${item.role}`}>
              {routerRoleLabels[item.role] || item.role}
            </Tag>
            <Tag color={item.status === 'confirmed' ? 'blue' : 'gold'}>
              {routerStatusLabels[item.status] || item.status} · {item.confidence}%
            </Tag>
            {accounts.length > 0 && <Tag color="blue">账号 {accounts[0]}</Tag>}
          </Space>
        ) : undefined
      }
      detailHref={
        item
          ? detailPath(
              `/devices/network/${encodeURIComponent(item.assessment_id)}`,
              `${location.pathname}${location.search}`,
            )
          : undefined
      }
      hasPrev={hasPrev}
      hasNext={hasNext}
      onPrev={onPrev}
      onNext={onNext}
    >
      {item && (
        <div className="shared-trace-body">
          <section className="shared-trace-summary-grid">
            <div className="shared-trace-summary-card">
              <span className="shared-trace-summary-label">设备识别度</span>
              <ConfidenceBadge
                value={routerDeviceRecognitionPercent(item)}
                statusText={routerStatusLabels[item.status]}
                compact
                danger={item.status === 'confirmed'}
              />
            </div>
            <div className="shared-trace-summary-card">
              <span className="shared-trace-summary-label">下挂识别设备类型</span>
              <strong className="shared-trace-summary-value">
                {typeSummary.length > 0
                  ? typeSummary.map((t) => `${t.label}×${t.count}`).join('、')
                  : isRouterConfirmationBasis(sharedSummary?.confirmation_basis)
                    ? sharedSummary?.confirmation_basis === 'persistent_router_oui_nat'
                      ? '纯路由厂商持久共享'
                      : '路由器直连认证'
                    : (sharedSummary?.device_lower_bound ?? 0) > 1
                      ? `${sharedSummary?.device_lower_bound} 台终端共用`
                      : '暂未发现下挂共享'}
              </strong>
            </div>
            <div className="shared-trace-summary-card">
              <span className="shared-trace-summary-label">最新策略与动作</span>
              {sharedSummary?.latest_action_type || sharedSummary?.latest_decision_result ? (
                <LatestPolicyActionCell
                  policyId={sharedSummary.latest_policy_id}
                  decisionResult={sharedSummary.latest_decision_result}
                  actionType={sharedSummary.latest_action_type}
                  actionStatus={sharedSummary.latest_action_status}
                  actionMode={sharedSummary.latest_action_mode}
                  actionAt={sharedSummary.latest_action_at}
                />
              ) : (
                <strong className="shared-trace-summary-value">仅识别设备，未触发策略</strong>
              )}
            </div>
          </section>

          <section className="app-detail-section">
            <h3 className="app-detail-section-title">设备与认证归属</h3>
            <Descriptions size="small" column={2} className="router-drawer-desc">
              {item.ip && <Descriptions.Item label="出口 IP">{item.ip}</Descriptions.Item>}
              {item.mac && <Descriptions.Item label="物理地址">{item.mac}</Descriptions.Item>}
              {accounts.length > 0 && (
                <Descriptions.Item label="关联账号">{accounts.join('、')}</Descriptions.Item>
              )}
              {(item.vlans?.length ?? 0) > 0 && (
                <Descriptions.Item label="所在网段">{item.vlans!.join('、')}</Descriptions.Item>
              )}
              <Descriptions.Item label="判定依据说明" span={2}>
                {routerVerdictExplanation(item)}
              </Descriptions.Item>
              {(item.sources?.length ?? 0) > 0 && (
                <Descriptions.Item label="特征来源" span={2}>
                  <Space wrap size={[4, 4]}>
                    {item.sources.map((src) => (
                      <Tag key={src}>{routerSourceLabels[src] || src}</Tag>
                    ))}
                    {(item.libraries ?? []).map((lib) => (
                      <Tag key={lib}>{routerLibraryLabels[lib] || lib}</Tag>
                    ))}
                  </Space>
                </Descriptions.Item>
              )}
              {(item.conflicts?.length ?? 0) > 0 && (
                <Descriptions.Item label="冲突与阻断说明" span={2}>
                  {item.conflicts.map((c) => routerConflictLabels[c] || c).join('；')}
                </Descriptions.Item>
              )}
            </Descriptions>
          </section>

          <RouterEnforcementSection item={item} open={open} />

          {sharedSummary?.observation_id && (
            <div className="router-drawer-footer-link">
              <Link
                to={detailPath(
                  `/shared-access/observations/${encodeURIComponent(sharedSummary.observation_id)}`,
                  `${location.pathname}${location.search}`,
                )}
              >
                查看关联共享行为完整证据页面
              </Link>
            </div>
          )}
        </div>
      )}
    </AppDetailDrawer>
  )
}
