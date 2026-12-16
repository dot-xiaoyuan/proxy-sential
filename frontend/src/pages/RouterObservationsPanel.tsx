import { observedTimeLabel, observedTimeTitle } from '../shared/ui/observedTime'
import { DeviceAddress } from '../entities/device/DeviceAddress'
import { detailPath } from '../shared/routing/returnTo'
import { isRouterConfirmationBasis } from '../shared/sharedAccessBasis'
import { useEffect, useMemo, useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Button, Checkbox, Form, Input, InputNumber, Segmented, Select, Switch, Tag, Tooltip } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { Link, useLocation, useSearchParams } from 'react-router-dom'
import { InfoCircleOutlined } from '@ant-design/icons'
import { api } from '../shared/api/client'
import type { RouterAssessment, RouterObservationQuery } from '../shared/api/types'
import {
  AppErrorAlert,
  AppListHeader,
  AppLoadingState,
  AppTable,
  AppTableBar,
  ConfidenceBadge,
  DeviceTypeChips,
  RecordCursorPagination,
  SubjectIdentityCell,
  useMediaQuery,
  useRecordCursorPagination,
} from '../shared/ui'
import { AssetBrandCell } from '../entities/device/AssetRecognitionCells'
import { routerDeviceRecognitionPercent } from '../entities/device/deviceConfidence'
import { routerLibraryLabels } from '../entities/device/libraryLabels'
import {
  LatestPolicyActionCell,
} from '../features/shared-access/SharedTraceDrawer'
import { RouterTraceDrawer } from '../features/shared-access/RouterTraceDrawer'
import {
  routerRoleLabels,
  routerSourceLabels,
  routerStatusLabels,
} from './routerLabels'
import { routerVerdictExplanation } from './routerVerdictExplanation'

const statusLabels = routerStatusLabels
const roleLabels = routerRoleLabels
const sourceLabels = routerSourceLabels
const brandOptions = [
  'Huawei',
  'H3C',
  'Cisco',
  'TP-Link',
  'Ruijie',
  'MikroTik',
  'Juniper',
  'ZTE',
  'Xiaomi',
  'Tenda',
  'NETGEAR',
  'ASUS',
  'Ubiquiti',
  'OpenWrt',
  'VyOS',
]

function iso(value?: string) {
  if (!value) return undefined
  const date = new Date(value)
  return Number.isFinite(date.getTime()) ? date.toISOString() : undefined
}

export function routerObservationQueryFromParams(params: URLSearchParams): RouterObservationQuery {
  const view = params.get('routers_view') === 'ap' ? 'ap' : 'router'
  const query = {
    role: view,
    include_candidates: true,
    ...Object.fromEntries(
      [...params.entries()]
        .filter(([key]) => key.startsWith('router_'))
        .map(([key, value]) => [
          key.slice(7),
          ['confidence_min', 'confidence_max'].includes(key.slice(7))
            ? Number(value)
            : [
                  'router_infrastructure',
                  'router_include_candidates',
                  'router_has_auth_binding',
                ].includes(key)
              ? value === 'true'
              : value,
        ]),
    ),
  } as RouterObservationQuery
  query.role = view
  return query
}

export function RouterObservationsPanel() {
  return (
    <div className="router-detail-page">
      <RouterRoleObservationsPanel />
    </div>
  )
}

function RouterRoleObservationsPanel() {
  const [form] = Form.useForm()
  const location = useLocation()
  const [params, setParams] = useSearchParams()
  const query = useMemo(() => routerObservationQueryFromParams(params), [params])
  const pagination = useRecordCursorPagination(JSON.stringify(query))
  const page = pagination.page
  const view = params.get('routers_view') === 'ap' ? 'ap' : 'router'
  const desktopAuth = useMediaQuery('(min-width: 1100px)')
  const mobileAuth = useMediaQuery('(max-width: 559px)')
  const showAuth = desktopAuth || mobileAuth
  const currentKeyword = String(params.get('router_keyword') || '')
  const [searchDraft, setSearchDraft] = useState(currentKeyword)
  const [moreOpen, setMoreOpen] = useState(false)
  const [inspectAssessmentId, setInspectAssessmentId] = useState<string | null>(null)
  useEffect(() => {
    setSearchDraft((cur) => (cur.trim() === currentKeyword ? cur : currentKeyword))
  }, [currentKeyword])
  useEffect(() => {
    form.setFieldsValue(query)
  }, [query, form])
  const requestQuery = {
    ...query,
    limit: pagination.pageSize,
    cursor: pagination.cursor || undefined,
  }
  const observations = useQuery({
    queryKey: ['router-observations', requestQuery],
    queryFn: ({ signal }) => api.routerObservations(requestQuery, signal),
    placeholderData: keepPreviousData,
  })
  const hasAuthBinding = Form.useWatch('has_auth_binding', form)
  const search = (value: string) => submit({ ...form.getFieldsValue(), keyword: value.trim() })
  useEffect(() => {
    const timer = globalThis.setTimeout(() => {
      const next = searchDraft.trim()
      if (next === currentKeyword) return
      setParams(
        (current) => {
          const updated = new URLSearchParams(current)
          if (next) updated.set('router_keyword', next)
          else updated.delete('router_keyword')
          return updated
        },
        { replace: true },
      )
    }, 300)
    return () => globalThis.clearTimeout(timer)
  }, [searchDraft, currentKeyword, setParams])
  const submit = (values: Record<string, string | number | boolean | undefined>) => {
    const query = {
      ...values,
      include_candidates: values.status === 'candidate' || Boolean(values.include_candidates),
      first_seen_from: iso(values.first_seen_from as string),
      first_seen_to: iso(values.first_seen_to as string),
      last_seen_from: iso(values.last_seen_from as string),
      last_seen_to: iso(values.last_seen_to as string),
    }
    setParams((current) => {
      const next = new URLSearchParams(current)
      for (const key of [...next.keys()])
        if (key.startsWith('router_') || key === 'routers_page') next.delete(key)
      for (const [key, value] of Object.entries(query))
        if (value !== undefined && value !== '') next.set(`router_${key}`, String(value))
      return next
    })
  }
  const items = observations.data?.items || []
  const inspectIndex = inspectAssessmentId
    ? items.findIndex((item) => item.assessment_id === inspectAssessmentId)
    : -1
  const inspectItem = inspectIndex >= 0 ? items[inspectIndex] : null
  const columns: ColumnsType<RouterAssessment> = [
    {
      title: '路由器 / 接入设备',
      key: 'recognition',
      width: 145,
      render: (_, item) => <RouterRecognition item={item} />,
    },
    {
      title: '地址与关联账号',
      key: 'identity',
      width: 165,
      render: (_, item) => (
        <div className="router-identity-auth-cell">
          <DeviceIdentity item={item} />
          {showAuth && <AuthIdentity item={item} />}
        </div>
      ),
    },
    {
      title: '设备识别度',
      key: 'confidence',
      width: 120,
      render: (_, item) => <RouterConfidenceCell item={item} />,
    },
    {
      title: '下挂识别设备类型',
      key: 'shared_devices',
      width: 175,
      render: (_, item) => {
        const shared = item.shared_summary
        const hasRouterAuth =
          isRouterConfirmationBasis(shared?.confirmation_basis) ||
          (item.status === 'confirmed' && Boolean(item.auth_bindings?.length))
        return (
          <DeviceTypeChips
            counts={shared?.device_type_counts}
            devices={shared?.known_devices}
            totalCount={Math.max(
              shared?.known_device_count ?? 0,
              shared?.device_lower_bound ?? 0,
            )}
            hasRouterAuth={hasRouterAuth}
            routerDetail={[item.brand, item.model].filter(Boolean).join(' ')}
          />
        )
      },
    },
    {
      title: '策略与执行动作',
      key: 'enforcement',
      width: 155,
      render: (_, item) =>
        item.shared_summary ? (
          <LatestPolicyActionCell
            policyId={item.shared_summary.latest_policy_id}
            decisionResult={item.shared_summary.latest_decision_result}
            actionType={item.shared_summary.latest_action_type}
            actionStatus={item.shared_summary.latest_action_status}
            actionMode={item.shared_summary.latest_action_mode}
            actionAt={item.shared_summary.latest_action_at}
          />
        ) : (
          <span className="shared-access-muted">仅识别设备，暂未触发策略</span>
        ),
    },
    {
      title: '最近观测',
      dataIndex: 'last_seen',
      width: 90,
      render: (value?: string) => <ObservedTime value={value} />,
    },
    {
      title: '操作',
      key: 'action',
      width: 110,
      fixed: 'right',
      render: (_, item) => (
        <div className="shared-behavior-row-actions">
          <Button type="link" onClick={() => setInspectAssessmentId(item.assessment_id)}>
            打击时间线
          </Button>
          <Link
            to={detailPath(
              `/devices/network/${encodeURIComponent(item.assessment_id)}`,
              location.pathname + location.search,
            )}
          >
            详情
          </Link>
        </div>
      ),
    },
  ]
  const confidencePreset =
    query.confidence_min === 85 && query.confidence_max === undefined
      ? 'high'
      : query.confidence_min === 65 && query.confidence_max === 84
        ? 'medium'
        : query.confidence_min === undefined && query.confidence_max === 64
          ? 'low'
          : 'all'
  return (
    <div className="router-observations-shell">
      {/* Filters and the list identity share one card so the table is not pushed down. */}
      <Form form={form} className="router-filter-form" layout="vertical" onFinish={submit}>
        <AppTableBar
          searchPlaceholder="搜索品牌、型号、IP 或 MAC"
          searchValue={searchDraft}
          onSearchChange={setSearchDraft}
          onSearch={(value) => search(value)}
          filters={
            <>
              <Segmented
                aria-label="设备角色视图"
                value={view}
                options={[
                  { label: '路由器', value: 'router' },
                  { label: '无线 AP', value: 'ap' },
                ]}
                onChange={(nextView) => {
                  setParams(
                    (current) => {
                      const next = new URLSearchParams(current)
                      next.set('routers_view', String(nextView))
                      next.delete('routers_page')
                      return next
                    },
                    { replace: true },
                  )
                }}
              />
              <Select
                aria-label="按设备识别度筛选"
                value={confidencePreset}
                onChange={(preset) => {
                  const base = { ...form.getFieldsValue(), keyword: searchDraft.trim() }
                  if (preset === 'high') {
                    base.confidence_min = 85
                    base.confidence_max = undefined
                  } else if (preset === 'medium') {
                    base.confidence_min = 65
                    base.confidence_max = 84
                  } else if (preset === 'low') {
                    base.confidence_min = undefined
                    base.confidence_max = 64
                  } else {
                    base.confidence_min = undefined
                    base.confidence_max = undefined
                  }
                  submit(base)
                }}
                options={[
                  { value: 'all', label: '全部识别度' },
                  { value: 'high', label: '高可信 (≥85%)' },
                  { value: 'medium', label: '较可信 (65%–84%)' },
                  { value: 'low', label: '特征推测 (<65%)' },
                ]}
              />
              <Select
                aria-label="路由器判定状态"
                allowClear
                placeholder="全部状态"
                value={query.status || undefined}
                onChange={(value) =>
                  submit({ ...form.getFieldsValue(), keyword: searchDraft.trim(), status: value })
                }
                options={Object.entries(statusLabels).map(([value, label]) => ({
                  value,
                  label,
                }))}
              />
              <Checkbox
                checked={Boolean(hasAuthBinding)}
                onChange={(event) =>
                  submit({
                    ...form.getFieldsValue(),
                    keyword: searchDraft.trim(),
                    has_auth_binding: event.target.checked,
                  })
                }
              >
                只看已关联账号
              </Checkbox>
              <Button size="small" type="text" onClick={() => setMoreOpen((value) => !value)}>
                {moreOpen ? '收起筛选' : '更多筛选'}
              </Button>
              <Button
                size="small"
                type="text"
                onClick={() => {
                  form.resetFields()
                  setSearchDraft('')
                  submit({ include_candidates: true })
                }}
              >
                重置
              </Button>
            </>
          }
          panel={
            moreOpen ? (
              <div className="app-filter-panel router-filter-panel">
                <div className="router-filter-grid">
                  <Form.Item name="brand" label="品牌">
                    <Select
                      allowClear
                      showSearch
                      options={brandOptions.map((value) => ({ value, label: value }))}
                    />
                  </Form.Item>
                  <Form.Item name="status" label="状态">
                    <Select
                      allowClear
                      options={Object.entries(statusLabels).map(([value, label]) => ({
                        value,
                        label,
                      }))}
                    />
                  </Form.Item>
                  <Form.Item name="ip" label="IP">
                    <Input allowClear />
                  </Form.Item>
                  <Form.Item name="mac" label="MAC">
                    <Input allowClear />
                  </Form.Item>
                  <Form.Item name="vlan" label="VLAN">
                    <Input allowClear />
                  </Form.Item>
                  <Form.Item name="model" label="型号／系列">
                    <Input allowClear />
                  </Form.Item>
                  <Form.Item name="source" label="证据来源">
                    <Select
                      allowClear
                      options={Object.entries(sourceLabels).map(([value, label]) => ({
                        value,
                        label,
                      }))}
                    />
                  </Form.Item>
                  <Form.Item name="confidence_min" label="最低设备识别度 (%)">
                    <InputNumber min={0} max={100} />
                  </Form.Item>
                  <Form.Item name="confidence_max" label="最高设备识别度 (%)">
                    <InputNumber min={0} max={100} />
                  </Form.Item>
                  <Form.Item name="first_seen_from" label="首次发现起">
                    <Input type="datetime-local" />
                  </Form.Item>
                  <Form.Item name="first_seen_to" label="首次发现止">
                    <Input type="datetime-local" />
                  </Form.Item>
                  <Form.Item name="last_seen_from" label="最近发现起">
                    <Input type="datetime-local" />
                  </Form.Item>
                  <Form.Item name="last_seen_to" label="最近发现止">
                    <Input type="datetime-local" />
                  </Form.Item>
                  <Form.Item name="infrastructure" label="仅基础设施" valuePropName="checked">
                    <Switch />
                  </Form.Item>
                  <Form.Item name="include_candidates" label="包含候选记录" valuePropName="checked">
                    <Switch />
                  </Form.Item>
                </div>
                <div className="router-filter-actions">
                  <Button
                    type="primary"
                    onClick={() =>
                      submit({ ...form.getFieldsValue(), keyword: searchDraft.trim() })
                    }
                  >
                    应用筛选
                  </Button>
                </div>
              </div>
            ) : undefined
          }
        />
      </Form>
      <section className="surface center-list-surface">
        <AppListHeader
          title={view === 'ap' ? '无线接入点（AP）台账' : '路由器台账'}
          actions={
            <Tooltip
              title={
                view === 'ap'
                  ? '本页展示被动识别到的无线接入点，与普通路由器分开筛选，不计入违规路由器。'
                  : '展示全网识别到的路由器及其设备识别度、精确匹配的认证账号、下挂识别终端类型与最新策略执行动作。'
              }
            >
              <InfoCircleOutlined aria-label="网络设备说明" />
            </Tooltip>
          }
        />
        {observations.isLoading ? (
          <AppLoadingState rows={6} />
        ) : observations.isError ? (
          <AppErrorAlert title="路由观察读取失败" message={observations.error.message} />
        ) : (
          <>
            <AppTable
              rowKey="assessment_id"
              columns={columns}
              dataSource={items}
              tableLayout="fixed"
              scroll={{ x: 960 }}
              locale={{ emptyText: view === 'ap' ? '暂无匹配的接入点' : '暂无匹配的路由器' }}
            />
            {(items.length > 0 || page > 1) && (
              <RecordCursorPagination
                page={page}
                pageSize={pagination.pageSize}
                count={items.length}
                nextCursor={observations.data?.page?.next_cursor ?? ''}
                fetching={observations.isFetching}
                visitedPages={pagination.visitedPages}
                onFirst={pagination.first}
                onPageChange={pagination.goToPage}
                onNext={() => pagination.next(observations.data?.page?.next_cursor ?? '')}
                onPrevious={pagination.previous}
                onPageSizeChange={pagination.changePageSize}
              />
            )}
          </>
        )}
      </section>
      <RouterTraceDrawer
        open={Boolean(inspectItem)}
        onClose={() => setInspectAssessmentId(null)}
        item={inspectItem}
        hasPrev={inspectIndex > 0}
        hasNext={inspectIndex >= 0 && inspectIndex < items.length - 1}
        onPrev={() => {
          if (inspectIndex > 0) setInspectAssessmentId(items[inspectIndex - 1].assessment_id)
        }}
        onNext={() => {
          if (inspectIndex >= 0 && inspectIndex < items.length - 1) {
            setInspectAssessmentId(items[inspectIndex + 1].assessment_id)
          }
        }}
      />
    </div>
  )
}

function AuthIdentity({ item }: { item: RouterAssessment }) {
  const bindings = item.auth_bindings || []
  if (!bindings.length) return null
  const certain = bindings.filter((binding) => !binding.ambiguous)
  if (!certain.length)
    return (
      <div className="router-auth-identity router-auth-identity-ambiguous">
        <Tag color="warning">多会话精确命中</Tag>
        <span>{bindings.length} 个当前认证会话</span>
      </div>
    )
  const binding = certain[0]
  return (
    <SubjectIdentityCell
      accountId={binding.account_id}
      extra={
        <span className="shared-access-muted">
          {binding.match_basis === 'exact_endpoint' ? '终端标识精确匹配' : 'MAC 精确匹配'}
        </span>
      }
    />
  )
}

function RouterRecognition({ item }: { item: RouterAssessment }) {
  const brand = item.brand_reference_only ? '' : item.brand || ''
  // series and model often repeat the brand or each other; show each fact once.
  const model = (() => {
    const series = (item.series || '').trim()
    const modelValue = (item.model || '').trim()
    const parts: string[] = []
    if (series && !(modelValue && modelValue.toLowerCase().includes(series.toLowerCase())))
      parts.push(series)
    if (modelValue)
      parts.push(
        brand && modelValue.toLowerCase().startsWith(brand.toLowerCase())
          ? modelValue.slice(brand.length).trim()
          : modelValue,
      )
    return parts.join(' · ')
  })()
  return (
    <div className="router-recognition">
      <AssetBrandCell brand={brand} model={model} />
      <Tag className={`router-role router-role-${item.role}`}>
        {item.status === 'candidate'
          ? `${roleLabels[item.role] || item.role}线索`
          : roleLabels[item.role] || item.role}
      </Tag>
    </div>
  )
}
function RouterConfidenceCell({ item }: { item: RouterAssessment }) {
  const displayPercent = routerDeviceRecognitionPercent(item)
  const sources = item.sources || []
  const components = item.score_components || []
  const tooltip = (
    <div className="router-basis">
      <b>
        识别依据 · 设备识别度 {displayPercent}%
        {displayPercent !== item.confidence ? `（原始协议累加 ${item.confidence}%）` : ''}
      </b>
      {sources.length > 0 && (
        <div>来源：{sources.map((s) => routerSourceLabels[s] || s).join('、')}</div>
      )}
      {components.map((component) => (
        <div key={component.evidence_id}>
          {routerSourceLabels[component.source_family] || component.source_family}{' '}
          {component.score > 0 ? `+${component.score}%` : `${component.score}%`} ·{' '}
          {component.explanation}
        </div>
      ))}
      {item.status !== 'confirmed' && <div>待确认原因：{routerVerdictExplanation(item)}</div>}
    </div>
  )
  return (
    <div className="router-recognition-evidence">
      <Tooltip title={tooltip}>
        <div>
          <ConfidenceBadge
            value={displayPercent}
            statusText={statusLabels[item.status]}
            compact
            danger={item.status === 'confirmed'}
          />
        </div>
      </Tooltip>
      {sources.slice(0, 2).map((source) => (
        <Tag key={source} className="router-source">
          {routerSourceLabels[source] || source}
        </Tag>
      ))}
      {(item.libraries || []).map((library) => (
        <Tag key={library} className="router-library">
          {routerLibraryLabels[library] || library}
        </Tag>
      ))}
      {item.conflicts.length > 0 && (
        <Tag color="warning">
          {item.conflicts.every((conflict) =>
            ['infrastructure_role', 'ambiguous_association'].includes(conflict),
          )
            ? '确认受限'
            : '证据冲突'}
        </Tag>
      )}
    </div>
  )
}

function DeviceIdentity({
  item,
  historical = false,
  name,
}: {
  item: RouterAssessment
  historical?: boolean
  name?: string
}) {
  return (
    <DeviceAddress
      ip={historical ? undefined : item.ip}
      historicalIP={historical ? item.ip : undefined}
      mac={item.mac}
      name={name}
    />
  )
}

// Every device list renders 最近观测 the same way; the exact time stays in the title.
function ObservedTime({ value }: { value?: string }) {
  return (
    <span className="device-observed-time" title={observedTimeTitle(value)}>
      {observedTimeLabel(value)}
    </span>
  )
}
