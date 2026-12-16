import { Notice as Alert } from '../../shared/ui/Notice'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import {
  Button,
  Checkbox,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Steps,
  Switch,
  TreeSelect,
  Typography,
} from 'antd'

import { request } from '../../shared/api/client'
import { useSession } from '../../shared/api/queries'
import { can } from '../../shared/auth/permissions'
import type { components } from '../../shared/api/generated'
import type { ActionConnector } from '../../shared/api/types'
import type { FourKDirectory, Policy, Stage } from './api'
import { groupTreeData } from './directoryTree'
import { AppFactBar, AppFormModal } from '../../shared/ui'

type TriggerBasis = 'duration' | 'notify' | 'rate_limit'

interface ActionEditor {
  notify_enabled?: boolean
  notify_after_seconds?: number
  notify_interval_seconds?: number
  notify_template?: string
  notify_channel_id?: string
  notify_connector_id?: string
  disconnect_enabled?: boolean
  disconnect_basis?: TriggerBasis
  disconnect_value?: number
  disconnect_connector_id?: string
  disconnect_sync_notify?: boolean
  rate_limit_enabled?: boolean
  rate_limit_basis?: TriggerBasis
  rate_limit_value?: number
  rate_limit_connector_id?: string
  rate_kbps?: number
  rate_duration_seconds?: number
  rate_sync_notify?: boolean
  disable_enabled?: boolean
  disable_basis?: TriggerBasis
  disable_value?: number
  disable_connector_id?: string
  disable_duration_seconds?: number
  disable_sync_notify?: boolean
}

interface StrategyForm extends Policy {
  actions: ActionEditor
}

const actionLabel: Record<string, string> = {
  notify: '消息提醒',
  disconnect: '强制下线',
  rate_limit: '带宽降速',
  disable_account: '用户封禁',
}

const stageOf = (policy: Policy, action: string) =>
  policy.stages.find((stage) => stage.action === action)

function actionValues(policy: Policy): ActionEditor {
  const notify = stageOf(policy, 'notify')
  const disconnect = stageOf(policy, 'disconnect')
  const rate = stageOf(policy, 'rate_limit')
  const disable = stageOf(policy, 'disable_account')
  const basis = (stage?: Stage): TriggerBasis =>
    stage?.depends_on?.[0] === 'notify'
      ? 'notify'
      : stage?.depends_on?.[0] === 'rate_limit'
        ? 'rate_limit'
        : 'duration'
  const value = (stage?: Stage) =>
    stage?.depends_on?.length
      ? Math.max(stage.min_episodes || 1, 1)
      : Math.max(stage?.after_seconds || 1, 1)
  return {
    notify_enabled: Boolean(notify),
    notify_after_seconds: notify?.after_seconds || 60,
    notify_interval_seconds: notify?.interval_seconds || 300,
    notify_template: notify?.template || '',
    notify_channel_id: notify?.channel_id || '',
    notify_connector_id: notify?.connector_id || '',
    disconnect_enabled: Boolean(disconnect),
    disconnect_basis: basis(disconnect),
    disconnect_value: value(disconnect),
    disconnect_connector_id: disconnect?.connector_id || '',
    disconnect_sync_notify: disconnect?.sync_notify || false,
    rate_limit_enabled: Boolean(rate),
    rate_limit_basis: basis(rate),
    rate_limit_value: value(rate),
    rate_limit_connector_id: rate?.connector_id || '',
    rate_kbps: rate?.rate_kbps || 1024,
    rate_duration_seconds: rate?.duration_seconds || 600,
    rate_sync_notify: rate?.sync_notify || false,
    disable_enabled: Boolean(disable),
    disable_basis: basis(disable),
    disable_value: value(disable),
    disable_connector_id: disable?.connector_id || '',
    disable_duration_seconds: disable?.duration_seconds || 7200,
    disable_sync_notify: disable?.sync_notify || false,
  }
}

function toStage(
  action: string,
  enabled: boolean | undefined,
  basis: TriggerBasis | undefined,
  value: number | undefined,
  connector: string | undefined,
  extra: Partial<Stage> = {},
): Stage[] {
  if (!enabled) return []
  const dependency = basis && basis !== 'duration' ? [basis] : []
  return [
    {
      action,
      connector_id: connector || '',
      after_seconds: dependency.length ? 0 : Math.max(value || 0, 0),
      min_episodes: dependency.length ? Math.max(value || 1, 1) : 1,
      duration_seconds: 0,
      rate_kbps: 0,
      template: '',
      depends_on: dependency,
      interval_seconds: 0,
      sync_notify: false,
      put_black: false,
      ...extra,
    },
  ]
}

type TimeUnit = 'seconds' | 'minutes' | 'hours'

const unitMultiplier: Record<TimeUnit, number> = {
  seconds: 1,
  minutes: 60,
  hours: 3600,
}

function inferTimeUnit(seconds?: number): TimeUnit {
  if (!seconds || seconds <= 0) return 'minutes'
  if (seconds >= 3600 && seconds % 3600 === 0) return 'hours'
  if (seconds >= 60 && seconds % 60 === 0) return 'minutes'
  return 'seconds'
}

function DurationInput({
  value,
  onChange,
  min = 0,
}: {
  value?: number
  onChange?: (seconds: number) => void
  min?: number
}) {
  const [unit, setUnit] = useState<TimeUnit>(() => inferTimeUnit(value))
  const displayValue =
    value !== undefined && value !== null ? Math.round(value / unitMultiplier[unit]) : undefined

  const handleNumberChange = (next: number | null) => {
    if (next === null || next === undefined) return
    onChange?.(Math.max(min, Math.round(next * unitMultiplier[unit])))
  }

  const handleUnitChange = (nextUnit: TimeUnit) => {
    setUnit(nextUnit)
    if (displayValue !== undefined) {
      onChange?.(Math.max(min, Math.round(displayValue * unitMultiplier[nextUnit])))
    }
  }

  return (
    <Space.Compact className="policy-duration-input">
      <InputNumber min={min > 0 ? 1 : 0} precision={0} value={displayValue} onChange={handleNumberChange} />
      <Select
        aria-label="时间单位"
        className="policy-duration-unit"
        value={unit}
        onChange={handleUnitChange}
        options={[
          { value: 'seconds', label: '秒' },
          { value: 'minutes', label: '分钟' },
          { value: 'hours', label: '小时' },
        ]}
      />
    </Space.Compact>
  )
}

const weekdayOptions = [
  { value: 1, label: '周一' },
  { value: 2, label: '周二' },
  { value: 3, label: '周三' },
  { value: 4, label: '周四' },
  { value: 5, label: '周五' },
  { value: 6, label: '周六' },
  { value: 0, label: '周日' },
]

const timeSlotOptions = [
  ...Array.from({ length: 48 }, (_, index) => {
    const minutes = index * 30
    const hh = String(Math.floor(minutes / 60)).padStart(2, '0')
    const mm = String(minutes % 60).padStart(2, '0')
    return { value: minutes, label: `${hh}:${mm}` }
  }),
  { value: 1439, label: '23:59' },
]

export function buildPolicyPayload(original: Policy, values: StrategyForm): Policy {
  const { actions: formActions, ...restValues } = values
  const action = formActions || {}
  const stages: Stage[] = [
    ...toStage(
      'notify',
      action.notify_enabled,
      'duration',
      action.notify_after_seconds,
      action.notify_connector_id,
      {
        template: action.notify_template || '',
        channel_id: action.notify_channel_id || '',
        interval_seconds: action.notify_interval_seconds || 0,
      },
    ),
    ...toStage(
      'rate_limit',
      action.rate_limit_enabled,
      action.rate_limit_basis,
      action.rate_limit_value,
      action.rate_limit_connector_id,
      {
        rate_kbps: action.rate_kbps || 1024,
        duration_seconds: action.rate_duration_seconds || 0,
        sync_notify: action.rate_sync_notify || false,
      },
    ),
    ...toStage(
      'disconnect',
      action.disconnect_enabled,
      action.disconnect_basis,
      action.disconnect_value,
      action.disconnect_connector_id,
      {
        sync_notify: action.disconnect_sync_notify || false,
      },
    ),
    ...toStage(
      'disable_account',
      action.disable_enabled,
      action.disable_basis,
      action.disable_value,
      action.disable_connector_id,
      {
        duration_seconds: action.disable_duration_seconds || 0,
        sync_notify: action.disable_sync_notify || false,
      },
    ),
  ]
  const startMinute =
    values.scope?.start_minute !== undefined && values.scope?.start_minute !== null
      ? values.scope.start_minute
      : null
  const endMinute =
    values.scope?.end_minute !== undefined && values.scope?.end_minute !== null
      ? values.scope.end_minute
      : null
  const execStart =
    values.execution_window?.start_minute !== undefined &&
    values.execution_window?.start_minute !== null
      ? values.execution_window.start_minute
      : null
  const execEnd =
    values.execution_window?.end_minute !== undefined &&
    values.execution_window?.end_minute !== null
      ? values.execution_window.end_minute
      : null
  const deferObservationDays = Math.min(
    Math.max(
      Math.trunc(restValues.defer_observation_days ?? original.defer_observation_days ?? 0),
      0,
    ),
    3,
  )
  const trigger = restValues.trigger || original.trigger || 'quota_exceeded'
  const recordOnly = trigger === 'shared_access' ? Boolean(restValues.record_only) : false
  const rawMode = restValues.mode || original.mode || 'observe'
  const mode = recordOnly
    ? 'observe'
    : (trigger === 'shared_access' || trigger === 'explicit_proxy') && rawMode === 'automatic'
      ? 'observe'
      : rawMode
  return {
    ...original,
    ...restValues,
    trigger,
    record_only: recordOnly,
    mode,
    action_model: 'dpi-strategy/v1',
    sustain_seconds: Math.max(restValues.sustain_seconds ?? original.sustain_seconds ?? 0, 0),
    recovery_seconds: Math.max(restValues.recovery_seconds ?? original.recovery_seconds ?? 0, 0),
    cooldown_seconds: Math.max(restValues.cooldown_seconds ?? original.cooldown_seconds ?? 0, 0),
    defer_observation_days: deferObservationDays,
    execution_window:
      execStart !== null && execEnd !== null
        ? { start_minute: execStart, end_minute: execEnd }
        : undefined,
    scope: {
      ...(original.scope || {}),
      accounts: restValues.scope?.accounts || [],
      sources: directorySource(values, original),
      products: restValues.scope?.products || [],
      groups: restValues.scope?.groups || [],
      vlans: restValues.scope?.vlans || [],
      campuses: restValues.scope?.campuses ?? original.scope?.campuses ?? [],
      cidrs: restValues.scope?.cidrs ?? original.scope?.cidrs ?? [],
      weekdays: restValues.scope?.weekdays?.length ? restValues.scope.weekdays : undefined,
      start_minute: startMinute,
      end_minute: endMinute,
    },
    exempt: {
      ...(original.exempt || {}),
      groups: restValues.exempt?.groups || [],
      accounts: restValues.exempt?.accounts || [],
    },
    limits: {
      total: trigger === 'quota_exceeded' ? (restValues.limits?.total ?? null) : null,
      mobile: trigger === 'quota_exceeded' ? (restValues.limits?.mobile ?? null) : null,
      pc: trigger === 'quota_exceeded' ? (restValues.limits?.pc ?? null) : null,
      router: trigger === 'quota_exceeded' ? (restValues.limits?.router ?? null) : null,
      sessions: trigger === 'session_quota_exceeded' ? (restValues.limits?.sessions ?? null) : null,
    },
    stages,
  }
}

function directorySource(values: StrategyForm, original: Policy): string[] {
  return values.scope?.sources?.length ? values.scope.sources : original.scope?.sources || []
}

function connectorSupports(connector: ActionConnector, action: string) {
  if (!connector.enabled) return false
  const mapping = connector.action_mapping || {}
  return (
    mapping.account_policy_v1 === 'supported' &&
    Boolean(mapping[action] || mapping[`session.${action}`] || mapping[`account.${action}`])
  )
}

function ActionDevice({
  name,
  action,
  connectors,
  managedConnectorId,
}: {
  name: (string | number)[]
  action: string
  connectors: ActionConnector[]
  managedConnectorId?: string
}) {
  const options = connectors
    .filter((connector) => connectorSupports(connector, action))
    .map((connector) => ({ value: connector.connector_id, label: connector.name }))
  // A managed 4K source can advance its identity epoch when the online Redis
  // address changes, so the source suffix is not always the connector ID. The
  // native connector remains the authoritative executor; do not force an
  // operator to select an empty generic-device list for a 4K policy.
  const managed =
    connectors.find(
      (connector) =>
        connector.connector_type === 'srun4k' &&
        connector.enabled &&
        (!managedConnectorId || connector.connector_id === managedConnectorId) &&
        (connectorSupports(connector, action) ||
          ['notify', 'disconnect', 'disable_account'].includes(action)),
    ) ||
    connectors.find(
      (connector) =>
        connector.connector_type === 'srun4k' &&
        connector.enabled &&
        (connectorSupports(connector, action) ||
          ['notify', 'disconnect', 'disable_account'].includes(action)),
    )
  if (managed) {
    return (
      <Form.Item name={name} hidden>
        <Input />
      </Form.Item>
    )
  }
  return (
    <Form.Item
      name={name}
      label={`${actionLabel[action]}执行设备`}
      rules={[{ required: true, message: `请选择${actionLabel[action]}执行设备` }]}
    >
      <Select
        options={options}
        placeholder={options.length ? '请选择执行设备' : '请先在认证与处置接入配置执行设备'}
      />
    </Form.Item>
  )
}

function BasisFields({
  prefix,
  allowRate,
}: {
  prefix: 'disconnect' | 'rate_limit' | 'disable'
  allowRate?: boolean
}) {
  const basis = Form.useWatch(['actions', `${prefix}_basis`]) as TriggerBasis | undefined
  const notifyEnabled = Form.useWatch(['actions', 'notify_enabled']) as boolean | undefined
  const rateEnabled = Form.useWatch(['actions', 'rate_limit_enabled']) as boolean | undefined
  const options = [{ value: 'duration', label: '共享行为持续满指定时间后' }]
  if (notifyEnabled) options.push({ value: 'notify', label: '消息提醒达到指定次数后' })
  if (allowRate && rateEnabled) options.push({ value: 'rate_limit', label: '带宽降速达到指定次数后' })
  return (
    <div className="policy-action-fields">
      <Form.Item
        name={['actions', `${prefix}_basis`]}
        label="什么时候触发"
        rules={[{ required: true }]}
      >
        <Select options={options} />
      </Form.Item>
      <Form.Item
        name={['actions', `${prefix}_value`]}
        label={basis === 'duration' || !basis ? '持续满多久触发' : '前序动作达到几次后升级'}
        rules={[{ required: true }]}
      >
        {basis === 'duration' || !basis ? (
          <DurationInput min={1} />
        ) : (
          <InputNumber min={1} precision={0} addonAfter="次" />
        )}
      </Form.Item>
    </div>
  )
}

// A one-line, always-current statement of what this policy does. It is the
// confirmation an operator would otherwise look for only after saving, and it
// makes the effect of every field visible while editing.
type DirectoryOption = { value: string; label: string }
function policySummary(
  values: StrategyForm | undefined,
  products: DirectoryOption[],
  groups: DirectoryOption[],
): string {
  const nameOf = (options: DirectoryOption[], id: string) =>
    options.find((item) => item.value === id)?.label ?? id
  const scope = [
    ...(values?.scope?.products ?? []).map((id) => nameOf(products, id)),
    ...(values?.scope?.groups ?? []).map((id) => nameOf(groups, id)),
    ...(values?.scope?.vlans ?? []).map((vlan) => `VLAN ${vlan}`),
    ...(values?.scope?.accounts ?? []),
  ]
  const trigger = values?.trigger || 'quota_exceeded'
  const limits = values?.limits
  const conditions =
    trigger === 'quota_exceeded'
      ? [
          limits?.total != null ? `全部设备数 > ${limits.total}` : '',
          limits?.pc != null ? `电脑数量 > ${limits.pc}` : '',
          limits?.mobile != null ? `移动设备数 > ${limits.mobile}` : '',
          limits?.router != null ? `路由器数 > ${limits.router}` : '',
        ].filter(Boolean)
      : trigger === 'session_quota_exceeded'
        ? limits?.sessions != null
          ? [`同时在线会话 > ${limits.sessions} 个`]
          : []
        : trigger === 'shared_access'
          ? ['确认共享上网或私接路由器']
          : trigger === 'blacklist_hit'
            ? ['命中黑名单管控对象']
            : trigger === 'explicit_proxy'
              ? ['检测到明确代理协议']
              : []
  const editor = values?.actions
  const actions = [
    editor?.notify_enabled ? '通知' : '',
    editor?.rate_limit_enabled ? '带宽降速' : '',
    editor?.disconnect_enabled ? '强制下线' : '',
    editor?.disable_enabled ? '用户禁用' : '',
  ].filter(Boolean)
  const deferDays = values?.defer_observation_days ?? 0
  const execStart = values?.execution_window?.start_minute
  const execEnd = values?.execution_window?.end_minute
  const formatMin = (m: number) =>
    `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`
  const deferParts = [
    deferDays > 0 ? `延迟 ${deferDays} 天复验` : '',
    execStart != null && execEnd != null ? `错峰 ${formatMin(execStart)}–${formatMin(execEnd)}` : '',
  ].filter(Boolean)
  return [
    scope.length ? scope.join('、') : '全部账号',
    conditions.length ? conditions.join(' 或 ') : '未设置认定条件',
    actions.length
      ? `${actions.join('，')}${values?.record_only ? '（仅记录）' : ''}`
      : '仅记录',
    ...deferParts,
  ].join(' · ')
}

export function PolicyStrategyEditor({
  policy,
  creating,
  directory,
  directoryError,
  directoryLoading,
  onRetryDirectory,
  connectors,
  saving,
  onCancel,
  onSave,
}: {
  policy: Policy
  creating: boolean
  directory?: FourKDirectory
  directoryError?: string
  directoryLoading?: boolean
  onRetryDirectory?: () => void
  connectors: ActionConnector[]
  saving: boolean
  onCancel: () => void
  onSave: (policy: Policy) => void
}) {
  const session = useSession()
  const [form] = Form.useForm<StrategyForm>()
  const [step, setStep] = useState(0)
  const stepRef = useRef<HTMLDivElement>(null)
  const actions = Form.useWatch('actions', form) as ActionEditor | undefined
  const channels = useQuery({
    queryKey: ['notifications', 'channels'],
    queryFn: ({ signal }) =>
      request<components['schemas']['NotificationChannelPage']>('/notifications/channels', {
        signal,
      }),
    enabled: can(session.data, 'notifications:read'),
  })
  const products = useMemo(
    () =>
      (directory?.products || []).map((item) => ({
        value: item.id,
        label: item.name ? `${item.name} (${item.id})` : item.id,
      })),
    [directory],
  )
  const groups = useMemo(
    () =>
      (directory?.groups || []).map((item) => ({
        value: item.id,
        label: item.name ? `${item.name} (${item.id})` : `组 ${item.id}`,
      })),
    [directory],
  )
  const groupTree = useMemo(() => groupTreeData(directory?.groups || []), [directory])
  // Only the northbound catalog carries names and parents; saying so is the
  // difference between "this group has no name" and "we have not synced it yet".
  const groupDirectoryHasNames = (directory?.groups || []).some((item) => Boolean(item.name))
  const accounts = useMemo(
    () =>
      (directory?.accounts || []).map((item) => ({ value: item.id, label: item.name || item.id })),
    [directory],
  )
  const vlans = useMemo(
    () => (directory?.vlans || []).map((item) => ({ value: item.id, label: item.name || item.id })),
    [directory],
  )
  const managedConnectorId = directory?.source.startsWith('srun4k:')
    ? directory.source.slice('srun4k:'.length)
    : undefined
  // The server states why a selector is empty; without it a blank dropdown
  // cannot be told apart from a failed directory read.
  const directoryWarnings = directory?.warnings ?? []
  // The directory can be empty for two very different reasons: this site only
  // observes group ids, or the read failed. Both must offer the next step.
  const directoryEmpty = !directoryLoading && !directoryError && directoryWarnings.length > 0
  const watched = Form.useWatch([], form) as StrategyForm | undefined
  const summary = policySummary(watched, products, groups)

  // 仅在切换编辑策略对象时重置表单与步骤，避免异步目录或连接器刷新清空用户正在填写的内容。
  useEffect(() => {
    const nextActions = actionValues(policy)
    form.setFieldsValue({
      ...policy,
      defer_observation_days: policy.defer_observation_days ?? 0,
      execution_window: policy.execution_window ?? { start_minute: null, end_minute: null },
      actions: nextActions,
    })
    setStep(0)
  }, [form, policy])

  // 异步到达的 4K 目录来源仅在当前未设置 sources 时增量补填。
  useEffect(() => {
    if (!directory?.source) return
    const currentSources = form.getFieldValue(['scope', 'sources']) as string[] | undefined
    if (!currentSources || currentSources.length === 0) {
      form.setFieldValue(['scope', 'sources'], [directory.source])
    }
  }, [directory?.source, form, policy])

  // 异步到达的 4K 连接器仅在各动作连接器为空时增量补填默认连接器。
  useEffect(() => {
    const srun =
      connectors.find(
        (connector) => connector.connector_id === managedConnectorId && connector.enabled,
      ) ||
      connectors.find((connector) => connector.connector_type === 'srun4k' && connector.enabled)
    if (!srun) return
    const currentActions = (form.getFieldValue('actions') ?? {}) as ActionEditor
    const patch: Partial<ActionEditor> = {}
    if (!currentActions.notify_connector_id) patch.notify_connector_id = srun.connector_id
    if (!currentActions.disconnect_connector_id) patch.disconnect_connector_id = srun.connector_id
    if (!currentActions.disable_connector_id) patch.disable_connector_id = srun.connector_id
    if (Object.keys(patch).length > 0) {
      form.setFieldValue('actions', { ...currentActions, ...patch })
    }
  }, [connectors, form, managedConnectorId, policy])

  // Each step is a fresh screen on a phone; keeping the previous scroll offset
  // hides the fields the operator just navigated to.
  useEffect(() => {
    stepRef.current?.closest('.ant-modal-body')?.scrollTo?.({ top: 0 })
  }, [step])

  const next = async () => {
    const activeTrigger = (form.getFieldValue('trigger') as string | undefined) || policy.trigger || 'quota_exceeded'
    const fields =
      step === 0
        ? [['name'], ['trigger'], ['scope', 'products'], ['scope', 'groups'], ['scope', 'vlans']]
        : activeTrigger === 'quota_exceeded'
          ? [
              ['limits', 'total'],
              ['limits', 'mobile'],
              ['limits', 'pc'],
              ['limits', 'router'],
            ]
          : activeTrigger === 'session_quota_exceeded'
            ? [['limits', 'sessions']]
            : []
    try {
      if (fields.length > 0) {
        await form.validateFields(fields)
      }
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) return
      throw err
    }
    setStep((current) => Math.min(current + 1, 2))
  }
  const finish = async () => {
    let values: StrategyForm
    try {
      values = await form.validateFields()
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) return
      throw err
    }
    const activeTrigger = values.trigger || policy.trigger || 'quota_exceeded'
    if (
      activeTrigger === 'quota_exceeded' &&
      values.limits?.total == null &&
      values.limits?.mobile == null &&
      values.limits?.pc == null &&
      values.limits?.router == null
    ) {
      setStep(1)
      form.setFields([{ name: ['limits', 'total'], errors: ['至少填写一项认定条件'] }])
      return
    }
    if (activeTrigger === 'session_quota_exceeded' && values.limits?.sessions == null) {
      setStep(1)
      form.setFields([{ name: ['limits', 'sessions'], errors: ['请填写同时在线会话上限'] }])
      return
    }
    const recordOnlyShared = activeTrigger === 'shared_access' && Boolean(values.record_only)
    if (
      !recordOnlyShared &&
      !values.actions?.notify_enabled &&
      !values.actions?.rate_limit_enabled &&
      !values.actions?.disconnect_enabled &&
      !values.actions?.disable_enabled
    ) {
      form.setFields([{ name: ['actions', 'notify_enabled'], errors: ['至少配置一项处理动作'] }])
      return
    }
    const execStart = values.execution_window?.start_minute
    const execEnd = values.execution_window?.end_minute
    if ((execStart == null) !== (execEnd == null)) {
      form.setFields([
        {
          name: ['execution_window', execStart == null ? 'start_minute' : 'end_minute'],
          errors: ['请同时设置错峰开始与结束时间'],
        },
      ])
      return
    }
    if (execStart != null && execEnd != null && execStart === execEnd) {
      form.setFields([
        {
          name: ['execution_window', 'end_minute'],
          errors: ['错峰结束时间不能与开始时间相同'],
        },
      ])
      return
    }
    onSave(buildPolicyPayload(policy, values))
  }

  const currentTrigger = watched?.trigger || policy.trigger || 'quota_exceeded'
  const isRecordOnly = currentTrigger === 'shared_access' && Boolean(watched?.record_only)

  return (
    <AppFormModal
      className="policy-strategy-modal"
      title={creating ? '新增防代理策略' : '编辑防代理策略'}
      open
      width={900}
      destroyOnHidden
      onCancel={onCancel}
      footer={
        <Space wrap className="policy-editor-footer">
          <Button onClick={onCancel}>返回列表</Button>
          {step > 0 && <Button onClick={() => setStep((current) => current - 1)}>上一步</Button>}
          {step < 2 ? (
            <Button type="primary" onClick={() => void next()}>
              下一步
            </Button>
          ) : (
            <Button type="primary" loading={saving} onClick={() => void finish()}>
              保存设置
            </Button>
          )}
        </Space>
      }
    >
      <div ref={stepRef}>
        <p className="policy-summary" role="status" aria-live="polite">
          <span className="policy-summary-label">策略摘要</span>
          {summary}
        </p>
        <Steps
          className="policy-editor-steps"
          current={step}
          responsive
          items={[
            { title: '基本信息与目标' },
            { title: '共享超限条件' },
            { title: '分级打击与延时处置' },
          ]}
        />
        <Form form={form} layout="vertical" className="policy-editor-form">
          <section
            className={step === 0 ? 'policy-editor-step is-active' : 'policy-editor-step'}
            aria-hidden={step !== 0}
          >
            <Typography.Title level={5}>基本信息</Typography.Title>
            <Form.Item
              name="name"
              label="策略名称"
              rules={[{ required: true, message: '请输入策略名称' }]}
            >
              <Input placeholder="例如：学生宿舍私接路由器分级治理" />
            </Form.Item>
            <AppFactBar
              items={[
                creating ? '新建策略默认停用，保存后可在列表中开启' : '策略启停开关在列表页管理',
                '命中条件和分级打击步骤均由本策略控制',
              ]}
            />
            <Form.Item name="trigger" label="触发方式" rules={[{ required: true }]}>
              <Select
                disabled={!creating}
                options={[
                  { value: 'shared_access', label: '共享上网风险（确认路由器 / 多终端共享）' },
                  { value: 'quota_exceeded', label: '终端配额超限（设备数上限）' },
                  { value: 'session_quota_exceeded', label: '认证会话配额超限（同时在线数上限）' },
                  { value: 'blacklist_hit', label: '黑名单命中（账号 / IP / MAC / 网段 / 组）' },
                  { value: 'explicit_proxy', label: '明确代理风险' },
                ]}
              />
            </Form.Item>
            {currentTrigger === 'shared_access' && (
              <Form.Item
                name="record_only"
                label="仅记录模式（观察期分级记账，不触发外部下发）"
                valuePropName="checked"
              >
                <Switch aria-label="仅记录模式" />
              </Form.Item>
            )}
            <Form.Item name="mode" label="执行模式" rules={[{ required: true }]}>
              <Select
                disabled={isRecordOnly}
                options={
                  currentTrigger === 'shared_access' || currentTrigger === 'explicit_proxy'
                    ? [
                        { value: 'observe', label: '观察模式（只记录、不实际执行）' },
                        { value: 'manual', label: '人工确认后执行' },
                      ]
                    : [
                        { value: 'observe', label: '观察模式（只记录、不实际执行）' },
                        { value: 'manual', label: '人工确认后执行' },
                        { value: 'automatic', label: '自动执行' },
                      ]
                }
              />
            </Form.Item>
            <Typography.Title level={5}>适用人群与范围</Typography.Title>
            <div className="policy-form-grid">
              <Form.Item name={['scope', 'products']} label="适用上网产品">
                <Select
                  mode="multiple"
                  loading={directoryLoading}
                  options={products}
                  placeholder="留空表示全部产品"
                />
              </Form.Item>
              <Form.Item
                name={['scope', 'groups']}
                label="适用用户组"
                extra={
                  groupDirectoryHasNames
                    ? undefined
                    : '如需显示用户组中文名称，请先在「认证与系统接入」同步校园网认证目录'
                }
              >
                <TreeSelect
                  multiple
                  loading={directoryLoading}
                  treeData={groupTree}
                  treeDefaultExpandAll
                  showSearch
                  allowClear
                  treeNodeFilterProp="title"
                  placeholder="留空表示全部用户组"
                />
              </Form.Item>
            </div>
            {directoryError ? (
              <p className="policy-directory-status" role="alert">
                <span>校园网认证目录读取失败：{directoryError}</span>
                {onRetryDirectory && (
                  <Button size="small" onClick={onRetryDirectory}>
                    重试
                  </Button>
                )}
              </p>
            ) : directoryEmpty ? (
              <div className="policy-directory-empty" role="status">
                <AppFactBar items={directoryWarnings} />
                <Link to="/settings/sources?tab=actions">去同步校园网认证目录</Link>
              </div>
            ) : null}
            <details className="policy-advanced-scope">
              <summary>按 VLAN、指定账号限定或配置豁免范围（可选）</summary>
              <div className="policy-form-grid">
                <Form.Item name={['scope', 'vlans']} label="指定 VLAN">
                  <Select
                    mode="tags"
                    options={vlans}
                    tokenSeparators={[',']}
                    placeholder="选择或输入 VLAN"
                  />
                </Form.Item>
                <Form.Item name={['scope', 'accounts']} label="指定账号">
                  <Select
                    mode="tags"
                    options={accounts}
                    tokenSeparators={[',']}
                    placeholder="选择或输入账号"
                  />
                </Form.Item>
                <Form.Item name={['exempt', 'groups']} label="豁免用户组">
                  <TreeSelect
                    multiple
                    loading={directoryLoading}
                    treeData={groupTree}
                    treeDefaultExpandAll
                    showSearch
                    allowClear
                    treeNodeFilterProp="title"
                    placeholder="命中这些用户组时不触发本策略"
                  />
                </Form.Item>
                <Form.Item name={['exempt', 'accounts']} label="豁免账号">
                  <Select
                    mode="tags"
                    options={accounts}
                    tokenSeparators={[',']}
                    placeholder="输入不参与本策略的账号"
                  />
                </Form.Item>
              </div>
            </details>
          </section>
          <section
            className={step === 1 ? 'policy-editor-step is-active' : 'policy-editor-step'}
            aria-hidden={step !== 1}
          >
            <Typography.Title level={5}>触发认定条件</Typography.Title>
            {currentTrigger === 'quota_exceeded' && (
              <>
                <Typography.Paragraph type="secondary">
                  同一账号下同时在线的设备数量或识别到的路由器数量，满足任意一项即判定超限
                </Typography.Paragraph>
                <div className="policy-condition-grid">
                  <Form.Item name={['limits', 'total']} label="总设备数超过（台）">
                    <InputNumber min={0} precision={0} />
                  </Form.Item>
                  <span className="policy-condition-or">或者</span>
                  <Form.Item name={['limits', 'pc']} label="电脑数超过（台）">
                    <InputNumber min={0} precision={0} />
                  </Form.Item>
                  <span className="policy-condition-or">或者</span>
                  <Form.Item name={['limits', 'mobile']} label="手机/平板超过（台）">
                    <InputNumber min={0} precision={0} />
                  </Form.Item>
                  <span className="policy-condition-or">或者</span>
                  <Form.Item name={['limits', 'router']} label="发现路由器超过（台）">
                    <InputNumber min={0} precision={0} />
                  </Form.Item>
                </div>
                <Alert
                  type="info"
                  showIcon
                  title="至少填写一项条件"
                  description="系统会自动去重同一设备的 IPv4/IPv6 地址，只统计有明确证据的在线终端和路由器。"
                />
              </>
            )}
            {currentTrigger === 'session_quota_exceeded' && (
              <div className="policy-form-grid">
                <Form.Item
                  name={['limits', 'sessions']}
                  label="同时在线认证会话数超过（个）"
                  rules={[{ required: true, message: '请填写同时在线会话上限' }]}
                >
                  <InputNumber min={1} precision={0} />
                </Form.Item>
              </div>
            )}
            {currentTrigger === 'shared_access' && (
              <Alert
                type="info"
                showIcon
                title="共享上网硬证据触发"
                description="仅当账号精确关联确认私接路由器或已核验多终端共享（IEEE 1905）且未命中白名单豁免时触发；勾选「仅记录模式」后按分级延时写入观察期记账流水，不实际外发处置。"
              />
            )}
            {currentTrigger === 'blacklist_hit' && (
              <Alert
                type="info"
                showIcon
                title="黑名单命中触发"
                description="当在线账号命中「黑名单」中处于生效状态的账号、IP、MAC、网段或用户组规则时触发本策略。"
              />
            )}
            {currentTrigger === 'explicit_proxy' && (
              <Alert
                type="info"
                showIcon
                title="明确代理协议触发"
                description="当检测到可信签名的明确代理协议流量并精确关联至在线账号时触发本策略（仅支持观察或人工确认模式）。"
              />
            )}
          </section>
          <section
            className={step === 2 ? 'policy-editor-step is-active' : 'policy-editor-step'}
            aria-hidden={step !== 2}
          >
            <Typography.Title level={5}>分级打击与延时处置</Typography.Title>
            <AppFactBar
              items={[
                '按需开启下方动作，可组成“先消息提醒 → 再带宽降速 → 再强制下线 → 最后封禁账号”的阶梯打击',
                '开启「消息提醒」或「带宽降速」后，后续更重动作可选择“提醒/降速满几次后升级”',
              ]}
            />
            <article className="policy-action-card">
              <Form.Item
                name={['actions', 'notify_enabled']}
                label="① 消息提醒"
                valuePropName="checked"
              >
                <Switch aria-label="消息提醒" />
              </Form.Item>
              {actions?.notify_enabled && (
                <div className="policy-action-fields">
                  <Form.Item
                    name={['actions', 'notify_channel_id']}
                    label="提醒消息通道"
                    extra={
                      <Space wrap size={8}>
                        <span>留空使用默认通道</span>
                        <Link to="/settings/notifications?tab=channels">去配置消息通道</Link>
                      </Space>
                    }
                  >
                    <Select
                      allowClear
                      placeholder="使用默认提醒通道"
                      options={(channels.data?.items || []).map((item) => ({
                        value: item.channel_id,
                        label: item.name,
                      }))}
                    />
                  </Form.Item>
                  <Form.Item
                    name={['actions', 'notify_template']}
                    label="提醒话术（可直接写正文或填模板名）"
                    rules={[{ required: true, message: '请填写提醒内容或模板名' }]}
                  >
                    <Input.TextArea
                      rows={3}
                      placeholder="例如：检测到您的校园网账号存在共享上网或私接路由器行为，请及时断开多余设备。"
                    />
                  </Form.Item>
                  <ActionDevice
                    name={['actions', 'notify_connector_id']}
                    action="notify"
                    connectors={connectors}
                    managedConnectorId={managedConnectorId}
                  />
                  <Form.Item
                    name={['actions', 'notify_after_seconds']}
                    label="首次提醒前等待"
                    rules={[{ required: true }]}
                  >
                    <DurationInput min={1} />
                  </Form.Item>
                  <Form.Item
                    name={['actions', 'notify_interval_seconds']}
                    label="重复提醒间隔"
                    rules={[{ required: true }]}
                  >
                    <DurationInput min={1} />
                  </Form.Item>
                </div>
              )}
            </article>
            <article className="policy-action-card">
              <Form.Item
                name={['actions', 'rate_limit_enabled']}
                label="② 带宽降速"
                valuePropName="checked"
              >
                <Switch aria-label="带宽降速" />
              </Form.Item>
              {actions?.rate_limit_enabled && (
                <>
                  {!connectors.some((connector) => connectorSupports(connector, 'rate_limit')) &&
                    connectors.some(
                      (connector) => connector.connector_type === 'srun4k' && connector.enabled,
                    ) && (
                      <Alert
                        type="info"
                        showIcon
                        title="深澜 4K 原生连接器暂不支持带宽降速"
                        description="仅记录模式下会正常写入降速记账流水；实际下发限速需配置支持限速动作的通用连接器。"
                      />
                    )}
                  <BasisFields prefix="rate_limit" />
                  <div className="policy-action-fields">
                    <Form.Item
                      name={['actions', 'rate_kbps']}
                      label="限速带宽（Kbps，1024 约 1Mbps）"
                      rules={[{ required: true }]}
                    >
                      <InputNumber min={64} precision={0} addonAfter="Kbps" />
                    </Form.Item>
                    <Form.Item
                      name={['actions', 'rate_duration_seconds']}
                      label="降速持续时长"
                      rules={[{ required: true }]}
                    >
                      <DurationInput min={1} />
                    </Form.Item>
                  </div>
                  <ActionDevice
                    name={['actions', 'rate_limit_connector_id']}
                    action="rate_limit"
                    connectors={connectors}
                    managedConnectorId={managedConnectorId}
                  />
                  <Form.Item name={['actions', 'rate_sync_notify']} valuePropName="checked">
                    <Checkbox>降速时同时发送消息提醒用户</Checkbox>
                  </Form.Item>
                </>
              )}
            </article>
            <article className="policy-action-card">
              <Form.Item
                name={['actions', 'disconnect_enabled']}
                label="③ 强制下线"
                valuePropName="checked"
              >
                <Switch aria-label="强制下线" />
              </Form.Item>
              {actions?.disconnect_enabled && (
                <>
                  <BasisFields prefix="disconnect" allowRate />
                  <ActionDevice
                    name={['actions', 'disconnect_connector_id']}
                    action="disconnect"
                    connectors={connectors}
                    managedConnectorId={managedConnectorId}
                  />
                  <Form.Item name={['actions', 'disconnect_sync_notify']} valuePropName="checked">
                    <Checkbox>下线时同时发送消息提醒用户</Checkbox>
                  </Form.Item>
                </>
              )}
            </article>
            <article className="policy-action-card">
              <Form.Item
                name={['actions', 'disable_enabled']}
                label="④ 封禁账号"
                valuePropName="checked"
              >
                <Switch aria-label="封禁账号" />
              </Form.Item>
              {actions?.disable_enabled && (
                <>
                  <BasisFields prefix="disable" allowRate />
                  <Form.Item
                    name={['actions', 'disable_duration_seconds']}
                    label="封禁时长"
                    rules={[{ required: true }]}
                  >
                    <DurationInput min={1} />
                  </Form.Item>
                  <ActionDevice
                    name={['actions', 'disable_connector_id']}
                    action="disable_account"
                    connectors={connectors}
                    managedConnectorId={managedConnectorId}
                  />
                  <Form.Item name={['actions', 'disable_sync_notify']} valuePropName="checked">
                    <Checkbox>封禁时同时发送消息提醒用户</Checkbox>
                  </Form.Item>
                </>
              )}
            </article>
            <article className="policy-action-card">
              <Typography.Title level={5}>延迟观察与错峰执行</Typography.Title>
              <div className="policy-action-fields">
                <Form.Item name="defer_observation_days" label="跨天延迟观察期">
                  <Select
                    options={[
                      { value: 0, label: '不延迟（当次命中即进入处置）' },
                      { value: 1, label: '延迟 1 天（跨天累计 2 个自然日复验）' },
                      { value: 2, label: '延迟 2 天（跨天累计 3 个自然日复验）' },
                      { value: 3, label: '延迟 3 天（跨天累计 4 个自然日复验）' },
                    ]}
                  />
                </Form.Item>
                <Form.Item label="错峰窗口快捷配置">
                  <Space wrap>
                    <Button
                      size="small"
                      onClick={() =>
                        form.setFieldValue('execution_window', {
                          start_minute: 23 * 60,
                          end_minute: 7 * 60,
                        })
                      }
                    >
                      夜间错峰（23:00–07:00）
                    </Button>
                    <Button
                      size="small"
                      onClick={() =>
                        form.setFieldValue('execution_window', {
                          start_minute: null,
                          end_minute: null,
                        })
                      }
                    >
                      全天执行
                    </Button>
                  </Space>
                </Form.Item>
                <Form.Item name={['execution_window', 'start_minute']} label="错峰开始时间">
                  <Select allowClear placeholder="全天（不错峰）" options={timeSlotOptions} />
                </Form.Item>
                <Form.Item name={['execution_window', 'end_minute']} label="错峰结束时间">
                  <Select allowClear placeholder="全天（不错峰）" options={timeSlotOptions} />
                </Form.Item>
              </div>
            </article>
            <article className="policy-action-card">
              <Typography.Title level={5}>允许执行时段与持续/恢复冷却</Typography.Title>
              <Typography.Paragraph type="secondary">
                留空表示全天生效。设置星期或时段后，仅在允许时段内参与策略评估与触发。
              </Typography.Paragraph>
              <div className="policy-action-fields">
                <Form.Item name={['scope', 'weekdays']} label="允许执行星期">
                  <Select
                    mode="multiple"
                    allowClear
                    placeholder="留空表示每天"
                    options={weekdayOptions}
                  />
                </Form.Item>
                <Form.Item name={['scope', 'start_minute']} label="开始时间">
                  <Select allowClear placeholder="全天（不限）" options={timeSlotOptions} />
                </Form.Item>
                <Form.Item name={['scope', 'end_minute']} label="结束时间">
                  <Select allowClear placeholder="全天（不限）" options={timeSlotOptions} />
                </Form.Item>
                <Form.Item
                  name="sustain_seconds"
                  label="持续观察时长"
                  extra="违规持续达到该时长后才进入策略触发"
                >
                  <DurationInput min={0} />
                </Form.Item>
                <Form.Item
                  name="recovery_seconds"
                  label="恢复观察时长"
                  extra="违规消失持续达到该时长后判定已恢复"
                >
                  <DurationInput min={0} />
                </Form.Item>
                <Form.Item
                  name="cooldown_seconds"
                  label="处置后冷却时间"
                  extra="处置或恢复后，冷却期内不重复触发"
                >
                  <DurationInput min={0} />
                </Form.Item>
              </div>
            </article>
          </section>
        </Form>
      </div>
    </AppFormModal>
  )
}
