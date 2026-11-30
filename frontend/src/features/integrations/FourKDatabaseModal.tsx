import { formatDateTime } from '../../shared/ui'
import { useContext, useEffect, useState } from 'react'
import { QueryClientContext } from '@tanstack/react-query'
import { Button, Descriptions, Form, Input, InputNumber, Modal, Space, Spin } from 'antd'

import { api, ApiError } from '../../shared/api/client'
import type {
  SRun4KIntegration,
  SRun4KIntegrationRequest,
  SRun4KSyncResult,
  SRun4KTestResult,
} from '../../shared/api/types'

type ConnectionForm = SRun4KIntegrationRequest

const channelLabels: Record<string, string> = {
  authorization_database: '授权数据库',
  online_redis: '在线清单 Redis',
  catalog_redis: '产品/控制目录 Redis',
  event_redis: '上下线事件 Redis',
  northbound_api: '北向 API',
  event_channel: '事件消费状态',
}

function stateLabel(value?: string) {
  if (value === 'healthy') return '正常'
  if (value === 'failed' || value === 'interrupted') return '连接失败'
  if (value === 'pending') return '待测试'
  if (value === 'waiting') return '等待事件通道接入'
  return ''
}

function channelItems(channels?: Record<string, string>) {
  if (!channels) return []
  return Object.entries(channelLabels)
    .filter(([key]) => channels[key])
    .map(([key, label]) => ({ key, label, children: stateLabel(channels[key]) }))
}

export function FourKDatabaseModal({
  connectorId,
  initialHost,
  onClose,
  onSaved,
}: {
  connectorId?: string
  initialHost?: string
  onClose: () => void
  onSaved?: () => void
}) {
  const [form] = Form.useForm<ConnectionForm>()
  const queryClient = useContext(QueryClientContext)
  const bridgeSnapshot = queryClient?.getQueryData<{
    config?: { event_source_mode?: string }
  }>(['identity-bridge'])
  const isRadiusAudit = bridgeSnapshot?.config?.event_source_mode === 'radius_audit'
  const canEnterCredentials =
    window.location.protocol === 'https:' ||
    ['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname)
  const watched = Form.useWatch([], form) as ConnectionForm | undefined
  const [integration, setIntegration] = useState<SRun4KIntegration>()
  const [check, setCheck] = useState<SRun4KTestResult>()
  const [sync, setSync] = useState<SRun4KSyncResult>()
  const [loading, setLoading] = useState(Boolean(connectorId))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const onlineChanged = Boolean(
    integration &&
    watched?.online_redis_host?.trim() &&
    watched.online_redis_host.trim() !== integration.online_redis_host,
  )
  const credentialsChanged = Object.values(watched?.credentials ?? {}).some(Boolean)
  const endpointChanged = Boolean(
    integration &&
    watched &&
    (watched.authorization_database_host !== integration.authorization_database_host ||
      watched.online_redis_host !== integration.online_redis_host ||
      watched.catalog_redis_host !== integration.catalog_redis_host ||
      watched.event_redis_host !== integration.event_redis_host ||
      watched.northbound_api_host !== integration.northbound_api_host ||
      credentialsChanged),
  )

  useEffect(() => {
    let active = true
    const initial = initialHost
      ? {
          authorization_database_host: initialHost,
          online_redis_host: initialHost,
          catalog_redis_host: initialHost,
          northbound_api_host: initialHost,
        }
      : {}
    form.setFieldsValue({ ...initial, reconcile_interval_hours: 6 })
    if (!connectorId)
      return () => {
        active = false
      }
    api
      .srun4KIntegration(connectorId)
      .then((value) => {
        if (!active) return
        setIntegration(value)
        form.setFieldsValue({
          authorization_database_host: value.authorization_database_host,
          online_redis_host: value.online_redis_host,
          catalog_redis_host: value.catalog_redis_host,
          event_redis_host: value.event_redis_host,
          northbound_api_host: value.northbound_api_host,
          reconcile_interval_hours: value.reconcile_interval_hours,
        })
      })
      .catch((reason) => {
        if (!active || (reason instanceof ApiError && reason.status === 404)) return
        setError(reason instanceof Error ? reason.message : '4K接入读取失败')
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [connectorId, form, initialHost])

  const save = async (synchronize: boolean) => {
    const value = await form.validateFields().catch(() => undefined)
    if (!value) return
    const { credentials, ...addresses } = value
    const request =
      canEnterCredentials && Object.values(credentials ?? {}).some(Boolean)
        ? { ...addresses, credentials }
        : addresses
    setBusy(true)
    setError('')
    setCheck(undefined)
    setSync(undefined)
    let savedId: string | undefined
    try {
      const saved = connectorId
        ? await api.updateSRun4KIntegration(connectorId, request)
        : await api.createSRun4KIntegration(request)
      setIntegration(saved)
      form.setFieldsValue({
        credentials: {
          database_username: '',
          database_password: '',
          redis_password: '',
          northbound_certificate: '',
        },
      })
      savedId = saved.connector_id
      onSaved?.()
      const tested = await api.testSRun4KIntegration(saved.connector_id)
      setCheck(tested)
      if (synchronize) {
        const result = await api.syncSRun4KIntegration(saved.connector_id)
        setSync(result)
        setIntegration(await api.srun4KIntegration(saved.connector_id))
        setCheck(undefined)
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '4K接入检查或同步失败')
      if (savedId) {
        setCheck(undefined)
        try {
          setIntegration(await api.srun4KIntegration(savedId))
        } catch {
          /* Keep the operation error when refreshing also fails. */
        }
      }
    } finally {
      setBusy(false)
    }
  }

  const refreshAuthorization = async () => {
    if (!integration) return
    setBusy(true)
    setError('')
    try {
      setIntegration(await api.refreshSRun4KAuthorization(integration.connector_id))
      onSaved?.()
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '北向授权刷新失败')
    } finally {
      setBusy(false)
    }
  }

  const channels = check?.channels ?? integration?.channels
  const eventState = channels?.event_channel ?? integration?.event_channel_state

  return (
    <Modal
      className="four-k-database-modal"
      title="深澜 4K 接入"
      open
      onCancel={onClose}
      destroyOnHidden
      footer={
        <Space wrap className="four-k-database-actions">
          <Button onClick={onClose}>关闭</Button>
          {integration && (
            <Button
              disabled={loading || endpointChanged}
              loading={busy}
              onClick={() => void refreshAuthorization()}
            >
              刷新北向授权
            </Button>
          )}
          <Button disabled={loading} loading={busy} onClick={() => void save(false)}>
            保存并测试
          </Button>
          <Button type="primary" disabled={loading} loading={busy} onClick={() => void save(true)}>
            保存并立即同步
          </Button>
        </Space>
      }
    >
      <div className="four-k-database-content">
        {(eventState !== 'healthy' || onlineChanged) && (
          <div className="four-k-form-status" role="status">
            {eventState !== 'healthy' && <span className="is-warning">上下线事件通道待验收</span>}
            {onlineChanged && <span>在线清单地址已修改，保存后重新建立身份来源</span>}
          </div>
        )}
        {error && (
          <p className="actions-inline-error" role="alert">
            {error}
          </p>
        )}
        {loading && <Spin />}
        <Form
          className={`four-k-database-form${loading ? ' is-loading' : ''}`}
          form={form}
          layout="vertical"
          initialValues={{ reconcile_interval_hours: 6 }}
          onValuesChange={() => {
            setCheck(undefined)
            setSync(undefined)
          }}
        >
          <Form.Item
            name="authorization_database_host"
            label="授权数据库地址"
            rules={[
              { required: true, message: '请输入授权数据库地址' },
              { pattern: /^[a-zA-Z0-9.:[\]-]+$/, message: '请输入有效的IP或主机名' },
            ]}
          >
            <Input placeholder="MySQL 主机或 IP" />
          </Form.Item>
          <Form.Item
            name="online_redis_host"
            label="在线清单 Redis 地址"
            rules={[
              { required: true, message: '请输入在线清单 Redis 地址' },
              { pattern: /^[a-zA-Z0-9.:[\]-]+$/, message: '请输入有效的IP或主机名' },
            ]}
          >
            <Input placeholder="在线用户清单所在主机" />
          </Form.Item>
          <Form.Item
            name="catalog_redis_host"
            label="产品/控制目录 Redis 地址"
            rules={[
              { required: true, message: '请输入产品/控制目录 Redis 地址' },
              { pattern: /^[a-zA-Z0-9.:[\]-]+$/, message: '请输入有效的IP或主机名' },
            ]}
          >
            <Input placeholder="产品与控制目录所在主机" />
          </Form.Item>
          {!isRadiusAudit && (
            <Form.Item
              name="event_redis_host"
              label="上下线事件 Redis 地址（可选，已切 RADIUS 审计时留空）"
              rules={[{ pattern: /^[a-zA-Z0-9.:[\]-]+$/, message: '请输入有效的IP或主机名' }]}
            >
              <Input placeholder="未启用 RADIUS 流控审计时填写" />
            </Form.Item>
          )}
          <Form.Item
            name="northbound_api_host"
            label="北向 API 地址"
            rules={[
              { required: true, message: '请输入北向 API 地址' },
              { pattern: /^[a-zA-Z0-9.:[\]-]+$/, message: '请输入有效的IP或主机名' },
            ]}
          >
            <Input placeholder="北向接口主机或 IP" />
          </Form.Item>
          <Form.Item name="reconcile_interval_hours" label="全量校准周期（小时）">
            <InputNumber min={1} max={168} precision={0} />
          </Form.Item>
          {!canEnterCredentials && (
            <p className="four-k-form-wide" role="status">
              通过 HTTPS 或本机 SSH 隧道打开此页即可填写凭据。
            </p>
          )}
          <Form.Item
            name={['credentials', 'database_username']}
            label="授权数据库只读账号"
            dependencies={[['credentials', 'database_password']]}
            rules={[
              ({ getFieldValue }) => ({
                validator: (_, value: string | undefined) =>
                  !getFieldValue(['credentials', 'database_password']) || value?.trim()
                    ? Promise.resolve()
                    : Promise.reject(new Error('请输入只读账号')),
              }),
            ]}
          >
            <Input disabled={!canEnterCredentials} maxLength={128} autoComplete="off" />
          </Form.Item>
          <Form.Item
            name={['credentials', 'database_password']}
            label="授权数据库密码"
            dependencies={[['credentials', 'database_username']]}
            rules={[
              ({ getFieldValue }) => ({
                validator: (_, value: string | undefined) =>
                  !getFieldValue(['credentials', 'database_username'])?.trim() || value
                    ? Promise.resolve()
                    : Promise.reject(new Error('请输入授权数据库密码')),
              }),
            ]}
          >
            <Input.Password
              disabled={!canEnterCredentials}
              maxLength={4096}
              autoComplete="new-password"
              placeholder={
                integration?.credentials?.database_configured ? '已配置，留空沿用' : undefined
              }
            />
          </Form.Item>
          <Form.Item name={['credentials', 'redis_password']} label="Redis 接入密码">
            <Input.Password
              disabled={!canEnterCredentials}
              maxLength={4096}
              autoComplete="new-password"
              placeholder={
                integration?.credentials?.redis_configured ? '已配置，留空沿用' : undefined
              }
            />
          </Form.Item>
          <Form.Item
            name={['credentials', 'northbound_certificate']}
            label="北向服务端证书 PEM"
            className="four-k-form-wide"
          >
            <Input.TextArea
              disabled={!canEnterCredentials}
              rows={3}
              maxLength={65536}
              placeholder={
                integration?.credentials?.certificate_configured
                  ? '已配置，留空沿用'
                  : '选填；留空默认忽略北向 HTTPS 证书校验'
              }
            />
          </Form.Item>
        </Form>
        {integration && (
          <div className="four-k-authorization-state">
            <span>北向授权</span>
            <strong>{integration.authorization_ready ? '已验证' : '待验证'}</strong>
            {integration.authorization_refreshed_at && (
              <small>最近刷新 {formatDateTime(integration.authorization_refreshed_at)}</small>
            )}
          </div>
        )}
        {!endpointChanged && channels && (
          <Descriptions
            className="four-k-database-result"
            column={1}
            size="small"
            title="通道状态"
            items={channelItems(channels)}
          />
        )}
        {check && (
          <Descriptions
            className="four-k-database-result"
            column={1}
            size="small"
            title="连接测试"
            items={[{ key: 'online', label: '在线用户数量', children: check.online_total }]}
          />
        )}
        {sync && (
          <Descriptions
            className="four-k-sync-summary"
            column={1}
            size="small"
            title="最近同步摘要"
            items={[
              {
                key: 'identity',
                label: '身份关联',
                children: `${sync.identity_accounts}个账号 / ${sync.identity_sessions}个会话 / ${sync.address_records}个地址`,
              },
              {
                key: 'catalog',
                label: '匹配目录',
                children: `${sync.products}个产品 / ${sync.groups}个用户组 / ${sync.controls}个来源控制策略`,
              },
            ]}
          />
        )}
        {!endpointChanged && !sync && integration?.last_synced_at && (
          <Descriptions
            className="four-k-sync-summary"
            column={1}
            size="small"
            title="最近同步摘要"
            items={[
              {
                key: 'time',
                label: '同步时间',
                children: formatDateTime(integration.last_synced_at),
              },
              {
                key: 'identity',
                label: '身份关联',
                children: `${integration.identity_accounts}个账号 / ${integration.identity_sessions}个会话`,
              },
              {
                key: 'catalog',
                label: '匹配目录',
                children: `${integration.products}个产品 / ${integration.groups}个用户组 / ${integration.controls}个来源控制策略`,
              },
            ]}
          />
        )}
      </div>
    </Modal>
  )
}
