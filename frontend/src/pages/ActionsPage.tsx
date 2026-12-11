import '../styles/pages/system.css'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  App as AntApp,
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Tag,
  Typography,
} from 'antd'

import { api } from '../shared/api/client'
import { NativeAccountPreview } from '../entities/evidence/NativeAccountPreview'
import { FourKDatabaseModal } from '../features/integrations/FourKDatabaseModal'
import { IdentityBridgePanel } from '../features/integrations/IdentityBridgePanel'
import { useActionConnectors, useSession } from '../shared/api/queries'
import type { ActionConnector } from '../shared/api/types'
import { can } from '../shared/auth/permissions'
import type { ColumnsType } from 'antd/es/table'
import {
  AppListHeader,
  AppListSection,
  AppPageHeader,
  AppTable,
  formatDateTime,
} from '../shared/ui'

type ConnectorForm = {
  connector_type: 'hmac'
  connector_id: string
  name: string
  endpoint_url: string
  secret?: string
  mode: 'shadow' | 'active'
  enabled: boolean
  action_mapping: string
}

export function ActionsPage({ embedded = false }: { embedded?: boolean } = {}) {
  const queryClient = useQueryClient()
  const connectors = useActionConnectors(true, true)
  const fourKIntegrations = useQuery({
    queryKey: ['srun4k-integrations'],
    queryFn: ({ signal }) => api.srun4KIntegrations(signal),
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    refetchInterval: false,
    retry: false,
  })
  const session = useSession()
  const canManage = can(session.data, 'integrations:write')
  const { message } = AntApp.useApp()
  const [editing, setEditing] = useState<ActionConnector | null | undefined>()
  const [saving, setSaving] = useState(false)
  const [previewConnector, setPreviewConnector] = useState<string>()
  const [fourKConnector, setFourKConnector] = useState<{ id?: string; host?: string }>()
  const [form] = Form.useForm<ConnectorForm>()
  const connectorData = connectors.data
  const readOnly = connectorData?.read_only !== false
  const canWrite = canManage && !readOnly
  const canConfigureSRun4K = canManage
  const fourKIntegration = fourKIntegrations.data?.items[0]
  const genericConnectors = (connectorData?.items ?? []).filter(
    (item) => item.connector_type !== 'srun4k',
  )
  const fourKAction = canConfigureSRun4K ? (
    <Button
      type="primary"
      disabled={fourKIntegrations.isLoading || fourKIntegrations.isError}
      onClick={() => {
        const legacyConnector = (connectorData?.items ?? []).find(
          (item) => item.connector_type === 'srun4k',
        )
        setFourKConnector(
          fourKIntegration
            ? { id: fourKIntegration.connector_id }
            : legacyConnector
              ? { id: legacyConnector.connector_id }
              : {},
        )
      }}
    >
      {fourKIntegration ? '编辑 4K 配置' : '配置 4K 接入'}
    </Button>
  ) : undefined
  const emergencyStopMutation = useMutation({
    mutationFn: (value: boolean) => api.emergencyStop(value),
    onSuccess: () => {
      void message.success('紧急停止状态已更新')
      void connectors.refetch()
    },
    onError: (error: Error) => {
      void message.error(error.message || '更新紧急停止状态失败')
    },
  })
  const openEditor = (item?: ActionConnector) => {
    setEditing(item ?? null)
  }
  useEffect(() => {
    if (editing === undefined) return
    form.resetFields()
    form.setFieldsValue({
      connector_type: 'hmac',
      connector_id: editing?.connector_id ?? '',
      name: editing?.name ?? '',
      endpoint_url: editing?.endpoint_url ?? '',
      secret: '',
      mode: editing?.mode ?? 'shadow',
      enabled: editing?.enabled ?? false,
      action_mapping: JSON.stringify(editing?.action_mapping ?? {}, null, 2),
    })
  }, [editing, form])
  const saveConnector = async () => {
    let value: ConnectorForm
    try {
      value = await form.validateFields()
    } catch (error) {
      if (error && typeof error === 'object' && 'errorFields' in error) return
      void message.error(error instanceof Error ? error.message : '表单校验失败')
      return
    }
    let mapping: Record<string, string>
    try {
      mapping = JSON.parse(value.action_mapping || '{}') as Record<string, string>
    } catch {
      void message.error('动作映射必须是合法 JSON')
      return
    }
    setSaving(true)
    try {
      await api.saveActionConnector({
        ...value,
        secret: value.secret,
        action_mapping: mapping,
        shadow_ready: editing?.shadow_ready ?? false,
        updated_at: editing?.updated_at ?? new Date().toISOString(),
      })
      void message.success('处置通道配置已保存')
      setEditing(undefined)
      void connectors.refetch()
    } catch (error) {
      void message.error(error instanceof Error ? error.message : '处置通道保存失败')
    } finally {
      setSaving(false)
    }
  }
  const toggleConnector = async (item: ActionConnector, enabled: boolean) => {
    try {
      await api.saveActionConnector({ ...item, enabled })
      void message.success(enabled ? '处置通道已启用' : '处置通道已停用')
      void connectors.refetch()
    } catch (error) {
      void message.error(error instanceof Error ? error.message : '处置通道状态更新失败')
    }
  }
  const connectorColumns: ColumnsType<ActionConnector> = [
    {
      title: '处置通道',
      key: 'name',
      width: 160,
      render: (_, item) => (
        <div className="connector-name">
          <strong>{item.name}</strong>
          {item.connector_type === 'srun4k' && <Tag>认证系统托管</Tag>}
        </div>
      ),
    },
    {
      title: '接口地址',
      dataIndex: 'endpoint_url',
      width: 210,
      onCell: () => ({ className: 'connector-endpoint-cell' }),
      render: (value: string) => (
        <span className="connector-endpoint" title={value}>
          {value}
        </span>
      ),
    },
    {
      title: '运行模式',
      key: 'mode',
      width: 250,
      onCell: () => ({ className: 'connector-mode-cell' }),
      render: (_, item) =>
        item.connector_type === 'srun4k' ? (
          <span className="connector-muted">认证系统托管通道，运行状态由认证接入配置维护</span>
        ) : (
          <div className="connector-mode">
            <span>{item.mode === 'active' ? '自动处置模式' : '观察模式（仅记录）'}</span>
            <span>
              {item.shadow_ready ? '已通过观察验证' : '观察验证中'} · 已复核{' '}
              {item.shadow_reviewed_count ?? 0}/{item.shadow_candidate_count ?? 0} · 准确率{' '}
              {Math.round((item.shadow_accuracy ?? 0) * 100)}%
            </span>
            {item.circuit_open_until && (
              <Tag color="red">异常暂停至 {formatDateTime(item.circuit_open_until)}</Tag>
            )}
          </div>
        ),
    },
    {
      title: '状态',
      key: 'enabled',
      width: 90,
      render: (_, item) =>
        canWrite && item.connector_type !== 'srun4k' ? (
          <Switch
            aria-label={`${item.name}启用状态`}
            checked={item.enabled}
            onChange={(value) => void toggleConnector(item, value)}
          />
        ) : (
          <Tag color={item.enabled ? 'green' : 'default'}>{item.enabled ? '启用' : '停用'}</Tag>
        ),
    },
    {
      title: '操作',
      key: 'action',
      width: 260,
      fixed: 'right',
      render: (_, item) =>
        canManage ? (
          <Space wrap>
            {item.connector_type === 'srun4k' && canConfigureSRun4K && (
              <Button onClick={() => setFourKConnector({ id: item.connector_id })}>
                配置接入通道
              </Button>
            )}
            <Button onClick={() => setPreviewConnector(item.connector_id)}>账号会话预览</Button>
            {canWrite && (
              <Button
                onClick={async () => {
                  try {
                    const result = await api.testActionConnector(item.connector_id)
                    void message.success(
                      result.identity_verified === false
                        ? '管理 API 连通与授权检查通过；完整身份清单尚未接通，暂不能处置'
                        : '连接检查通过，处置能力仍需单独验收',
                    )
                  } catch (error) {
                    void message.error(error instanceof Error ? error.message : '连通性测试失败')
                  }
                }}
              >
                连通测试
              </Button>
            )}
            {canWrite && item.connector_type !== 'srun4k' && (
              <Button onClick={() => openEditor(item)}>配置</Button>
            )}
          </Space>
        ) : null,
    },
  ]

  const fourKFooter = fourKIntegrations.isError ? (
    <p className="actions-inline-error" role="alert">
      4K 接入配置读取失败
    </p>
  ) : fourKIntegration ? (
    <div className="four-k-endpoint-summary margin-top-md">
      <span>
        授权数据库{' '}
        <Typography.Text className="four-k-endpoint-value">
          {fourKIntegration.authorization_database_host}
        </Typography.Text>
      </span>
      <span>
        在线清单 Redis{' '}
        <Typography.Text className="four-k-endpoint-value">
          {fourKIntegration.online_redis_host}
        </Typography.Text>
      </span>
      <span>
        产品/控制目录 Redis{' '}
        <Typography.Text className="four-k-endpoint-value">
          {fourKIntegration.catalog_redis_host}
        </Typography.Text>
      </span>
      <span>
        管理接口{' '}
        <Typography.Text className="four-k-endpoint-value">
          {fourKIntegration.northbound_api_host}
        </Typography.Text>
      </span>
      <span>
        接口授权 {fourKIntegration.authorization_ready ? '已验证' : '待验证'} · 校准周期{' '}
        {fourKIntegration.reconcile_interval_hours} 小时
      </span>
    </div>
  ) : null

  const showAdvancedEnforcement =
    genericConnectors.length > 0 || Boolean(connectorData?.global_stop)

  const content = (
    <>
      {!embedded && (
        <AppPageHeader
          title="认证接入"
          extra={readOnly ? <Tag>只读</Tag> : undefined}
        />
      )}
      <IdentityBridgePanel
        configSourceTag={
          fourKIntegration ? (
            <Tag color="blue">独立 4K 配置</Tag>
          ) : (
            <Tag>部署配置</Tag>
          )
        }
        extraActions={fourKAction}
        footer={fourKFooter}
      />
      <details
        className="actions-connector-section margin-top-md surface"
        open={showAdvancedEnforcement}
      >
        <summary className="actions-advanced-summary">
          <span>外部处置联动与紧急停止（高级）</span>
          <Space size={8} wrap>
            {readOnly && <Tag>观察期只读</Tag>}
            {connectorData?.global_stop && <Tag color="red">已紧急停止</Tag>}
            {genericConnectors.length > 0 && <Tag>{genericConnectors.length} 个通道</Tag>}
          </Space>
        </summary>
        <div className="actions-advanced-body">
          <AppListHeader
            title="外部处置通道（下线/限速/封禁）"
            count={`${genericConnectors.length} 个`}
            actions={
              <Space className="actions-mode-controls" wrap>
                {connectorData && canWrite && (
                  <Space>
                    <Typography.Text>全局紧急停止</Typography.Text>
                    <Popconfirm
                      title={
                        connectorData.global_stop
                          ? '确认解除全局紧急停止？'
                          : '确认开启全局紧急停止？开启后将暂停所有自动处置动作。'
                      }
                      okText="确认"
                      cancelText="取消"
                      disabled={emergencyStopMutation.isPending}
                      onConfirm={() => {
                        emergencyStopMutation.mutate(!connectorData.global_stop)
                      }}
                    >
                      <Switch
                        checked={connectorData.global_stop}
                        loading={emergencyStopMutation.isPending}
                      />
                    </Popconfirm>
                  </Space>
                )}
                {canWrite && <Button onClick={() => openEditor()}>新增外部处置通道</Button>}
              </Space>
            }
          />
          <AppListSection
            isError={connectors.isError}
            errorTitle="处置通道状态读取失败"
            isLoading={connectors.isLoading}
            loadingRows={3}
            isEmpty={!genericConnectors.length}
            emptyText="暂未配置外部处置通道"
          >
            <AppTable
              rowKey="connector_id"
              columns={connectorColumns}
              dataSource={genericConnectors}
              scroll={{ x: 960 }}
            />
          </AppListSection>
        </div>
      </details>
      {fourKConnector && (
        <FourKDatabaseModal
          key={fourKConnector.id || 'new'}
          connectorId={fourKConnector.id}
          initialHost={fourKConnector.host}
          onSaved={() => {
            void connectors.refetch()
            void fourKIntegrations.refetch()
            void queryClient.invalidateQueries({ queryKey: ['identity-bridge'] })
          }}
          onClose={() => setFourKConnector(undefined)}
        />
      )}
      <Modal
        title="账号会话预览"
        open={Boolean(previewConnector)}
        footer={null}
        onCancel={() => setPreviewConnector(undefined)}
        destroyOnHidden
      >
        {previewConnector && (
          <NativeAccountPreview key={previewConnector} connectorId={previewConnector} />
        )}
      </Modal>
      <Modal
        className="connector-editor-modal"
        title={editing ? '编辑外部处置通道' : '新增外部处置通道'}
        open={editing !== undefined}
        confirmLoading={saving}
        onCancel={() => setEditing(undefined)}
        onOk={() => void saveConnector()}
        destroyOnHidden
        forceRender
      >
        <Form form={form} layout="vertical">
          <Form.Item name="connector_type" label="通道类型" rules={[{ required: true }]}>
            <Select options={[{ value: 'hmac', label: '标准签名接口' }]} />
          </Form.Item>
          <Form.Item name="connector_id" label="通道标识" rules={[{ required: true }]}>
            <Input disabled={Boolean(editing)} />
          </Form.Item>
          <Form.Item name="name" label="通道名称" rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item
            name="endpoint_url"
            label="接口地址"
            rules={[{ required: true }, { type: 'url' }]}
          >
            <Input />
          </Form.Item>
          <Form.Item
            name="secret"
            label={editing ? '接口签名密钥（留空保持不变）' : '接口签名密钥'}
            rules={editing ? [] : [{ required: true, min: 16 }]}
          >
            <Input.Password />
          </Form.Item>
          <Form.Item name="mode" label="运行模式">
            <Select
              options={[
                { value: 'shadow', label: '观察模式（仅记录）' },
                {
                  value: 'active',
                  label: '自动处置模式（需通过七天观察验收）',
                  disabled: !editing?.shadow_ready,
                },
              ]}
            />
          </Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked">
            <Switch />
          </Form.Item>
          <Form.Item name="action_mapping" label="动作参数配置">
            <Input.TextArea rows={5} />
          </Form.Item>
        </Form>
      </Modal>
    </>
  )
  return embedded ? (
    <div className="actions-page">{content}</div>
  ) : (
    <main className="page actions-page">{content}</main>
  )
}
