import { useMemo, useState } from 'react'
import {
  ApiOutlined,
  CopyOutlined,
  DeleteOutlined,
  DownloadOutlined,
  HistoryOutlined,
  KeyOutlined,
  PlusOutlined,
  ReloadOutlined,
  RobotOutlined,
  SearchOutlined,
  StopOutlined,
} from '@ant-design/icons'
import {
  App,
  Button,
  Checkbox,
  Descriptions,
  Input,
  Modal,
  Popconfirm,
  Segmented,
  Select,
  Space,
  Table,
  Tabs,
  Tag,
  Typography,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'

import { api } from '../shared/api/client'
import {
  useApiTokenCallLogs,
  useApiTokens,
  useCreateApiToken,
  useDeleteApiToken,
  useRevokeApiToken,
  useSession,
} from '../shared/api/queries'
import type {
  APITokenCallLog,
  APITokenRecord,
  OpenAccountRouterStatusResponse,
  OpenIPRouterStatusResponse,
} from '../shared/api/types'
import { can } from '../shared/auth/permissions'
import { AppListHeader, copyTextToClipboard, formatDateTime } from '../shared/ui'
import { Notice } from '../shared/ui/Notice'
import '../styles/pages/open-api.css'

type QueryMode = 'ip' | 'account'
type McpClientKind = 'http' | 'cursor' | 'dify'

const SCOPE_OPTIONS = [
  { label: '开放查询 API（open-api:read）', value: 'open-api:read' as const },
  { label: 'MCP 只读服务（mcp:read）', value: 'mcp:read' as const },
]

const SCOPE_LABELS: Record<string, { label: string; color: string }> = {
  'open-api:read': { label: '开放查询 API', color: 'blue' },
  'mcp:read': { label: 'MCP 服务', color: 'purple' },
}

const TOKEN_STATUS_META: Record<APITokenRecord['status'], { label: string; color: string }> = {
  active: { label: '生效中', color: 'green' },
  expired: { label: '已过期', color: 'gold' },
  revoked: { label: '已吊销', color: 'default' },
}

const VERDICT_META: Record<'confirmed' | 'suspected' | 'none', { label: string; color: string }> = {
  confirmed: { label: '已确认', color: 'red' },
  suspected: { label: '疑似线索', color: 'gold' },
  none: { label: '未发现', color: 'default' },
}

const OPEN_API_ENDPOINTS = [
  {
    key: 'by-ip',
    method: 'GET',
    path: '/api/v1/open/router-status/by-ip',
    purpose: '按单个 IP 查询当前与近 N 天是否使用路由器或共享代理',
    params: 'ip（必填）, days（1–30，默认 7）',
  },
  {
    key: 'by-account',
    method: 'GET',
    path: '/api/v1/open/router-status/by-account',
    purpose: '按认证账号聚合查询名下全部在线与近期设备判定',
    params: 'account_id（必填）, days（1–30，默认 7）',
  },
  {
    key: 'batch',
    method: 'POST',
    path: '/api/v1/open/router-status/batch',
    purpose: '批量核查多个 IP 或认证账号（单次合计最多 100 个）',
    params: 'JSON: { ips, account_ids, days }',
  },
  {
    key: 'routers',
    method: 'GET',
    path: '/api/v1/open/routers',
    purpose: '分页拉取已确认/疑似路由器或共享代理名单',
    params: 'verdict, category, online_only, days, q, page, limit',
  },
]

const MCP_TOOLS_CATALOG = [
  {
    key: 'check_ip_router_status',
    name: 'check_ip_router_status',
    summary: '查询指定 IP 当前及近 N 天是否使用路由器或共享代理',
    params: 'ip（必填）, days',
  },
  {
    key: 'check_account_router_status',
    name: 'check_account_router_status',
    summary: '查询指定认证账号名下全部在线与近期终端的路由器/共享判定',
    params: 'account_id（必填）, days',
  },
  {
    key: 'batch_check_router_status',
    name: 'batch_check_router_status',
    summary: '批量核查最多 100 个 IP 或认证账号',
    params: 'ips[], account_ids[], days',
  },
  {
    key: 'list_router_devices',
    name: 'list_router_devices',
    summary: '按条件筛选并分页拉取已确认/疑似路由器与共享名单',
    params: 'verdict, category, online_only, q, limit',
  },
  {
    key: 'get_device_profile',
    name: 'get_device_profile',
    summary: '查询终端识别档案、历史账号与 IP、接入位置及协议指纹',
    params: 'endpoint_id / ip / mac',
  },
  {
    key: 'get_ip_shared_evidence',
    name: 'get_ip_shared_evidence',
    summary: '查询指定 IP 的共享风险摘要与底层证据时间线',
    params: 'ip（必填）, limit',
  },
  {
    key: 'get_overview_summary',
    name: 'get_overview_summary',
    summary: '查询当前认证在线 IP 总数、风险分布、异常行为与案件态势',
    params: '无',
  },
  {
    key: 'list_behavior_anomalies',
    name: 'list_behavior_anomalies',
    summary: '检索近期异常上网行为告警（被控外连、挖矿/木马、违规占网等）',
    params: 'q, category, severity, status, limit',
  },
  {
    key: 'violation_tools',
    name: 'list_violation_cases / get_violation_case / get_violation_timeline / list_violation_observations',
    summary: '查询违规观察案件、观察时间线与拟提醒记录（向下兼容）',
    params: 'account_id / case_id',
  },
]

function getServerOrigin(): string {
  if (typeof window !== 'undefined' && window.location?.origin) {
    return window.location.origin
  }
  return 'http://127.0.0.1:8088'
}

export function OpenApiPage() {
  const session = useSession()
  const canManageTokens = can(session.data, 'users:manage')
  const tokensQuery = useApiTokens(canManageTokens)
  const createToken = useCreateApiToken()
  const revokeToken = useRevokeApiToken()
  const deleteToken = useDeleteApiToken()
  const { message: messageApi } = App.useApp()

  const [createOpen, setCreateOpen] = useState(false)
  const [tokenName, setTokenName] = useState('')
  const [tokenDesc, setTokenDesc] = useState('')
  const [tokenScopes, setTokenScopes] = useState<Array<'open-api:read' | 'mcp:read'>>([
    'open-api:read',
    'mcp:read',
  ])
  const [expiresInDays, setExpiresInDays] = useState<number>(0)
  const [revealedPlainToken, setRevealedPlainToken] = useState<{
    name: string
    plain: string
  } | null>(null)

  const [queryMode, setQueryMode] = useState<QueryMode>('ip')
  const [queryValue, setQueryValue] = useState('')
  const [queryDays, setQueryDays] = useState<number>(7)
  const [queryLoading, setQueryLoading] = useState(false)
  const [queryError, setQueryError] = useState<string | null>(null)
  const [ipResult, setIpResult] = useState<OpenIPRouterStatusResponse | null>(null)
  const [accountResult, setAccountResult] = useState<OpenAccountRouterStatusResponse | null>(null)

  const [mcpClientKind, setMcpClientKind] = useState<McpClientKind>('http')
  const [logTokenFilter, setLogTokenFilter] = useState<string>('')
  const callLogsQuery = useApiTokenCallLogs(logTokenFilter, canManageTokens)

  const origin = useMemo(() => getServerOrigin(), [])
  const mcpEndpoint = `${origin}/api/v1/mcp`

  const curlSample = useMemo(() => {
    const trimmed = queryValue.trim()
    if (queryMode === 'ip') {
      const target = trimmed || '10.133.3.149'
      return `curl -sS \\\n  -H "Authorization: Bearer <API_TOKEN>" \\\n  "${origin}/api/v1/open/router-status/by-ip?ip=${encodeURIComponent(target)}&days=${queryDays}"`
    }
    const target = trimmed || '416100260049'
    return `curl -sS \\\n  -H "Authorization: Bearer <API_TOKEN>" \\\n  "${origin}/api/v1/open/router-status/by-account?account_id=${encodeURIComponent(target)}&days=${queryDays}"`
  }, [origin, queryDays, queryMode, queryValue])

  const mcpConfigSnippet = useMemo(() => {
    if (mcpClientKind === 'cursor') {
      return JSON.stringify(
        {
          mcpServers: {
            'proxy-sentinel': {
              url: mcpEndpoint,
              headers: {
                Authorization: 'Bearer ps_live_替换为你的Token',
              },
            },
          },
        },
        null,
        2,
      )
    }
    if (mcpClientKind === 'dify') {
      return JSON.stringify(
        {
          server_url: mcpEndpoint,
          transport: 'streamable_http',
          headers: {
            Authorization: 'Bearer ps_live_替换为你的Token',
          },
        },
        null,
        2,
      )
    }
    return JSON.stringify(
      {
        mcpServers: {
          'proxy-sentinel': {
            type: 'http',
            url: mcpEndpoint,
            headers: {
              Authorization: 'Bearer ps_live_替换为你的Token',
            },
          },
        },
      },
      null,
      2,
    )
  }, [mcpClientKind, mcpEndpoint])

  async function handleCopy(text: string, label: string) {
    const ok = await copyTextToClipboard(text)
    if (ok) {
      messageApi.success(`${label}已复制`)
    } else {
      messageApi.warning('复制失败，请手动选中复制')
    }
  }

  async function handleCreateToken() {
    const name = tokenName.trim()
    if (!name) {
      messageApi.warning('请填写 Token 名称')
      return
    }
    if (tokenScopes.length === 0) {
      messageApi.warning('请至少选择一个权限作用域')
      return
    }
    try {
      const resp = await createToken.mutateAsync({
        name,
        description: tokenDesc.trim() || undefined,
        scopes: tokenScopes,
        expires_in_days: expiresInDays,
      })
      setCreateOpen(false)
      setTokenName('')
      setTokenDesc('')
      setExpiresInDays(0)
      setRevealedPlainToken({ name: resp.token.name, plain: resp.plain_token })
      messageApi.success('API Token 已签发')
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '签发 API Token 失败')
    }
  }

  async function handleRevokeToken(tokenId: string) {
    try {
      await revokeToken.mutateAsync(tokenId)
      messageApi.success('API Token 已吊销')
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '吊销失败')
    }
  }

  async function handleDeleteToken(tokenId: string) {
    try {
      await deleteToken.mutateAsync(tokenId)
      messageApi.success('记录已删除')
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '删除失败')
    }
  }

  async function handleRunLiveQuery() {
    const target = queryValue.trim()
    if (!target) {
      messageApi.warning(queryMode === 'ip' ? '请输入待查询 IP 地址' : '请输入待查询认证账号')
      return
    }
    setQueryLoading(true)
    setQueryError(null)
    setIpResult(null)
    setAccountResult(null)
    try {
      if (queryMode === 'ip') {
        const data = await api.openRouterStatusByIP(target, queryDays)
        setIpResult(data)
      } else {
        const data = await api.openRouterStatusByAccount(target, queryDays)
        setAccountResult(data)
      }
    } catch (err) {
      setQueryError(err instanceof Error ? err.message : '试查失败')
    } finally {
      setQueryLoading(false)
    }
  }

  function handleDownloadDoc(kind: 'guide' | 'openapi') {
    const path =
      kind === 'guide' ? '/api/v1/open/docs/guide.md' : '/api/v1/open/docs/openapi.yaml'
    window.open(path, '_blank', 'noopener,noreferrer')
  }

  const tokenColumns: ColumnsType<APITokenRecord> = [
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      render: (value: string, record) => (
        <div className="open-api-stack">
          <Typography.Text strong>{value}</Typography.Text>
          {record.description ? (
            <Typography.Text type="secondary">{record.description}</Typography.Text>
          ) : null}
        </div>
      ),
    },
    {
      title: '密钥前缀',
      dataIndex: 'token_prefix',
      key: 'token_prefix',
      render: (value: string) => <code className="open-api-endpoint-code">{value}</code>,
    },
    {
      title: '权限作用域',
      dataIndex: 'scopes',
      key: 'scopes',
      render: (scopes: string[]) => (
        <Space wrap size={4}>
          {scopes.map((scope) => {
            const meta = SCOPE_LABELS[scope] ?? { label: scope, color: 'default' }
            return (
              <Tag key={scope} color={meta.color}>
                {meta.label}
              </Tag>
            )
          })}
        </Space>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      render: (status: APITokenRecord['status']) => {
        const meta = TOKEN_STATUS_META[status] ?? { label: status, color: 'default' }
        return <Tag color={meta.color}>{meta.label}</Tag>
      },
    },
    {
      title: '最近使用',
      key: 'last_used',
      render: (_, record) =>
        record.last_used_at ? (
          <div className="open-api-stack">
            <span>{formatDateTime(record.last_used_at)}</span>
            {record.last_used_ip ? (
              <Typography.Text type="secondary">{record.last_used_ip}</Typography.Text>
            ) : null}
          </div>
        ) : (
          <Typography.Text type="secondary">—</Typography.Text>
        ),
    },
    {
      title: '累计调用 / 异常',
      key: 'usage_stats',
      width: 150,
      render: (_, record) => (
        <Space size={6}>
          <span>{record.total_requests}</span>
          {record.error_requests > 0 ? (
            <Tag color="gold">{record.error_requests} 异常</Tag>
          ) : (
            <Typography.Text type="secondary">0 异常</Typography.Text>
          )}
        </Space>
      ),
    },
    {
      title: '到期时间',
      dataIndex: 'expires_at',
      key: 'expires_at',
      render: (value?: string) => (value ? formatDateTime(value) : '长期有效'),
    },
    {
      title: '操作',
      key: 'actions',
      width: 140,
      render: (_, record) => (
        <Space size={4}>
          {record.status === 'active' ? (
            <Popconfirm
              title="吊销后外部调用将立即返回 401，确认吊销？"
              okText="确认吊销"
              cancelText="取消"
              onConfirm={() => void handleRevokeToken(record.token_id)}
            >
              <Button size="small" icon={<StopOutlined />} danger>
                吊销
              </Button>
            </Popconfirm>
          ) : (
            <Popconfirm
              title="确认删除该失效记录？"
              okText="删除"
              cancelText="取消"
              onConfirm={() => void handleDeleteToken(record.token_id)}
            >
              <Button size="small" icon={<DeleteOutlined />}>
                删除
              </Button>
            </Popconfirm>
          )}
        </Space>
      ),
    },
  ]

  const activeResult = ipResult ?? accountResult

  return (
    <div className="open-api-page">
      <AppListHeader
        title="开放接口与 MCP"
        actions={
          <Space wrap>
            <Button icon={<DownloadOutlined />} onClick={() => handleDownloadDoc('guide')}>
              下载接入文档 (.md)
            </Button>
            <Button icon={<DownloadOutlined />} onClick={() => handleDownloadDoc('openapi')}>
              下载 OpenAPI (.yaml)
            </Button>
            {canManageTokens ? (
              <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreateOpen(true)}>
                新建 API Token
              </Button>
            ) : null}
          </Space>
        }
      />

      <Tabs
        defaultActiveKey="tokens"
        items={[
          {
            key: 'tokens',
            label: (
              <Space size={6}>
                <KeyOutlined />
                <span>API Token 管理</span>
              </Space>
            ),
            children: (
              <div className="open-api-stack">
                <Notice
                  type="info"
                  showIcon
                  title="API Token 严格隔离在只读开放接口与 MCP 范围内，不支持 Cookie 会话越权或任何写操作；支持 Authorization: Bearer 与 X-API-Key 两种请求头。"
                />
                {!canManageTokens ? (
                  <Notice
                    type="warning"
                    showIcon
                    title="仅系统管理员可签发或吊销 API Token，当前角色可查看开放接口文档与 MCP 接入配置。"
                  />
                ) : (
                  <Table<APITokenRecord>
                    rowKey="token_id"
                    loading={tokensQuery.isLoading}
                    dataSource={tokensQuery.data?.items ?? []}
                    columns={tokenColumns}
                    pagination={false}
                    locale={{ emptyText: '暂未签发 API Token，点击右上角「新建 API Token」生成。' }}
                  />
                )}
              </div>
            ),
          },
          {
            key: 'open-api',
            label: (
              <Space size={6}>
                <ApiOutlined />
                <span>开放查询 API 与在线试查</span>
              </Space>
            ),
            children: (
              <div className="open-api-stack">
                <div className="open-api-query-bar">
                  <Segmented<QueryMode>
                    value={queryMode}
                    onChange={(val) => {
                      setQueryMode(val)
                      setIpResult(null)
                      setAccountResult(null)
                      setQueryError(null)
                    }}
                    options={[
                      { label: '按 IP 查询', value: 'ip' },
                      { label: '按认证账号查询', value: 'account' },
                    ]}
                  />
                  <Input
                    className="open-api-query-input"
                    value={queryValue}
                    onChange={(e) => setQueryValue(e.target.value)}
                    onPressEnter={() => void handleRunLiveQuery()}
                    placeholder={queryMode === 'ip' ? '输入 IP，例如 10.133.3.149' : '输入认证账号'}
                    allowClear
                  />
                  <Select<number>
                    className="open-api-days-select"
                    value={queryDays}
                    onChange={setQueryDays}
                    options={[
                      { label: '近 7 天', value: 7 },
                      { label: '近 14 天', value: 14 },
                      { label: '近 30 天', value: 30 },
                    ]}
                  />
                  <Button
                    type="primary"
                    icon={<SearchOutlined />}
                    loading={queryLoading}
                    onClick={() => void handleRunLiveQuery()}
                  >
                    立即试查
                  </Button>
                  <Button
                    icon={<CopyOutlined />}
                    onClick={() => void handleCopy(curlSample, 'curl 示例')}
                  >
                    复制 curl
                  </Button>
                </div>

                {queryError ? <Notice type="error" showIcon title={queryError} /> : null}

                {activeResult ? (
                  <div className="open-api-result-card">
                    <div className="open-api-result-header">
                      <span className="open-api-result-summary">{activeResult.summary}</span>
                      <Space wrap size={6}>
                        <Tag color={VERDICT_META[activeResult.router_verdict].color}>
                          路由器：{VERDICT_META[activeResult.router_verdict].label}
                        </Tag>
                        <Tag color={VERDICT_META[activeResult.shared_proxy_verdict].color}>
                          共享代理：{VERDICT_META[activeResult.shared_proxy_verdict].label}
                        </Tag>
                        <Tag>
                          判定来源：
                          {activeResult.verdict_scope === 'current'
                            ? '当前实时在线'
                            : activeResult.verdict_scope === 'history'
                              ? '近期历史'
                              : '无命中'}
                        </Tag>
                      </Space>
                    </div>

                    {ipResult ? (
                      <Descriptions size="small" column={3} bordered>
                        <Descriptions.Item label="在线状态">
                          {ipResult.current.online ? '当前在线' : '当前不在线'}
                        </Descriptions.Item>
                        <Descriptions.Item label="当前绑定账号">
                          {ipResult.current.account_id || '—'}
                        </Descriptions.Item>
                        <Descriptions.Item label="MAC / 品牌型号">
                          {[ipResult.current.mac, ipResult.current.brand, ipResult.current.model]
                            .filter(Boolean)
                            .join(' / ') || '—'}
                        </Descriptions.Item>
                        <Descriptions.Item label="设备识别度">
                          {ipResult.current.confidence > 0 ? `${ipResult.current.confidence}%` : '—'}
                        </Descriptions.Item>
                        <Descriptions.Item label="历史命中条数">
                          {ipResult.history.record_count} 条（近 {ipResult.history.window_days} 天）
                        </Descriptions.Item>
                        <Descriptions.Item label="证据摘要">
                          {ipResult.current.evidence_summary.join('；') || '—'}
                        </Descriptions.Item>
                      </Descriptions>
                    ) : accountResult ? (
                      <Descriptions size="small" column={3} bordered>
                        <Descriptions.Item label="在线状态">
                          {accountResult.online
                            ? `当前在线（${accountResult.online_device_count} 台设备）`
                            : '当前不在线'}
                        </Descriptions.Item>
                        <Descriptions.Item label="在线 IP">
                          {accountResult.online_devices.map((d) => d.ip).join('、') || '—'}
                        </Descriptions.Item>
                        <Descriptions.Item label="历史命中条数">
                          {accountResult.history.record_count} 条（近{' '}
                          {accountResult.history.window_days} 天）
                        </Descriptions.Item>
                      </Descriptions>
                    ) : null}

                    <details className="open-api-json-details">
                      <summary className="open-api-json-summary">展开原始 JSON 响应</summary>
                      <pre className="open-api-json-pre">
                        {JSON.stringify(activeResult, null, 2)}
                      </pre>
                    </details>
                  </div>
                ) : null}

                <pre className="open-api-code-block">{curlSample}</pre>

                <Table
                  size="small"
                  rowKey="key"
                  pagination={false}
                  dataSource={OPEN_API_ENDPOINTS}
                  columns={[
                    {
                      title: '方法',
                      dataIndex: 'method',
                      width: 84,
                      render: (m: string) => <Tag color={m === 'POST' ? 'green' : 'blue'}>{m}</Tag>,
                    },
                    {
                      title: '路径',
                      dataIndex: 'path',
                      render: (p: string) => <code className="open-api-endpoint-code">{p}</code>,
                    },
                    { title: '用途', dataIndex: 'purpose' },
                    { title: '核心参数', dataIndex: 'params' },
                  ]}
                />
              </div>
            ),
          },
          {
            key: 'mcp',
            label: (
              <Space size={6}>
                <RobotOutlined />
                <span>MCP 服务接入</span>
              </Space>
            ),
            children: (
              <div className="open-api-stack">
                <div className="open-api-toolbar">
                  <div className="open-api-endpoint-row">
                    <Typography.Text strong>Streamable HTTP 地址：</Typography.Text>
                    <code className="open-api-endpoint-code">{mcpEndpoint}</code>
                    <Button
                      size="small"
                      icon={<CopyOutlined />}
                      onClick={() => void handleCopy(mcpEndpoint, 'MCP 服务地址')}
                    >
                      复制地址
                    </Button>
                  </div>
                  <Space size={8}>
                    <Segmented<McpClientKind>
                      value={mcpClientKind}
                      onChange={setMcpClientKind}
                      options={[
                        { label: '通用 MCP / Claude / Codex', value: 'http' },
                        { label: 'Cursor', value: 'cursor' },
                        { label: 'Dify', value: 'dify' },
                      ]}
                    />
                    <Button
                      icon={<CopyOutlined />}
                      onClick={() => void handleCopy(mcpConfigSnippet, 'MCP 客户端配置')}
                    >
                      复制配置 JSON
                    </Button>
                  </Space>
                </div>

                <pre className="open-api-code-block">{mcpConfigSnippet}</pre>

                <Table
                  size="small"
                  rowKey="key"
                  pagination={false}
                  dataSource={MCP_TOOLS_CATALOG}
                  columns={[
                    {
                      title: '只读工具名',
                      dataIndex: 'name',
                      render: (n: string) => <code className="open-api-endpoint-code">{n}</code>,
                    },
                    { title: '能力说明', dataIndex: 'summary' },
                    { title: '核心参数', dataIndex: 'params', width: 240 },
                    {
                      title: '安全级别',
                      key: 'safety',
                      width: 110,
                      render: () => <Tag color="green">严格只读</Tag>,
                    },
                  ]}
                />
              </div>
            ),
          },
          {
            key: 'logs',
            label: (
              <Space size={6}>
                <HistoryOutlined />
                <span>调用流水</span>
              </Space>
            ),
            children: (
              <div className="open-api-stack">
                {!canManageTokens ? (
                  <Notice
                    type="warning"
                    showIcon
                    title="仅系统管理员可查看外部 API Token 调用流水。"
                  />
                ) : (
                  <>
                    <div className="open-api-toolbar">
                      <Space wrap size={8}>
                        <Select<string>
                          className="open-api-query-input"
                          value={logTokenFilter}
                          onChange={setLogTokenFilter}
                          options={[
                            { label: '全部 API Token', value: '' },
                            ...(tokensQuery.data?.items ?? []).map((t) => ({
                              label: `${t.name}（${t.token_prefix}）`,
                              value: t.token_id,
                            })),
                          ]}
                        />
                        <Button
                          icon={<ReloadOutlined />}
                          loading={callLogsQuery.isFetching}
                          onClick={() => void callLogsQuery.refetch()}
                        >
                          刷新流水
                        </Button>
                      </Space>
                    </div>
                    <Table<APITokenCallLog>
                      size="small"
                      rowKey="id"
                      loading={callLogsQuery.isLoading}
                      dataSource={callLogsQuery.data?.items ?? []}
                      pagination={{ pageSize: 20, showSizeChanger: false }}
                      locale={{ emptyText: '暂无外部 API / MCP 调用记录。' }}
                      columns={[
                        {
                          title: '时间',
                          dataIndex: 'created_at',
                          width: 170,
                          render: (v: string) => formatDateTime(v),
                        },
                        {
                          title: 'Token',
                          dataIndex: 'token_name',
                          width: 150,
                          render: (v: string, rec) => v || rec.token_id,
                        },
                        {
                          title: '来源 IP',
                          dataIndex: 'client_ip',
                          width: 140,
                          render: (v?: string) => v || '—',
                        },
                        {
                          title: '接口 / MCP 工具',
                          key: 'endpoint',
                          render: (_, rec) => (
                            <Space wrap size={6}>
                              <Tag color={rec.method === 'POST' ? 'green' : 'blue'}>
                                {rec.method}
                              </Tag>
                              <code className="open-api-endpoint-code">{rec.endpoint}</code>
                              {rec.tool_name ? <Tag color="purple">{rec.tool_name}</Tag> : null}
                            </Space>
                          ),
                        },
                        {
                          title: '查询目标',
                          dataIndex: 'target',
                          render: (v?: string) => v || '—',
                        },
                        {
                          title: '状态码',
                          dataIndex: 'status_code',
                          width: 90,
                          render: (code: number) => (
                            <Tag color={code < 400 ? 'green' : code === 429 ? 'gold' : 'red'}>
                              {code}
                            </Tag>
                          ),
                        },
                        {
                          title: '耗时',
                          dataIndex: 'duration_ms',
                          width: 90,
                          render: (ms: number) => `${ms} ms`,
                        },
                      ]}
                    />
                  </>
                )}
              </div>
            ),
          },
        ]}
      />

      <Modal
        title="新建只读 API Token"
        open={createOpen}
        onCancel={() => setCreateOpen(false)}
        onOk={() => void handleCreateToken()}
        confirmLoading={createToken.isPending}
        okText="生成 Token"
        cancelText="取消"
      >
        <div className="open-api-form-stack">
          <div className="open-api-form-field">
            <span className="open-api-form-label">名称</span>
            <Input
              value={tokenName}
              onChange={(e) => setTokenName(e.target.value)}
              placeholder="例如：信息中心网管平台 / 老师排障助手"
              maxLength={80}
            />
          </div>
          <div className="open-api-form-field">
            <span className="open-api-form-label">用途说明（可选）</span>
            <Input
              value={tokenDesc}
              onChange={(e) => setTokenDesc(e.target.value)}
              placeholder="备注使用方或对接系统，便于后续审计与清理"
              maxLength={240}
            />
          </div>
          <div className="open-api-form-field">
            <span className="open-api-form-label">权限作用域</span>
            <Checkbox.Group
              options={SCOPE_OPTIONS}
              value={tokenScopes}
              onChange={(vals) => setTokenScopes(vals as Array<'open-api:read' | 'mcp:read'>)}
            />
          </div>
          <div className="open-api-form-field">
            <span className="open-api-form-label">有效期</span>
            <Select<number>
              value={expiresInDays}
              onChange={setExpiresInDays}
              options={[
                { label: '长期有效（需手动吊销）', value: 0 },
                { label: '30 天', value: 30 },
                { label: '90 天', value: 90 },
                { label: '365 天', value: 365 },
              ]}
            />
          </div>
        </div>
      </Modal>

      <Modal
        title="API Token 已生成（请立即复制保存）"
        open={Boolean(revealedPlainToken)}
        onCancel={() => setRevealedPlainToken(null)}
        footer={[
          <Button
            key="copy"
            type="primary"
            icon={<CopyOutlined />}
            onClick={() =>
              revealedPlainToken && void handleCopy(revealedPlainToken.plain, 'API Token 明文')
            }
          >
            一键复制密钥
          </Button>,
          <Button key="close" onClick={() => setRevealedPlainToken(null)}>
            我已妥善保存
          </Button>,
        ]}
      >
        {revealedPlainToken ? (
          <div className="open-api-token-reveal">
            <Notice
              type="warning"
              showIcon
              title={`出于安全原因，关闭本窗口后系统将不再展示「${revealedPlainToken.name}」的明文密钥。`}
            />
            <Input.TextArea
              className="open-api-token-secret"
              readOnly
              autoSize
              value={revealedPlainToken.plain}
              onClick={(e) => e.currentTarget.select()}
            />
          </div>
        ) : null}
      </Modal>
    </div>
  )
}
