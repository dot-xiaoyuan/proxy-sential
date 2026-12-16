import { useEffect, useMemo, useRef, useState } from 'react'
import {
  BookOutlined,
  CopyOutlined,
  DeleteOutlined,
  DownOutlined,
  DownloadOutlined,
  HistoryOutlined,
  KeyOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  ReloadOutlined,
  RightOutlined,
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
  Switch,
  Table,
  Tabs,
  Tag,
  Typography,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { useSearchParams } from 'react-router-dom'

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
  OpenRouterListResponse,
} from '../shared/api/types'
import { can } from '../shared/auth/permissions'
import { AppErrorAlert, AppListHeader, copyTextToClipboard, formatDateTime } from '../shared/ui'
import { Notice } from '../shared/ui/Notice'
import {
  ALL_OPEN_API_DOC_ITEMS,
  OPEN_API_DOC_GROUPS,
  type DocMethodKind,
  type OpenApiDocItem,
  type OpenApiFieldRow,
  type OpenApiParamRow,
} from './openApiCatalog'
import '../styles/pages/open-api.css'

type MainTabKey = 'docs' | 'tokens' | 'logs'
type CodeExampleLang = 'curl' | 'http' | 'python'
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

function getVerdictMeta(verdict?: string): { label: string; color: string } {
  if (verdict && verdict in VERDICT_META) {
    return VERDICT_META[verdict as keyof typeof VERDICT_META]
  }
  return { label: verdict || '—', color: 'default' }
}

function getServerOrigin(): string {
  if (typeof window !== 'undefined' && window.location?.origin) {
    return window.location.origin
  }
  return 'http://127.0.0.1:8088'
}

function methodBadgeClass(method: DocMethodKind): string {
  switch (method) {
    case 'GET':
      return 'open-api-method-badge open-api-method-get'
    case 'POST':
      return 'open-api-method-badge open-api-method-post'
    case 'TOOL':
      return 'open-api-method-badge open-api-method-tool'
    default:
      return 'open-api-method-badge open-api-method-guide'
  }
}

const PARAM_COLUMNS: ColumnsType<OpenApiParamRow> = [
  {
    title: '参数',
    dataIndex: 'name',
    key: 'name',
    width: 170,
    render: (v: string) => <code className="open-api-endpoint-code">{v}</code>,
  },
  { title: '类型', dataIndex: 'type', key: 'type', width: 96 },
  {
    title: '必填',
    dataIndex: 'required',
    key: 'required',
    width: 68,
    render: (req: boolean) => (req ? <Tag color="blue">是</Tag> : '否'),
  },
  { title: '说明', dataIndex: 'description', key: 'description' },
  {
    title: '示例',
    dataIndex: 'example',
    key: 'example',
    width: 210,
    render: (v: string) => <code className="open-api-endpoint-code">{v}</code>,
  },
]

const FIELD_COLUMNS: ColumnsType<OpenApiFieldRow> = [
  {
    title: '字段',
    dataIndex: 'name',
    key: 'name',
    width: 190,
    render: (v: string) => <code className="open-api-endpoint-code">{v}</code>,
  },
  { title: '类型', dataIndex: 'type', key: 'type', width: 96 },
  { title: '说明', dataIndex: 'description', key: 'description' },
  {
    title: '示例',
    dataIndex: 'example',
    key: 'example',
    width: 210,
    render: (v?: string) => (v ? <code className="open-api-endpoint-code">{v}</code> : '—'),
  },
]

export function OpenApiPage() {
  const session = useSession()
  const canManageTokens = can(session.data, 'users:manage')
  const [searchParams, setSearchParams] = useSearchParams()
  const { message: messageApi } = App.useApp()

  const rawTab = searchParams.get('tab')
  const activeTab: MainTabKey =
    rawTab === 'tokens' || rawTab === 'logs' ? rawTab : 'docs'

  const rawDocId = searchParams.get('doc') || 'api-by-ip'
  const selectedDocId = ALL_OPEN_API_DOC_ITEMS.some((d) => d.id === rawDocId)
    ? rawDocId
    : 'api-by-ip'
  const [treeSearch, setTreeSearch] = useState('')
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({})
  const [codeLang, setCodeLang] = useState<CodeExampleLang>('curl')
  const [mcpClientKind, setMcpClientKind] = useState<McpClientKind>('http')

  // 在线调试状态与请求中止控制器（防止切换文档或连续点击时旧响应覆写新结果）
  const debugAbortRef = useRef<AbortController | null>(null)
  const [debugOpen, setDebugOpen] = useState(false)
  const [debugInput, setDebugInput] = useState('')
  const [debugDays, setDebugDays] = useState<number>(7)
  const [debugIncludeHistory, setDebugIncludeHistory] = useState<boolean>(true)
  const [debugLoading, setDebugLoading] = useState(false)
  const [debugError, setDebugError] = useState<string | null>(null)
  const [ipResult, setIpResult] = useState<OpenIPRouterStatusResponse | null>(null)
  const [accountResult, setAccountResult] = useState<OpenAccountRouterStatusResponse | null>(null)
  const [routersResult, setRoutersResult] = useState<OpenRouterListResponse | null>(null)

  useEffect(() => {
    return () => {
      debugAbortRef.current?.abort()
    }
  }, [])

  // Token 管理与调用流水状态
  const tokensQuery = useApiTokens(canManageTokens)
  const createToken = useCreateApiToken()
  const revokeToken = useRevokeApiToken()
  const deleteToken = useDeleteApiToken()
  const [logTokenFilter, setLogTokenFilter] = useState<string>('')
  const callLogsQuery = useApiTokenCallLogs(logTokenFilter, canManageTokens)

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

  const origin = useMemo(() => getServerOrigin(), [])
  const mcpEndpoint = `${origin}/api/v1/mcp`

  const filteredGroups = useMemo(() => {
    const q = treeSearch.trim().toLowerCase()
    if (!q) return OPEN_API_DOC_GROUPS
    return OPEN_API_DOC_GROUPS.map((group) => ({
      ...group,
      items: group.items.filter((item) =>
        `${item.title} ${item.path} ${item.description} ${item.method}`.toLowerCase().includes(q),
      ),
    })).filter((group) => group.items.length > 0)
  }, [treeSearch])

  const activeDoc: OpenApiDocItem = useMemo(
    () => ALL_OPEN_API_DOC_ITEMS.find((item) => item.id === selectedDocId) ?? ALL_OPEN_API_DOC_ITEMS[0],
    [selectedDocId],
  )

  const availableLangs = useMemo(() => {
    const opts: Array<{ label: string; value: CodeExampleLang }> = []
    if (activeDoc.buildCurl) opts.push({ label: 'curl', value: 'curl' })
    if (activeDoc.buildHttp) opts.push({ label: 'HTTP 报文', value: 'http' })
    if (activeDoc.buildPython) opts.push({ label: 'Python', value: 'python' })
    return opts
  }, [activeDoc])

  const effectiveLang: CodeExampleLang = useMemo(() => {
    if (availableLangs.some((o) => o.value === codeLang)) return codeLang
    return availableLangs[0]?.value ?? 'curl'
  }, [availableLangs, codeLang])

  const requestExampleCode = useMemo(() => {
    if (effectiveLang === 'http' && activeDoc.buildHttp) return activeDoc.buildHttp(origin)
    if (effectiveLang === 'python' && activeDoc.buildPython) return activeDoc.buildPython(origin)
    if (activeDoc.buildCurl) return activeDoc.buildCurl(origin)
    return ''
  }, [activeDoc, effectiveLang, origin])

  const mcpConfigSnippet = useMemo(() => {
    if (mcpClientKind === 'cursor') {
      return JSON.stringify(
        {
          mcpServers: {
            'proxy-sentinel': {
              url: mcpEndpoint,
              headers: { Authorization: 'Bearer ps_live_替换为你的Token' },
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
          headers: { Authorization: 'Bearer ps_live_替换为你的Token' },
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
            headers: { Authorization: 'Bearer ps_live_替换为你的Token' },
          },
        },
      },
      null,
      2,
    )
  }, [mcpClientKind, mcpEndpoint])

  function handleSelectDoc(docId: string) {
    debugAbortRef.current?.abort()
    debugAbortRef.current = null
    setDebugLoading(false)
    setDebugOpen(false)
    setDebugError(null)
    setIpResult(null)
    setAccountResult(null)
    setRoutersResult(null)
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev)
      next.set('doc', docId)
      return next
    })
  }

  function handleTabChange(nextKey: string) {
    const key = nextKey as MainTabKey
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev)
      next.set('tab', key)
      return next
    })
  }

  function toggleGroup(groupId: string) {
    setCollapsedGroups((prev) => ({ ...prev, [groupId]: !prev[groupId] }))
  }

  async function handleCopy(text: string, label: string) {
    const ok = await copyTextToClipboard(text)
    if (ok) {
      messageApi.success(`${label}已复制`)
    } else {
      messageApi.warning('复制失败，请手动选中复制')
    }
  }

  function handleDownloadDoc(kind: 'guide' | 'openapi') {
    const path =
      kind === 'guide' ? '/api/v1/open/docs/guide.md' : '/api/v1/open/docs/openapi.yaml'
    window.open(path, '_blank', 'noopener,noreferrer')
  }

  async function handleRunDebug() {
    if (!activeDoc.debugKind) return
    const target = debugInput.trim()
    if (activeDoc.debugKind !== 'routers' && !target) {
      messageApi.warning(activeDoc.debugKind === 'by-ip' ? '请输入 IP 地址' : '请输入认证账号')
      return
    }
    debugAbortRef.current?.abort()
    const controller = new AbortController()
    debugAbortRef.current = controller
    const { signal } = controller
    setDebugLoading(true)
    setDebugError(null)
    setIpResult(null)
    setAccountResult(null)
    setRoutersResult(null)
    try {
      if (activeDoc.debugKind === 'by-ip') {
        const res = await api.openRouterStatusByIP(target, debugDays, debugIncludeHistory, signal)
        if (signal.aborted) return
        setIpResult(res)
      } else if (activeDoc.debugKind === 'by-account') {
        const res = await api.openRouterStatusByAccount(
          target,
          debugDays,
          debugIncludeHistory,
          signal,
        )
        if (signal.aborted) return
        setAccountResult(res)
      } else {
        const res = await api.openRouters(
          {
            category: 'router',
            online_only: true,
            q: target || undefined,
            limit: 10,
          },
          signal,
        )
        if (signal.aborted) return
        setRoutersResult(res)
      }
    } catch (err) {
      if (signal.aborted) return
      setDebugError(err instanceof Error ? err.message : '调试调用失败')
    } finally {
      if (debugAbortRef.current === controller) {
        debugAbortRef.current = null
        setDebugLoading(false)
      }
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
      width: 110,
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

  const fullEndpointText = activeDoc.path.startsWith('/api/')
    ? `${origin}${activeDoc.path}`
    : activeDoc.path

  const activeSingleResult = ipResult ?? accountResult

  return (
    <div className="open-api-page">
      <AppListHeader
        title="开放接口与 MCP"
        actions={
          <Space wrap>
            <Button icon={<DownloadOutlined />} onClick={() => handleDownloadDoc('guide')}>
              导出接入指南 (.md)
            </Button>
            <Button icon={<DownloadOutlined />} onClick={() => handleDownloadDoc('openapi')}>
              导出 OpenAPI (.yaml)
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
        activeKey={activeTab}
        onChange={handleTabChange}
        items={[
          {
            key: 'docs',
            label: (
              <Space size={6}>
                <BookOutlined />
                <span>接口文档</span>
              </Space>
            ),
            children: (
              <div className="open-api-workbench">
                <aside className="open-api-sidebar" aria-label="接口目录">
                  <div className="open-api-sidebar-title">接口目录</div>
                  <Input
                    value={treeSearch}
                    onChange={(e) => setTreeSearch(e.target.value)}
                    placeholder="搜索接口、路径或工具名"
                    prefix={<SearchOutlined />}
                    allowClear
                  />
                  <div className="open-api-tree">
                    {filteredGroups.length === 0 ? (
                      <div className="open-api-empty-tree">没有匹配的接口文档</div>
                    ) : (
                      filteredGroups.map((group) => {
                        const isCollapsed = Boolean(collapsedGroups[group.id]) && !treeSearch.trim()
                        return (
                          <div key={group.id} className="open-api-tree-group">
                            <button
                              type="button"
                              className="open-api-group-toggle"
                              onClick={() => toggleGroup(group.id)}
                            >
                              <span className="open-api-group-toggle-left">
                                {isCollapsed ? <RightOutlined /> : <DownOutlined />}
                                <span>{group.title}</span>
                              </span>
                              <span className="open-api-group-count">{group.items.length}</span>
                            </button>
                            {!isCollapsed ? (
                              <div className="open-api-group-items">
                                {group.items.map((item) => {
                                  const isActive = item.id === activeDoc.id
                                  return (
                                    <button
                                      key={item.id}
                                      type="button"
                                      className={`open-api-nav-item ${isActive ? 'open-api-nav-item-active' : ''}`}
                                      onClick={() => handleSelectDoc(item.id)}
                                    >
                                      <span className={methodBadgeClass(item.method)}>
                                        {item.method === 'GUIDE' ? '说明' : item.method}
                                      </span>
                                      <span className="open-api-nav-label">{item.title}</span>
                                    </button>
                                  )
                                })}
                              </div>
                            ) : null}
                          </div>
                        )
                      })
                    )}
                  </div>
                </aside>

                <article className="open-api-doc-pane">
                  <div className="open-api-doc-header">
                    <span className="open-api-doc-breadcrumb">{activeDoc.breadcrumb}</span>
                    <h2 className="open-api-doc-title">{activeDoc.title}</h2>
                  </div>

                  <div className="open-api-url-bar">
                    <div className="open-api-url-main">
                      <span className={methodBadgeClass(activeDoc.method)}>
                        {activeDoc.method === 'GUIDE' ? '说明' : activeDoc.method}
                      </span>
                      <code className="open-api-url-path">{activeDoc.path}</code>
                    </div>
                    <Space size={8}>
                      {activeDoc.debugKind ? (
                        <Button
                          size="small"
                          type={debugOpen ? 'primary' : 'default'}
                          icon={<PlayCircleOutlined />}
                          onClick={() => setDebugOpen((v) => !v)}
                        >
                          在线调试
                        </Button>
                      ) : null}
                      <Button
                        size="small"
                        icon={<CopyOutlined />}
                        onClick={() => void handleCopy(fullEndpointText, '接口地址')}
                      >
                        复制完整路径
                      </Button>
                    </Space>
                  </div>

                  {debugOpen && activeDoc.debugKind ? (
                    <div className="open-api-debug-panel">
                      <div className="open-api-query-bar">
                        <Input
                          className="open-api-query-input"
                          value={debugInput}
                          onChange={(e) => setDebugInput(e.target.value)}
                          onPressEnter={() => void handleRunDebug()}
                          placeholder={
                            activeDoc.debugKind === 'by-ip'
                              ? '输入 IP，例如 10.133.3.149'
                              : activeDoc.debugKind === 'by-account'
                                ? '输入认证账号，例如 416100260049'
                                : '可选：输入 IP / 账号 / 品牌关键词'
                          }
                          allowClear
                        />
                        {activeDoc.debugKind !== 'routers' ? (
                          <>
                            <Select<number>
                              className="open-api-days-select"
                              value={debugDays}
                              onChange={setDebugDays}
                              options={[
                                { label: '近 7 天', value: 7 },
                                { label: '近 14 天', value: 14 },
                                { label: '近 30 天', value: 30 },
                              ]}
                            />
                            <Space size={6}>
                              <Switch
                                size="small"
                                checked={debugIncludeHistory}
                                onChange={setDebugIncludeHistory}
                              />
                              <Typography.Text type="secondary">含历史回溯</Typography.Text>
                            </Space>
                          </>
                        ) : null}
                        <Button
                          type="primary"
                          icon={<PlayCircleOutlined />}
                          loading={debugLoading}
                          onClick={() => void handleRunDebug()}
                        >
                          发起调试
                        </Button>
                      </div>

                      {debugError ? <Notice type="error" showIcon title={debugError} /> : null}

                      {activeSingleResult ? (
                        <div className="open-api-result-card">
                          <div className="open-api-result-header">
                            <span className="open-api-result-summary">
                              {activeSingleResult.summary}
                            </span>
                            <Space wrap size={6}>
                              <Tag color={getVerdictMeta(activeSingleResult.router_verdict).color}>
                                路由器：{getVerdictMeta(activeSingleResult.router_verdict).label}
                              </Tag>
                              <Tag
                                color={
                                  getVerdictMeta(activeSingleResult.shared_proxy_verdict).color
                                }
                              >
                                共享代理：
                                {getVerdictMeta(activeSingleResult.shared_proxy_verdict).label}
                              </Tag>
                            </Space>
                          </div>
                          {ipResult ? (
                            <Descriptions size="small" column={3} bordered>
                              <Descriptions.Item label="在线状态">
                                {ipResult.current.online ? '当前在线' : '当前不在线'}
                              </Descriptions.Item>
                              <Descriptions.Item label="绑定账号">
                                {ipResult.current.account_id || '—'}
                              </Descriptions.Item>
                              <Descriptions.Item label="品牌型号">
                                {[ipResult.current.brand, ipResult.current.model]
                                  .filter(Boolean)
                                  .join(' ') || '—'}
                              </Descriptions.Item>
                            </Descriptions>
                          ) : null}
                          <details className="open-api-json-details" open>
                            <summary className="open-api-json-summary">返回 JSON</summary>
                            <pre className="open-api-json-pre">
                              {JSON.stringify(activeSingleResult, null, 2)}
                            </pre>
                          </details>
                        </div>
                      ) : null}

                      {routersResult ? (
                        <div className="open-api-result-card">
                          <div className="open-api-result-header">
                            <span className="open-api-result-summary">
                              当前在线路由器共 {routersResult.page.total} 条（已确认{' '}
                              {routersResult.counts.router_confirmed}，疑似{' '}
                              {routersResult.counts.router_suspected}）
                            </span>
                          </div>
                          <details className="open-api-json-details" open>
                            <summary className="open-api-json-summary">返回 JSON</summary>
                            <pre className="open-api-json-pre">
                              {JSON.stringify(routersResult, null, 2)}
                            </pre>
                          </details>
                        </div>
                      ) : null}
                    </div>
                  ) : null}

                  <section className="open-api-section">
                    <h3 className="open-api-section-title">接口说明</h3>
                    <p className="open-api-prose">{activeDoc.description}</p>
                    <div className="open-api-scope-bar">
                      <span>权限要求：</span>
                      <strong>{activeDoc.scope}</strong>
                    </div>
                    {activeDoc.notes?.length ? (
                      <ul className="open-api-notes-list">
                        {activeDoc.notes.map((line) => (
                          <li key={line}>{line}</li>
                        ))}
                      </ul>
                    ) : null}
                  </section>

                  {activeDoc.mcpClientConfigs ? (
                    <section className="open-api-section">
                      <div className="open-api-section-head">
                        <h3 className="open-api-section-title">客户端一键配置</h3>
                        <Space wrap size={8}>
                          <Segmented<McpClientKind>
                            size="small"
                            value={mcpClientKind}
                            onChange={setMcpClientKind}
                            options={[
                              { label: '通用 / Claude / Codex', value: 'http' },
                              { label: 'Cursor', value: 'cursor' },
                              { label: 'Dify', value: 'dify' },
                            ]}
                          />
                          <Button
                            size="small"
                            icon={<CopyOutlined />}
                            onClick={() => void handleCopy(mcpConfigSnippet, 'MCP 客户端配置')}
                          >
                            复制配置 JSON
                          </Button>
                        </Space>
                      </div>
                      <pre className="open-api-code-block">{mcpConfigSnippet}</pre>
                    </section>
                  ) : null}

                  {activeDoc.headers?.length ||
                  activeDoc.queryParams?.length ||
                  activeDoc.bodyParams?.length ? (
                    <section className="open-api-section">
                      <h3 className="open-api-section-title">请求参数</h3>
                      {activeDoc.headers?.length ? (
                        <>
                          <h4 className="open-api-subsection-title">请求头</h4>
                          <Table<OpenApiParamRow>
                            size="small"
                            rowKey="key"
                            pagination={false}
                            dataSource={activeDoc.headers}
                            columns={PARAM_COLUMNS}
                          />
                        </>
                      ) : null}
                      {activeDoc.queryParams?.length ? (
                        <>
                          <h4 className="open-api-subsection-title">查询参数（Query）</h4>
                          <Table<OpenApiParamRow>
                            size="small"
                            rowKey="key"
                            pagination={false}
                            dataSource={activeDoc.queryParams}
                            columns={PARAM_COLUMNS}
                          />
                        </>
                      ) : null}
                      {activeDoc.bodyParams?.length ? (
                        <>
                          <h4 className="open-api-subsection-title">
                            {activeDoc.method === 'TOOL'
                              ? '工具参数（arguments）'
                              : '请求体参数（JSON Body）'}
                          </h4>
                          <Table<OpenApiParamRow>
                            size="small"
                            rowKey="key"
                            pagination={false}
                            dataSource={activeDoc.bodyParams}
                            columns={PARAM_COLUMNS}
                          />
                          {activeDoc.bodyNote ? (
                            <p className="open-api-prose">{activeDoc.bodyNote}</p>
                          ) : null}
                        </>
                      ) : null}
                    </section>
                  ) : null}

                  {requestExampleCode ? (
                    <section className="open-api-section">
                      <div className="open-api-section-head">
                        <h3 className="open-api-section-title">请求示例</h3>
                        <Space size={8}>
                          {availableLangs.length > 1 ? (
                            <Segmented<CodeExampleLang>
                              size="small"
                              value={effectiveLang}
                              onChange={setCodeLang}
                              options={availableLangs}
                            />
                          ) : null}
                          <Button
                            size="small"
                            icon={<CopyOutlined />}
                            onClick={() => void handleCopy(requestExampleCode, '请求示例')}
                          >
                            复制示例
                          </Button>
                        </Space>
                      </div>
                      <pre className="open-api-code-block">{requestExampleCode}</pre>
                    </section>
                  ) : null}

                  {activeDoc.responseFields?.length ? (
                    <section className="open-api-section">
                      <h3 className="open-api-section-title">响应字段说明</h3>
                      <Table<OpenApiFieldRow>
                        size="small"
                        rowKey="key"
                        pagination={false}
                        dataSource={activeDoc.responseFields}
                        columns={FIELD_COLUMNS}
                      />
                    </section>
                  ) : null}

                  {activeDoc.responseExample ? (
                    <section className="open-api-section">
                      <div className="open-api-section-head">
                        <h3 className="open-api-section-title">响应示例</h3>
                        <Button
                          size="small"
                          icon={<CopyOutlined />}
                          onClick={() =>
                            void handleCopy(activeDoc.responseExample || '', '响应示例')
                          }
                        >
                          复制 JSON
                        </Button>
                      </div>
                      <pre className="open-api-code-block">{activeDoc.responseExample}</pre>
                    </section>
                  ) : null}
                </article>
              </div>
            ),
          },
          {
            key: 'tokens',
            label: (
              <Space size={6}>
                <KeyOutlined />
                <span>凭证管理</span>
              </Space>
            ),
            children: (
              <div className="open-api-card">
                <Notice
                  type="info"
                  showIcon
                  title="API Token 严格隔离在只读开放接口与 MCP 范围内，支持 Authorization: Bearer 与 X-API-Key 两种请求头，默认限流 120 次/分钟。"
                />
                {!canManageTokens ? (
                  <Notice
                    type="warning"
                    showIcon
                    title="仅系统管理员可签发或吊销 API Token，当前角色可浏览完整接口文档。"
                  />
                ) : tokensQuery.isError ? (
                  <AppErrorAlert
                    title="API Token 列表读取失败"
                    message={tokensQuery.error instanceof Error ? tokensQuery.error.message : undefined}
                    action={
                      <Button size="small" onClick={() => void tokensQuery.refetch()}>
                        重试
                      </Button>
                    }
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
            key: 'logs',
            label: (
              <Space size={6}>
                <HistoryOutlined />
                <span>调用流水</span>
              </Space>
            ),
            children: (
              <div className="open-api-card">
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
                    {callLogsQuery.isError ? (
                      <AppErrorAlert
                        title="外部调用流水读取失败"
                        message={
                          callLogsQuery.error instanceof Error
                            ? callLogsQuery.error.message
                            : undefined
                        }
                        action={
                          <Button size="small" onClick={() => void callLogsQuery.refetch()}>
                            重试
                          </Button>
                        }
                      />
                    ) : (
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
                            title: '凭证名称',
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
                    )}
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
              placeholder="例如：信息中心 n8n / 校内网管平台"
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
