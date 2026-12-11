import {
  AppErrorAlert,
  AppListHeader,
  AppServerPagination,
  AppTable,
  AppTableBar,
  formatPercent,
} from '../../shared/ui'
import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert,
  App as AntApp,
  Button,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Spin,
  Tag,
  Typography,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { request } from '../../shared/api/client'
import type { components } from '../../shared/api/generated'
import { can } from '../../shared/auth/permissions'
import { useGlobalReadOnly, useSession } from '../../shared/api/queries'
import { sharedQueryKeys } from '../../shared/api/sharedQueryKeys'

type Library = components['schemas']['AIRelayIndicatorLibrary']
type Indicator = Library['indicators'][number]
type IndicatorInput = components['schemas']['AIRelayIndicatorInput']
type Source = Library['sources'][number]

export function AIRelayIndicatorLibrary() {
  const { message } = AntApp.useApp()
  const queryClient = useQueryClient()
  const session = useSession()
  const globalReadOnly = useGlobalReadOnly()
  const writable = can(session.data, 'device-fingerprint-library:update') && !globalReadOnly

  const query = useQuery({
    queryKey: ['ai-relay', 'indicators'],
    queryFn: ({ signal }) => request<Library>('/ai-relay/indicators', { signal }),
  })
  const [search, setSearch] = useState('')
  const [category, setCategory] = useState('all')
  const [originFilter, setOriginFilter] = useState<'all' | 'builtin' | 'custom'>('all')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<Indicator | null>(null)
  const [form] = Form.useForm<IndicatorInput>()

  const saveMutation = useMutation({
    mutationFn: (payload: IndicatorInput) =>
      request<Library>('/ai-relay/indicators', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    onSuccess: (updated) => {
      queryClient.setQueryData(['ai-relay', 'indicators'], updated)
      void queryClient.invalidateQueries({ queryKey: sharedQueryKeys.aiRelayUsagesPrefix })
      setModalOpen(false)
      setEditing(null)
      form.resetFields()
      message.success('自定义域名已保存并同步检测规则，近 7 天历史正在后台自动补查')
    },
    onError: (err: unknown) => {
      message.error(err instanceof Error ? err.message : '保存自定义域名失败')
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (domain: string) =>
      request<Library>(`/ai-relay/indicators/${encodeURIComponent(domain)}`, {
        method: 'DELETE',
      }),
    onSuccess: (updated) => {
      queryClient.setQueryData(['ai-relay', 'indicators'], updated)
      void queryClient.invalidateQueries({ queryKey: sharedQueryKeys.aiRelayUsagesPrefix })
      message.success('自定义域名已删除并同步检测规则')
    },
    onError: (err: unknown) => {
      message.error(err instanceof Error ? err.message : '删除自定义域名失败')
    },
  })

  const openCreate = () => {
    setEditing(null)
    form.resetFields()
    form.setFieldsValue({
      category: 'relay',
      match_type: 'subdomain',
      confidence: 0.85,
    })
    setModalOpen(true)
  }

  const openEdit = (item: Indicator) => {
    setEditing(item)
    form.setFieldsValue({
      domain: item.domain,
      name_zh: item.name_zh ?? '',
      name: item.name ?? '',
      category: item.category,
      match_type: item.match_type,
      confidence: item.confidence,
      note: item.note ?? '',
    })
    setModalOpen(true)
  }

  const data = query.data
  const sources = useMemo(
    () => new Map(data?.sources.map((source) => [source.id, source]) ?? []),
    [data],
  )
  const indicators = useMemo(
    () =>
      data?.indicators.filter((item) => {
        if (category !== 'all' && item.category !== category) return false
        if (originFilter === 'custom' && !item.custom) return false
        if (originFilter === 'builtin' && item.custom) return false
        const keyword = search.trim().toLowerCase()
        if (!keyword) return true
        return `${item.domain} ${item.name ?? ''} ${item.name_zh ?? ''} ${item.note ?? ''}`
          .toLowerCase()
          .includes(keyword)
      }) ?? [],
    [data, category, originFilter, search],
  )
  const pageCount = Math.max(1, Math.ceil(indicators.length / pageSize))
  const visiblePage = Math.min(page, pageCount)
  const visibleIndicators = indicators.slice((visiblePage - 1) * pageSize, visiblePage * pageSize)

  const indicatorColumns: ColumnsType<Indicator> = [
    {
      title: '域名',
      dataIndex: 'domain',
      width: 210,
      render: (value: string, item) => (
        <div className="ai-relay-library-domain-cell">
          <span className="ai-relay-domain">{value}</span>
          {item.custom && <Tag color="blue">自定义</Tag>}
        </div>
      ),
    },
    {
      title: '名称',
      key: 'name',
      width: 190,
      render: (_, item) => (
        <div className="ai-relay-library-names">
          <strong>{item.name_zh || item.name || ''}</strong>
          {item.name_zh !== item.name && item.name && <span>{item.name}</span>}
        </div>
      ),
    },
    {
      title: '类别',
      key: 'category',
      width: 80,
      render: (_, item) => (item.category === 'relay' ? '中转站' : '聚合站'),
    },
    {
      title: '匹配方式',
      key: 'match',
      width: 110,
      render: (_, item) => (item.match_type === 'subdomain' ? '包含子域名' : '仅精确域名'),
    },
    {
      title: '置信度',
      key: 'confidence',
      width: 80,
      render: (_, item) => formatPercent(item.confidence, 0),
    },
    {
      title: '解析状态',
      key: 'status',
      width: 120,
      render: (_, item) =>
        item.custom ? '自定义维护' : item.status === 'resolved' ? '维护时可解析' : '维护时未解析',
    },
    {
      title: '依据来源',
      key: 'source',
      width: 140,
      render: (_, item) => <IndicatorSource item={item} sources={sources} />,
    },
    ...(writable
      ? [
          {
            title: '操作',
            key: 'actions',
            width: 130,
            render: (_: unknown, item: Indicator) =>
              item.custom ? (
                <div className="ai-relay-library-actions">
                  <Button size="small" onClick={() => openEdit(item)}>
                    编辑
                  </Button>
                  <Popconfirm
                    title={`确认删除自定义域名 ${item.domain}？`}
                    okText="删除"
                    cancelText="取消"
                    onConfirm={() => deleteMutation.mutate(item.domain)}
                  >
                    <Button size="small" danger loading={deleteMutation.isPending}>
                      删除
                    </Button>
                  </Popconfirm>
                </div>
              ) : (
                ''
              ),
          },
        ]
      : []),
  ]

  if (query.isLoading) return <Spin />
  if (query.isError)
    return <AppErrorAlert title="中转站域名库读取失败" message={query.error.message} />

  const customCount = data?.custom_count ?? data?.indicators.filter((i) => i.custom).length ?? 0

  return (
    <div className="ai-relay-library">
      <Alert
        type="info"
        showIcon
        title="域名指标是访问线索，命中不等于模型调用。支持按需新增自定义 AI 中转站域名，保存后实时更新匹配规则并在后台自动补查近 7 天记录。"
      />
      <div className="ai-relay-library-meta">
        <Typography.Text strong>生效版本 {data?.version}</Typography.Text>
        <span>更新日期 {data?.updated_at}</span>
        <span>官方域名排除 {data?.official_domains.length ?? 0} 条</span>
        {customCount > 0 && <span>自定义域名 {customCount} 条</span>}
      </div>
      <AppTableBar
        searchPlaceholder="搜索域名、名称或备注"
        searchValue={search}
        onSearchChange={(value) => {
          setSearch(value)
          setPage(1)
        }}
        filters={
          <>
            <Select
              aria-label="指标类别"
              value={category}
              onChange={(value) => {
                setCategory(value)
                setPage(1)
              }}
              options={[
                { label: '全部类别', value: 'all' },
                { label: '中转站', value: 'relay' },
                { label: '聚合站', value: 'aggregator' },
              ]}
            />
            <Select
              aria-label="规则来源"
              value={originFilter}
              onChange={(value) => {
                setOriginFilter(value)
                setPage(1)
              }}
              options={[
                { label: '全部来源', value: 'all' },
                { label: '内置域名', value: 'builtin' },
                { label: '自定义域名', value: 'custom' },
              ]}
            />
          </>
        }
        extra={
          writable ? (
            <Button type="primary" onClick={openCreate}>
              新增自定义域名
            </Button>
          ) : undefined
        }
      />
      <AppListHeader title="域名指标" count={`${indicators.length} 条`} />
      <div className="list-table-scroll">
        <AppTable
          rowKey={(item) => `${item.match_type}:${item.domain}`}
          columns={indicatorColumns}
          dataSource={visibleIndicators}
          tableLayout="fixed"
          scroll={{ x: writable ? 1060 : 940 }}
          locale={{ emptyText: '没有符合筛选条件的域名' }}
        />
      </div>
      <AppServerPagination
        page={visiblePage}
        pageSize={pageSize}
        total={indicators.length}
        onChange={(next, size) => {
          setPage(next)
          setPageSize(size)
        }}
        totalText={`共 ${indicators.length} 条`}
      />
      <details className="ai-relay-library-official">
        <summary>官方域名排除规则（{data?.official_domains.length ?? 0} 条）</summary>
        <div>
          {data?.official_domains.map((domain) => (
            <span key={domain} className="ai-relay-domain">
              {domain}
            </span>
          ))}
        </div>
      </details>

      <Modal
        open={modalOpen}
        title={editing ? '编辑自定义中转站域名' : '新增自定义中转站域名'}
        okText="保存并同步"
        cancelText="取消"
        confirmLoading={saveMutation.isPending}
        onCancel={() => {
          setModalOpen(false)
          setEditing(null)
        }}
        onOk={() => form.submit()}
        destroyOnHidden
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={(values) => saveMutation.mutate(values)}
        >
          <Form.Item
            name="domain"
            label="中转站域名"
            rules={[
              { required: true, message: '请输入中转站域名' },
              {
                pattern: /^(https?:\/\/)?(\*\.)?[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+([/:?#].*)?$/,
                message: '请输入合法域名（如 relay.example.com）',
              },
            ]}
          >
            <Input
              disabled={Boolean(editing)}
              placeholder="例如 api-relay.example.com（自动清洗协议与通配符）"
            />
          </Form.Item>
          <Form.Item name="name_zh" label="中文名称">
            <Input placeholder="例如 校园自建中转站" />
          </Form.Item>
          <Form.Item name="name" label="英文名称">
            <Input placeholder="可选" />
          </Form.Item>
          <Form.Item name="category" label="类别" rules={[{ required: true }]}>
            <Select
              options={[
                { label: '中转站', value: 'relay' },
                { label: '聚合站', value: 'aggregator' },
              ]}
            />
          </Form.Item>
          <Form.Item name="match_type" label="匹配方式" rules={[{ required: true }]}>
            <Select
              options={[
                { label: '包含子域名（推荐）', value: 'subdomain' },
                { label: '仅精确域名', value: 'exact' },
              ]}
            />
          </Form.Item>
          <Form.Item
            name="confidence"
            label="置信度（0.10 ~ 0.90）"
            rules={[{ required: true, message: '请输入置信度' }]}
          >
            <InputNumber min={0.1} max={0.9} step={0.05} precision={2} />
          </Form.Item>
          <Form.Item name="note" label="备注说明">
            <Input.TextArea rows={2} placeholder="可选：记录来源线索或排查备注" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}

function IndicatorSource({ item, sources }: { item: Indicator; sources: Map<string, Source> }) {
  const source = sources.get(item.source)
  if (!source) return null
  return (
    <span>
      {source.name}
      {source.version ? ` · ${source.version}` : ''}
    </span>
  )
}
