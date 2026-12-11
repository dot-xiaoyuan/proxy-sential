import { useEffect, useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Button, Descriptions, Drawer, Select, Skeleton, Tabs, Tag, Typography } from 'antd'
import { request } from '../../shared/api/client'
import type { ColumnsType } from 'antd/es/table'
import type { components } from '../../shared/api/generated'
import {
  AppEmptyState,
  AppErrorAlert,
  AppListHeader,
  AppServerPagination,
  AppTable,
  AppTableBar,
  formatCount,
  formatDateTime,
} from '../../shared/ui'

type Source = components['schemas']['FingerprintSource']
type Rule = components['schemas']['FingerprintSourceRule']
type CoverageItem = components['schemas']['FingerprintCoverage']['items'][number]
const labels: Record<string, string> = {
  loaded: '已加载',
  registered: '已登记',
  license_required: '需授权',
  pending_adapter: '待启用',
  converted: '已生效规则',
  duplicate: '已去重',
  dictionary: '型号参考',
  tv: '电视',
  network_adapter: '网卡',
  wearable: '穿戴设备',
  scanner: '扫描仪',
  print_server: '打印服务器',
  wireless_controller: '无线控制器',
  storage: '存储设备',
  router: '路由器',
  access_point: '无线接入点',
  switch: '交换机',
  printer: '打印机',
  camera: '摄像头',
  iot: '物联网设备',
  mobile: '手机',
  desktop: '电脑',
  client: '客户端',
  server: '服务端',
  host: '终端自报',
  self_report: '终端自报',
  auxiliary: '辅助线索',
}
const label = (s?: string) => (s ? (labels[s] ?? s) : '')
const failure = (error: Error | null) => (
  <AppErrorAlert title="设备特征库读取失败" message={error?.message} />
)

export function FingerprintCatalog({ canViewRules = false }: { canViewRules?: boolean }) {
  const [tab, setTab] = useState('overview')
  const [source, setSource] = useState<string>()
  const [sourceStatus, setSourceStatus] = useState<string>()
  const [ruleStatus, setRuleStatus] = useState<string>('converted')
  const [protocol, setProtocol] = useState<string>()
  const [role, setRole] = useState<string>()
  const [search, setSearch] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [moreOpen, setMoreOpen] = useState(false)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [coveragePage, setCoveragePage] = useState(1)
  const [coveragePageSize, setCoveragePageSize] = useState(20)
  useEffect(() => {
    const timer = globalThis.setTimeout(() => {
      const next = searchInput.trim()
      if (next !== search) {
        setSearch(next)
        setPage(1)
      }
    }, 300)
    return () => globalThis.clearTimeout(timer)
  }, [searchInput, search])
  const [selected, setSelected] = useState<Rule>()
  const [selectedSource, setSelectedSource] = useState<Source>()
  const sources = useQuery({
    queryKey: ['fingerprint-sources'],
    queryFn: ({ signal }) =>
      request<components['schemas']['FingerprintSourcePage']>(
        '/device-fingerprint-library/sources',
        { signal },
      ),
  })
  const params = new URLSearchParams({
    page: String(page),
    page_size: String(pageSize),
    q: search,
    status: ruleStatus,
  })
  if (source) params.set('source', source)
  if (protocol) params.set('protocol', protocol)
  if (role) params.set('role', role)
  const rules = useQuery({
    queryKey: ['fingerprint-source-rules', params.toString()],
    queryFn: ({ signal }) =>
      request<components['schemas']['FingerprintRulePage']>(
        `/device-fingerprint-library/rules?${params}`,
        { signal },
      ),
    enabled: tab === 'rules' && canViewRules,
    placeholderData: keepPreviousData,
  })
  // 近 24 小时命中覆盖率统计仅在切至「覆盖率」标签时按需查询，避免首屏提前触发重聚合。
  const coverage = useQuery({
    queryKey: ['fingerprint-source-coverage'],
    queryFn: ({ signal }) =>
      request<components['schemas']['FingerprintCoverage']>(
        '/device-fingerprint-library/coverage',
        { signal },
      ),
    enabled: tab === 'coverage',
  })
  const list = sources.data?.items ?? []
  const sum = (key: 'executable_count' | 'model_count' | 'raw_count') =>
    list.filter((x) => !x.kind).reduce((n, x) => n + x[key], 0)
  const tableCount = (id: string) =>
    list.find((item) => item.id === id && item.kind === 'signature_table')?.raw_count ?? 0
  const overviewStats = [
    { label: '已加载规则库', value: list.filter((s) => s.status === 'loaded').length },
    { label: '已生效规则', value: sum('executable_count') },
    { label: '型号参考库', value: sum('model_count') + tableCount('model_catalog') },
    { label: 'SNMP 企业号', value: tableCount('snmp_enterprise') },
    { label: '厂商类型参考', value: tableCount('vendor_prior') },
    { label: 'DNS-SD 服务类型', value: tableCount('service_type') },
    {
      label: 'MAC 厂商库',
      value: list.filter((s) => s.kind === 'oui').reduce((n, s) => n + s.raw_count, 0),
    },
    { label: '近 24 小时命中终端', value: coverage.data?.matched_endpoints },
    {
      label: '外部域名库',
      value: list.filter((s) => s.kind === 'domain').reduce((n, s) => n + s.raw_count, 0),
    },
  ].filter(
    (item): item is { label: string; value: number } =>
      typeof item.value === 'number' && item.value !== 0,
  )

  const sourceName = (id: string) => list.find((s) => s.id === id)?.name ?? id
  const coverageItems = coverage.data?.items ?? []
  const coveragePageCount = Math.max(1, Math.ceil(coverageItems.length / coveragePageSize))
  const visibleCoveragePage = Math.min(coveragePage, coveragePageCount)
  const visibleCoverage = coverageItems.slice(
    (visibleCoveragePage - 1) * coveragePageSize,
    visibleCoveragePage * coveragePageSize,
  )
  const shortVersion = (version?: string) =>
    version && version.length > 24 ? `${version.slice(0, 12)}…` : version
  const coverageColumns: ColumnsType<CoverageItem> = [
    { title: '来源', key: 'source', width: 200, render: (_, item) => sourceName(item.source_id) },
    {
      title: '命中终端数',
      dataIndex: 'endpoint_count',
      width: 130,
      render: (value?: number) => value ?? 0,
    },
    {
      title: '匹配次数',
      dataIndex: 'evaluation_match_count',
      width: 130,
      render: (value?: number) => value ?? 0,
    },
    {
      title: '确认结论数',
      dataIndex: 'confirmed_count',
      width: 130,
      render: (value?: number) => value ?? 0,
    },
    {
      title: '冲突数',
      dataIndex: 'conflict_count',
      width: 120,
      render: (value?: number) => value ?? 0,
    },
  ]
  const filter = (setter: (v: string | undefined) => void) => (v: string | undefined) => {
    setter(v)
    setPage(1)
  }
  const filters = (
    <AppTableBar
      searchPlaceholder="品牌、型号、规则名称"
      searchValue={searchInput}
      onSearchChange={setSearchInput}
      filters={
        <>
          <Select
            aria-label="指纹来源筛选"
            placeholder="全部来源"
            allowClear
            value={source}
            onChange={filter(setSource)}
            options={list.map((s) => ({ value: s.id, label: s.name }))}
          />
          <Button size="small" type="text" onClick={() => setMoreOpen((value) => !value)}>
            {moreOpen ? '收起筛选' : '更多筛选'}
            {[protocol, role, tab === 'sources' ? sourceStatus : undefined].filter(Boolean).length
              ? `（${[protocol, role, tab === 'sources' ? sourceStatus : undefined].filter(Boolean).length}）`
              : ''}
          </Button>
        </>
      }
      panel={
        moreOpen ? (
          <div className="app-filter-panel">
            <Select
              aria-label="指纹协议筛选"
              placeholder="全部协议"
              allowClear
              value={protocol}
              onChange={filter(setProtocol)}
              options={[...new Set(list.flatMap((s) => s.protocols))]
                .sort()
                .map((v) => ({ value: v, label: v }))}
            />
            <Select
              aria-label="指纹品类筛选"
              placeholder="全部品类"
              allowClear
              value={role}
              onChange={filter(setRole)}
              options={[...new Set(list.flatMap((s) => s.categories))]
                .sort()
                .map((v) => ({ value: v, label: label(v) }))}
            />
            {tab === 'sources' ? (
              <Select
                aria-label="规则库状态筛选"
                placeholder="全部状态"
                allowClear
                value={sourceStatus}
                onChange={filter(setSourceStatus)}
                options={['loaded', 'registered', 'pending_adapter', 'license_required'].map(
                  (v) => ({
                    value: v,
                    label: label(v),
                  }),
                )}
              />
            ) : (
              <Select
                aria-label="规则类别筛选"
                value={ruleStatus}
                onChange={(v) => {
                  setRuleStatus(v)
                  setPage(1)
                }}
                options={['converted', 'dictionary'].map((v) => ({
                  value: v,
                  label: label(v),
                }))}
              />
            )}
          </div>
        ) : undefined
      }
    />
  )
  if (sources.isLoading) return <Skeleton active />
  if (sources.isError) return failure(sources.error)
  const sourceColumns: ColumnsType<Source> = [
    {
      title: '来源',
      key: 'name',
      width: 260,
      render: (_, source) => (
        <div className="fingerprint-source-name">
          <strong>{source.name}</strong>
          <span
            className="fingerprint-ident fingerprint-source-meta"
            title={[source.license, source.version].filter(Boolean).join(' · ')}
          >
            {source.license}
            {source.version ? ` · ${shortVersion(source.version)}` : ''}
          </span>
        </div>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 120,
      render: (value: string) => (
        <Tag color={value === 'loaded' ? 'blue' : 'default'}>{label(value)}</Tag>
      ),
    },
    {
      title: '已生效规则',
      dataIndex: 'executable_count',
      width: 110,
      render: (value: number) => formatCount(value),
    },
    {
      title: '型号参考',
      dataIndex: 'model_count',
      width: 100,
      render: (value: number) => formatCount(value),
    },
    {
      title: '操作',
      key: 'actions',
      width: 200,
      render: (_, source) => (
        <div className="fingerprint-actions">
          <Button onClick={() => setSelectedSource(source)}>来源详情</Button>
          <Button
            disabled={!!source.kind}
            onClick={() => {
              setSource(source.id)
              setRuleStatus(
                source.executable_count === 0 && source.model_count > 0 ? 'dictionary' : 'converted',
              )
              setPage(1)
              setTab('rules')
            }}
          >
            {source.kind ? '内置引擎' : '查看规则'}
          </Button>
        </div>
      ),
    },
  ]
  const sourceTable = (items: Source[]) => (
    <div className="list-table-scroll">
      <AppTable
        rowKey="id"
        columns={sourceColumns}
        dataSource={items}
        tableLayout="fixed"
        scroll={{ x: 860 }}
      />
    </div>
  )
  const ruleColumns: ColumnsType<Rule> = [
    {
      title: '规则名称',
      key: 'name',
      width: 280,
      render: (_, rule) => (
        <div className="fingerprint-rule-name">
          <strong className="fingerprint-ident">{rule.name}</strong>
          <Tag color={rule.status === 'converted' ? 'blue' : 'default'}>{label(rule.status)}</Tag>
        </div>
      ),
    },
    { title: '来源', key: 'source', width: 160, render: (_, rule) => sourceName(rule.source_id) },
    { title: '协议', dataIndex: 'protocol', width: 100 },
    { title: '识别方向', dataIndex: 'direction', width: 100, render: (value: string) => label(value) },
    {
      title: '设备品类',
      dataIndex: 'role',
      width: 110,
      render: (value: string) => label(value),
    },
    {
      title: '品牌 / 型号',
      key: 'model',
      render: (_, rule) =>
        `${rule.brand ?? ''} ${rule.model ?? ''}`.trim() +
        (rule.hardware_version && rule.hardware_version !== '-'
          ? ` · ${rule.hardware_version}`
          : ''),
    },
    {
      title: '操作',
      key: 'actions',
      width: 120,
      render: (_, rule) => <Button onClick={() => setSelected(rule)}>条件与依据</Button>,
    },
  ]
  return (
    <section className="fingerprint-catalog" aria-label="多来源设备指纹库">
      <Typography.Title level={4}>多来源设备指纹库</Typography.Title>
      <Tabs
        activeKey={tab}
        onChange={(v) => {
          setTab(v)
          setPage(1)
        }}
        items={[
          {
            key: 'overview',
            label: '总览',
            children: (
              <>
                <div className="fingerprint-overview-stats">
                  {overviewStats.map((stat) => (
                    <div className="fingerprint-overview-stat" key={stat.label}>
                      <span>{stat.label}</span>
                      <strong>{formatCount(stat.value)}</strong>
                    </div>
                  ))}
                </div>
                {sourceTable(list.filter((s) => s.status === 'loaded'))}
              </>
            ),
          },
          {
            key: 'sources',
            label: '规则库列表',
            children: (
              <>
                {filters}
                {sourceTable(
                  list.filter(
                    (s) =>
                      (!source || s.id === source) &&
                      (!protocol || s.protocols.includes(protocol)) &&
                      (!role || s.categories.includes(role)) &&
                      (!sourceStatus || s.status === sourceStatus) &&
                      (!search ||
                        `${s.name} ${s.reason ?? ''}`.toLowerCase().includes(search.toLowerCase())),
                  ),
                )}
              </>
            ),
          },
          {
            key: 'rules',
            label: '规则检索',
            disabled: !canViewRules,
            children: (
              <>
                {filters}
                {rules.isLoading ? (
                  <Skeleton active />
                ) : rules.isError ? (
                  failure(rules.error)
                ) : (
                  <>
                    <AppListHeader
                      title="规则检索"
                      count={`${formatCount(rules.data?.total ?? 0)} 条`}
                    />
                    <div className="list-table-scroll">
                      <AppTable
                        rowKey="id"
                        columns={ruleColumns}
                        dataSource={rules.data?.items ?? []}
                        tableLayout="fixed"
                        scroll={{ x: 1000 }}
                        locale={{ emptyText: '暂无匹配规则' }}
                      />
                    </div>
                    <AppServerPagination
                      page={page}
                      pageSize={pageSize}
                      total={rules.data?.total}
                      onChange={(next, size) => {
                        setPage(next)
                        setPageSize(size)
                      }}
                    />
                  </>
                )}
              </>
            ),
          },
          {
            key: 'coverage',
            label: '命中统计',
            children: coverage.isLoading ? (
              <Skeleton active />
            ) : coverage.isError ? (
              failure(coverage.error)
            ) : (
              <>
                {coverage.data?.as_of && (
                  <Typography.Paragraph type="secondary">
                    统计时间 {formatDateTime(coverage.data.as_of)}（近 24 小时）
                  </Typography.Paragraph>
                )}
                {coverage.data?.status !== 'ready' ? (
                  <AppEmptyState
                    description={
                      coverage.data?.status === 'stale'
                        ? '命中统计刷新中，请稍后查看'
                        : '命中统计正在汇总'
                    }
                  />
                ) : (
                  <>
                    <AppListHeader
                      title="各规则库近 24 小时命中情况"
                      count={`${coverage.data.items.length} 个来源`}
                    />
                    <div className="list-table-scroll">
                      <AppTable
                        rowKey="source_id"
                        columns={coverageColumns}
                        dataSource={visibleCoverage}
                        tableLayout="fixed"
                        scroll={{ x: 760 }}
                        locale={{ emptyText: '暂无命中记录' }}
                      />
                    </div>
                    <AppServerPagination
                      page={visibleCoveragePage}
                      pageSize={coveragePageSize}
                      total={coverageItems.length}
                      onChange={(next, size) => {
                        setCoveragePage(next)
                        setCoveragePageSize(size)
                      }}
                      totalText={`共 ${coverageItems.length} 条`}
                    />
                  </>
                )}
              </>
            ),
          },
        ]}
      />
      <Drawer
        open={!!selected}
        onClose={() => setSelected(undefined)}
        title={selected?.name}
        className="fingerprint-detail"
      >
        <Descriptions
          column={1}
          items={
            selected
              ? [
                  {
                    key: 'source',
                    label: '来源',
                    children: sourceName(selected.source_id),
                  },
                  {
                    key: 'v',
                    label: '版本',
                    children: <span className="fingerprint-ident">{selected.version}</span>,
                  },
                  {
                    key: 'direction',
                    label: '识别方向',
                    children: label(selected.direction),
                  },
                  {
                    key: 'strength',
                    label: '证据级别',
                    children: label(selected.strength),
                  },
                  {
                    key: 'state',
                    label: '状态',
                    children: label(selected.status),
                  },
                ]
              : []
          }
        />
        {selected?.conditions && selected.conditions.length > 0 && (
          <>
            <Typography.Title level={5}>匹配条件（同时满足）</Typography.Title>
            {selected.conditions.map((c, i) => (
              <pre className="fingerprint-code" key={i}>
                {c.field} · {c.operator}
                {'\n'}
                {c.value}
              </pre>
            ))}
          </>
        )}
        {selected?.examples && selected.examples.length > 0 && (
          <>
            <Typography.Title level={5}>匹配示例</Typography.Title>
            {selected.examples.map((e, i) => (
              <pre className="fingerprint-code" key={i}>
                {e.match ? '应命中' : '不应命中'}
                {'\n'}
                {JSON.stringify(e.values, null, 2)}
              </pre>
            ))}
          </>
        )}
      </Drawer>
      <Drawer
        open={!!selectedSource}
        onClose={() => setSelectedSource(undefined)}
        title={selectedSource?.name}
        className="fingerprint-detail"
      >
        <Descriptions
          column={1}
          items={
            selectedSource
              ? [
                  {
                    key: 'version',
                    label: '版本',
                    children: <span className="fingerprint-ident">{selectedSource.version}</span>,
                  },
                  {
                    key: 'license',
                    label: '数据许可',
                    children: selectedSource.license,
                  },
                  {
                    key: 'count',
                    label: '已生效规则数',
                    children: formatCount(selectedSource.executable_count),
                  },
                  {
                    key: 'models',
                    label: '型号参考数',
                    children: formatCount(selectedSource.model_count),
                  },
                ]
              : []
          }
        />
      </Drawer>
    </section>
  )
}
