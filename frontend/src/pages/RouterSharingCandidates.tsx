import { Notice as Alert } from '../shared/ui/Notice'
import { useEffect, useEffectEvent, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Segmented, Select, Tag, Tooltip } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { request } from '../shared/api/client'
import type { components } from '../shared/api/generated'
import {
  AppListHeader,
  AppListSection,
  AppServerPagination,
  AppTable,
  AppTableBar,
  SubjectIdentityCell,
  formatDateTime,
  useServerPagination,
} from '../shared/ui'
import { useUrlState } from '../shared/ui/useUrlState'
import { detailPath } from '../shared/routing/returnTo'
import { routerStatusLabels } from './routerLabels'

type Profiles = components['schemas']['SharedDeviceProfilePage']
type Profile = Profiles['items'][number]
const time = formatDateTime

export function RouterSharingCandidates() {
  const location = useLocation()
  const pagination = useServerPagination('router_sharing_')
  const [keyword, setKeyword] = useUrlState('router_keyword', '', undefined, [
    'router_sharing_page',
    'router_sharing_cursors',
  ])
  const [accountGroup, setAccountGroup] = useUrlState(
    'router_accounts',
    'all',
    ['all', 'linked', 'empty'],
    ['router_sharing_page', 'router_sharing_cursors'],
  )
  const [routerStatus, setRouterStatus] = useUrlState(
    'router_status',
    '',
    ['', 'candidate', 'likely', 'confirmed'],
    ['router_sharing_page', 'router_sharing_cursors'],
  )
  const [searchInput, setSearchInput] = useState(keyword)
  useEffect(() => {
    setSearchInput((cur) => (cur.trim() === keyword ? cur : keyword))
  }, [keyword])
  const applySearch = useEffectEvent((value: string) => {
    const next = value.trim()
    if (next !== keyword) setKeyword(next)
  })
  useEffect(() => {
    const timer = globalThis.setTimeout(() => applySearch(searchInput), 300)
    return () => globalThis.clearTimeout(timer)
  }, [searchInput])
  const query = new URLSearchParams({
    role: 'router',
    router_status: routerStatus,
    identity_state: 'supported',
    keyword,
    limit: String(pagination.pageSize),
    cursor: pagination.cursor,
  })
  if (accountGroup !== 'all') query.set('has_account', String(accountGroup === 'linked'))
  const profiles = useQuery({
    queryKey: ['router-sharing-candidates', query.toString()],
    queryFn: ({ signal }) => request<Profiles>(`/shared-access/devices?${query}`, { signal }),
    refetchInterval: 30000,
    refetchIntervalInBackground: false,
  })
  useEffect(() => {
    if (
      profiles.data &&
      !profiles.isFetching &&
      !profiles.data!.items.length &&
      pagination.page > 1
    )
      pagination.reset()
  }, [profiles.data, profiles.isFetching, pagination])
  const total = profiles.data?.page?.total
  const columns: ColumnsType<Profile> = [
    {
      title: '路由器信息',
      key: 'identity',
      width: 240,
      render: (_, item) => {
        const expired =
          !item.identity_current ||
          (!!item.identity_expires_at && new Date(item.identity_expires_at).getTime() <= Date.now())
        return (
          <div className="router-sharing-identity">
            <strong>{[item.brand, item.model].filter(Boolean).join(' ') || '路由器设备'}</strong>
            {item.mac && <span className="shared-access-id">物理地址：{item.mac}</span>}
            <Tag>
              {expired ? '已下线' : routerStatusLabels[item.router_status || ''] || '高度疑似'}
            </Tag>
            {item.identity_conflict && (
              <Tooltip title="同一地址关联到多台设备信息，系统已自动降级待核查">
                <Tag color="warning">设备信息待核对</Tag>
              </Tooltip>
            )}
          </div>
        )
      },
    },
    {
      title: '上网 IP / 关联账号',
      key: 'account',
      width: 260,
      render: (_, item) => (
        <SubjectIdentityCell
          accountId={item.latest_account_id}
          ip={item.ip}
          extra={
            <>
              {item.account_conflict && <Tag color="warning">账号关联待核对</Tag>}
              {!item.latest_account_id ? (
                <Tag>仅发现路由器</Tag>
              ) : (
                <Tag color="blue">已关联账号</Tag>
              )}
            </>
          }
        />
      ),
    },
    {
      title: '共享状态',
      key: 'sharing',
      width: 280,
      render: (_, item) => (
        <div className="router-sharing-relation">
          {item.current_shared ? (
            <>
              <Tag color="red">已确认共享</Tag>
              <span className="shared-access-muted">正在共享上网</span>
            </>
          ) : (
            <>
              <Tag>疑似共享</Tag>
              <span className="shared-access-muted">暂未发现下游多台设备</span>
            </>
          )}
          {item.identity_assessment_id && (
            <Link
              to={detailPath(
                `/discovery/routers/${encodeURIComponent(item.identity_assessment_id)}`,
                location.pathname + location.search,
              )}
            >
              查看路由器详情
            </Link>
          )}
        </div>
      ),
    },
    {
      title: '最近活跃',
      key: 'seen',
      width: 160,
      render: (_, item) => (
        <div className="router-sharing-seen">
          <time>{time(item.last_observed_at)}</time>
          {item.last_shared_observation_id && (
            <Link
              to={detailPath(
                `/shared-access/observations/${encodeURIComponent(item.last_shared_observation_id)}`,
                location.pathname + location.search,
              )}
            >
              查看共享详情
            </Link>
          )}
        </div>
      ),
    },
  ]
  return (
    <>
      <AppTableBar
        searchPlaceholder="搜索 IP、物理地址、账号、品牌或型号"
        searchValue={searchInput}
        onSearchChange={setSearchInput}
        filters={
          <>
            <Segmented
              className="shared-account-range"
              aria-label="账号关联范围"
              value={accountGroup}
              options={[
                { label: '全部账号', value: 'all' },
                { label: '已关联账号', value: 'linked' },
                { label: '未关联账号', value: 'empty' },
              ]}
              onChange={setAccountGroup}
            />
            <Select
              aria-label="路由器状态"
              className="shared-profile-filter"
              value={routerStatus}
              onChange={setRouterStatus}
              options={[
                { value: '', label: '全部状态' },
                ...Object.entries(routerStatusLabels).map(([value, label]) => ({ value, label })),
              ]}
            />
          </>
        }
      />
      <section className="surface">
        <AppListHeader
          title="路由器共享核查"
          count={total === undefined ? undefined : `${total} 条`}
          actions={<Link to="/devices?tab=network&routers_view=router">查看全部路由器</Link>}
        />
        <p className="shared-access-muted router-sharing-note">
          展示当前在线的路由器设备及校园网账号关联情况。
        </p>
        {profiles.data?.freshness_state === 'stale' && (
          <Alert
            type="warning"
            showIcon
            title="设备信息处理有延迟"
            description="以下为最后一次成功生成的设备信息。"
          />
        )}
        <AppListSection
          isError={profiles.isError}
          errorTitle="路由器记录读取失败"
          isLoading={profiles.isLoading}
          loadingRows={4}
          isEmpty={!profiles.data?.items.length}
          emptyText="当前筛选下暂无路由器记录；可切换身份状态或账号范围，历史信息可在共享终端档案查看。"
        >
          <AppTable
            rowKey="profile_id"
            columns={columns}
            dataSource={profiles.data?.items ?? []}
            scroll={{ x: 960 }}
          />
        </AppListSection>
        <AppServerPagination
          page={pagination.page}
          pageSize={pagination.pageSize}
          total={total}
          onChange={pagination.update}
        />
      </section>
    </>
  )
}
