import '../styles/pages/shared-access.css'
import '../styles/pages/devices.css'
import { Notice as Alert } from '../shared/ui/Notice'
import { safeReturnTo, detailPath } from '../shared/routing/returnTo'
import { useEffect, useState } from 'react'
import { CaseHistoryList } from './CaseHistoryList'
import { Link, useParams, useSearchParams, useLocation } from 'react-router-dom'
import {
  App as AntApp,
  Button,
  Card,
  Descriptions,
  Divider,
  Input,
  Select,
  Space,
  Tabs,
  Tag,
  Timeline,
  Typography,
} from 'antd'

import { CaseAssessment } from '../entities/risk/CaseAssessment'
import { routerDeviceRecognitionPercent } from '../entities/device/deviceConfidence'
import { can } from '../shared/auth/permissions'
import { useCase, useCaseMutation, useGlobalReadOnly, useSession } from '../shared/api/queries'
import { AppErrorAlert, AppLoadingState, AppPageHeader, formatDateTime } from '../shared/ui'

export function CaseDetailsPage() {
  const { message } = AntApp.useApp()
  const [params] = useSearchParams()
  const location = useLocation()
  const { caseId = '' } = useParams()
  const item = useCase(caseId)
  const mutation = useCaseMutation()
  const session = useSession()
  const globalReadOnly = useGlobalReadOnly()
  const [comment, setComment] = useState('')
  const [assignee, setAssignee] = useState('')
  const serverAssignee = item.data?.assignee_id ?? ''
  useEffect(() => {
    setAssignee(serverAssignee)
  }, [caseId, serverAssignee])
  if (item.isLoading) return <AppLoadingState rows={8} />
  if (item.isError || !item.data) return <AppErrorAlert title="案件不存在或已超过保留期" />
  const data = item.data
  const sharedEvidence = data.evidence_snapshot?.shared_access
  const routerEvidence = data.evidence_snapshot?.router_observation
  const writable = can(session.data, 'cases:write') && !globalReadOnly
  const mutate = (
    operation: 'assign' | 'status' | 'priority' | 'disposition' | 'comment',
    value: string,
    onSuccess?: () => void,
  ) =>
    mutation.mutate(
      { caseId: data.case_id, operation, value },
      {
        onSuccess: () => {
          message.success('案件已更新')
          onSuccess?.()
        },
        onError: (err: unknown) =>
          message.error(err instanceof Error ? err.message : '案件更新失败'),
      },
    )
  return (
    <main className="page">
      <AppPageHeader
        title={`案件详情${data.account_id || data.ip ? ` · ${data.account_id || data.ip}` : ''}`}
        subtitle="查看风险依据、关联身份、证据与处置记录"
        extra={<Link to={safeReturnTo(params.get('return_to'), '/cases')}>返回案件队列</Link>}
      />
      {!writable && <Alert showIcon title="当前角色只有查看权限" type="info" />}
      {data.identity_blocker && (
        <Alert
          className="margin-bottom-md"
          showIcon
          title="身份定位未满足自动处置条件"
          description={data.identity_blocker}
          type={data.identity_conflict ? 'error' : 'warning'}
        />
      )}
      <Card className="surface-card" title="案件摘要">
        <Space wrap>
          <CaseAssessment item={data} showConfidence />
          <Tag>{caseStatusText(data.status)}</Tag>
        </Space>
        <Descriptions
          className="margin-top-md"
          column={{ xs: 1, md: 3 }}
          items={[
            {
              key: 'ip',
              label: 'IP',
              children: (
                <Link
                  to={detailPath(
                    `/ips/${encodeURIComponent(data.ip ?? '')}`,
                    location.pathname + location.search,
                  )}
                >
                  {data.ip || ''}
                </Link>
              ),
            },
            {
              key: 'account',
              label: '账号',
              children: data.account_id || '',
            },
            {
              key: 'endpoint',
              label: '终端',
              children: data.endpoint_id || '',
            },
            {
              key: 'campus',
              label: '校区/楼宇',
              children: [data.campus_id, data.building_id].filter(Boolean).join(' / ') || '',
            },
            {
              key: 'access',
              label: 'SSID / VLAN / AP',
              children: [data.ssid, data.vlan, data.ap].filter(Boolean).join(' / ') || '',
            },
            {
              key: 'due',
              label: 'SLA 截止',
              children: formatDateTime(data.due_at),
            },
          ]}
        />
      </Card>
      <Card className="surface-card margin-top-md operations-tabs-surface">
        <Tabs
          destroyOnHidden
          items={[
            {
              key: 'operations',
              label: '协同处置',
              children: (
                <>
                  <Space wrap>
                    <Space.Compact>
                      <Input
                        aria-label="负责人"
                        className="case-assignee-input"
                        disabled={!writable}
                        placeholder="负责人账号"
                        value={assignee}
                        onChange={(event) => setAssignee(event.target.value)}
                        onPressEnter={() => mutate('assign', assignee.trim())}
                      />
                      <Button
                        loading={mutation.isPending}
                        disabled={!writable || mutation.isPending || assignee.trim() === serverAssignee}
                        onClick={() => mutate('assign', assignee.trim())}
                      >
                        分派
                      </Button>
                    </Space.Compact>
                    <Select
                      aria-label="案件状态"
                      disabled={!writable}
                      value={data.status}
                      onChange={(value) => mutate('status', value)}
                      options={caseNextStatuses(data.status).map((value) => ({
                        value,
                        label: caseStatusText(value),
                      }))}
                    />
                    <Select
                      aria-label="优先级"
                      disabled={!writable}
                      value={data.priority}
                      onChange={(value) => mutate('priority', value)}
                      options={[
                        { value: 'high', label: '高' },
                        { value: 'medium', label: '中' },
                        { value: 'low', label: '低' },
                      ]}
                    />
                    <Select
                      aria-label="复核结论"
                      disabled={!writable}
                      placeholder="选择复核结论"
                      onChange={(value) => mutate('disposition', value)}
                      options={[
                        ...(data.risk_kind === 'shared_access'
                          ? [{ value: 'confirmed_shared_access', label: '确认共享上网' }]
                          : []),
                        ...(data.risk_kind === 'router_observation'
                          ? [{ value: 'confirmed_router', label: '确认路由设备' }]
                          : []),
                        { value: 'false_positive', label: '误报' },
                        { value: 'benign', label: '良性' },
                        { value: 'needs_more_data', label: '需要更多数据' },
                      ]}
                    />
                  </Space>
                  <Divider />
                  <Input.TextArea
                    disabled={!writable}
                    placeholder="补充调查记录"
                    value={comment}
                    onChange={(event) => setComment(event.target.value)}
                  />
                  <Button
                    className="margin-top-sm"
                    loading={mutation.isPending}
                    disabled={!writable || mutation.isPending || comment.trim().length < 2}
                    onClick={() => mutate('comment', comment, () => setComment(''))}
                  >
                    添加记录
                  </Button>
                  <CaseHistoryList
                    caseId={data.case_id}
                    kind="comments"
                    total={data.history_page?.comments?.total}
                  />
                </>
              ),
            },
            {
              key: 'evidence',
              label: '证据快照',
              children: (
                <>
                  <Typography.Paragraph>
                    {sharedEvidence
                      ? sharedEvidence.strong_anchor === 'authenticated_router'
                        ? '认证终端的镜像活动与路由器身份证据一致，已确认共享。'
                        : `当前完整窗口确认至少 ${sharedEvidence.device_lower_bound} 个终端共享接入；核心依据：${strongAnchorName(sharedEvidence.strong_anchor)}；覆盖状态：完整。`
                      : routerEvidence
                        ? `${routerEvidence.brand || ''}${routerEvidence.model ? ` ${routerEvidence.model}` : ''}，设备角色为路由器，设备识别度 ${routerDeviceRecognitionPercent(routerEvidence)}%。`
                        : data.evidence_snapshot?.event_count
                          ? `共 ${data.evidence_snapshot.event_count} 条事件。`
                          : ''}
                  </Typography.Paragraph>
                  <Typography.Text type="secondary">
                    案件保存发现时证据，规则更新不会覆盖历史判断。
                  </Typography.Text>
                  <CaseHistoryList
                    caseId={data.case_id}
                    kind="evidence"
                    total={data.history_page?.evidence?.total}
                  />
                </>
              ),
            },
            {
              key: 'timeline',
              label: `活动记录 ${(data.timeline ?? []).length}`,
              children: (
                <>
                  <Timeline
                    items={(data.timeline ?? [])
                      .slice()
                      .reverse()
                      .map((event) => ({
                        children: (
                          <div>
                            <Typography.Text strong>{event.type}</Typography.Text>
                            <div>
                              <Typography.Text type="secondary">
                                {event.actor_id} · {formatDateTime(event.created_at)}
                              </Typography.Text>
                            </div>
                          </div>
                        ),
                      }))}
                  />
                  <CaseHistoryList
                    caseId={data.case_id}
                    kind="timeline"
                    total={data.history_page?.timeline?.total}
                  />
                </>
              ),
            },
          ]}
        />
      </Card>
    </main>
  )
}

const caseTransitions: Record<string, string[]> = {
  new: ['new', 'assigned', 'investigating', 'waiting_data'],
  assigned: ['assigned', 'investigating', 'waiting_data'],
  investigating: ['investigating', 'waiting_data'],
  waiting_data: ['waiting_data', 'investigating'],
  resolved: ['resolved', 'closed', 'reopened'],
  closed: ['closed', 'reopened'],
  reopened: ['reopened', 'assigned', 'investigating', 'waiting_data'],
}
const caseStatusNames: Record<string, string> = {
  new: '新建',
  assigned: '已分派',
  investigating: '调查中',
  waiting_data: '等待数据',
  resolved: '已解决',
  closed: '已关闭',
  reopened: '重新打开',
}
function caseNextStatuses(status: string) {
  return caseTransitions[status] ?? [status]
}
function caseStatusText(status: string) {
  return caseStatusNames[status] ?? status
}

function strongAnchorName(value: string) {
  if (value === 'ieee1905_association') return 'EasyMesh 当前关联终端'
  if (value === 'coexisting_device_models') return '当前窗口物理设备共现'
  return value
}
