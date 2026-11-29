import '../styles/pages/system.css'
import { useState } from 'react'
import { App as AntApp, Button, Card, Form, Input, Select, Space, Tabs, Tag } from 'antd'
import type { ColumnsType } from 'antd/es/table'

import { useSession, useUserMutation, useUsers } from '../shared/api/queries'
import type { LocalUser, UserMutation } from '../shared/api/types'
import { can, roleLabels } from '../shared/auth/permissions'
import {
  AppErrorAlert,
  AppFormModal,
  AppListHeader,
  AppLoadingState,
  AppServerPagination,
  AppTable,
  useServerPagination,
} from '../shared/ui'
import { statusColor } from '../shared/ui/status'
import { useUrlState } from '../shared/ui/useUrlState'
import { OrganizationPage } from './OrganizationPage'

// 组织与权限整合页：合并原“用户权限”与“校区与网络区域”。
export function SecuritySettingsPage() {
  const session = useSession()
  const canManageUsers = can(session.data, 'users:manage')
  const canReadOrganization = can(session.data, 'organization:read')
  const defaultSection = canManageUsers ? 'users' : 'organization'
  const [section, setSection] = useUrlState('tab', defaultSection, ['users', 'organization'])
  const sectionItems = [
    ...(canManageUsers ? [{ key: 'users', label: '用户权限' }] : []),
    ...(canReadOrganization ? [{ key: 'organization', label: '校区与网络区域' }] : []),
  ]
  if (sectionItems.length === 0) {
    return (
      <main className="page">
        <AppErrorAlert title="当前账号暂无访问该页面的权限" />
      </main>
    )
  }
  const activeSection = sectionItems.some((item) => item.key === section)
    ? section
    : sectionItems[0].key

  return (
    <main className="page">
      {sectionItems.length > 1 && (
        <section className="surface">
          <Tabs activeKey={activeSection} onChange={setSection} items={sectionItems} />
        </section>
      )}
      {activeSection === 'organization' ? <OrganizationPage embedded /> : <UsersPanel />}
    </main>
  )
}

function UsersPanel() {
  const { message } = AntApp.useApp()
  const userPage = useServerPagination('users_')
  const users = useUsers({ limit: userPage.pageSize, cursor: userPage.cursor })
  const userMutation = useUserMutation()
  const [userOpen, setUserOpen] = useState(false)
  const [resetTarget, setResetTarget] = useState<LocalUser | null>(null)
  const [userForm] = Form.useForm<UserMutation>()
  const [resetForm] = Form.useForm<{ password: string }>()
  if (users.isLoading) return <AppLoadingState rows={6} />
  if (users.isError) return <AppErrorAlert title="用户权限读取失败" />
  const userColumns: ColumnsType<LocalUser> = [
    {
      title: '账号',
      dataIndex: 'username',
      render: (value) => <span className="nowrap-cell">{value}</span>,
    },
    {
      title: '姓名',
      dataIndex: 'display_name',
      render: (value) => <span className="nowrap-cell">{value}</span>,
    },
    {
      title: '角色',
      dataIndex: 'role',
      render: (value) => <Tag>{roleLabels[value] ?? value}</Tag>,
    },
    {
      title: '状态',
      dataIndex: 'disabled',
      render: (value) => (
        <Tag color={statusColor(value ? 'disabled' : 'ok')}>{value ? '已停用' : '正常'}</Tag>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      render: (_, item) => (
        <Space wrap>
          <Button
            disabled={userMutation.isPending}
            onClick={() =>
              userMutation.mutate(
                {
                  userId: item.user_id,
                  operation: item.disabled ? 'enable' : 'disable',
                  payload: {},
                },
                {
                  onSuccess: () => message.success(item.disabled ? '用户已启用' : '用户已停用'),
                  onError: (err) => message.error(err instanceof Error ? err.message : '操作失败'),
                },
              )
            }
            size="small"
          >
            {item.disabled ? '启用' : '停用'}
          </Button>
          <Button
            disabled={userMutation.isPending}
            onClick={() => {
              resetForm.resetFields()
              setResetTarget(item)
            }}
            size="small"
          >
            重置密码
          </Button>
        </Space>
      ),
    },
  ]
  return (
    <>
      <Card>
        <AppListHeader title="用户权限" count={`${users.data?.page.total ?? 0} 条`} />
        <div className="tab-toolbar">
          <Button type="primary" onClick={() => setUserOpen(true)}>
            新建用户
          </Button>
        </div>
        <AppTable
          className="compact-list-table"
          columns={userColumns}
          dataSource={users.data?.items ?? []}
          pagination={false}
          rowKey="user_id"
          size="small"
        />
        <AppServerPagination
          page={userPage.page}
          pageSize={userPage.pageSize}
          total={users.data?.page.total}
          onChange={userPage.update}
        />
      </Card>
      <AppFormModal
        title="新建本地用户"
        open={userOpen}
        confirmLoading={userMutation.isPending}
        onCancel={() => setUserOpen(false)}
        onOk={() => {
          void (async () => {
            try {
              const payload = await userForm.validateFields()
              await userMutation.mutateAsync({ payload })
              setUserOpen(false)
              userForm.resetFields()
              message.success('用户已创建')
            } catch (err) {
              if (err && typeof err === 'object' && 'errorFields' in err) return
              message.error(err instanceof Error ? err.message : '创建用户失败')
            }
          })()
        }}
      >
        <Form form={userForm} layout="vertical">
          <Form.Item name="username" label="登录账号" rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item name="display_name" label="姓名" rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item name="role" label="角色" rules={[{ required: true }]}>
            <Select
              options={Object.entries(roleLabels).map(([value, label]) => ({
                value,
                label,
              }))}
            />
          </Form.Item>
          <Form.Item name="password" label="初始密码" rules={[{ required: true, min: 12 }]}>
            <Input.Password />
          </Form.Item>
        </Form>
      </AppFormModal>
      <AppFormModal
        title={resetTarget ? `重置 ${resetTarget.username} 的密码` : '重置密码'}
        open={resetTarget !== null}
        confirmLoading={userMutation.isPending}
        onCancel={() => {
          setResetTarget(null)
          resetForm.resetFields()
        }}
        onOk={() => {
          void (async () => {
            try {
              const { password } = await resetForm.validateFields()
              if (!resetTarget) return
              await userMutation.mutateAsync({
                userId: resetTarget.user_id,
                operation: 'password',
                payload: { password },
              })
              setResetTarget(null)
              resetForm.resetFields()
              message.success('密码已重置，原会话已失效')
            } catch (err) {
              if (err && typeof err === 'object' && 'errorFields' in err) return
              message.error(err instanceof Error ? err.message : '重置密码失败')
            }
          })()
        }}
      >
        <Form form={resetForm} layout="vertical">
          <Form.Item
            name="password"
            label="新密码"
            rules={[{ required: true, min: 12, message: '密码至少 12 位' }]}
          >
            <Input.Password placeholder="至少 12 位" autoComplete="new-password" />
          </Form.Item>
        </Form>
      </AppFormModal>
    </>
  )
}
