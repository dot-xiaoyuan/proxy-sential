import { Notice as Alert } from '../shared/ui/Notice'
import { OperationTaskProgress } from '../shared/ui/OperationTaskProgress'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { NavLink, Navigate, Outlet, useLocation, useNavigate } from 'react-router-dom'
import {
  AlertOutlined,
  DashboardOutlined,
  LaptopOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  SafetyCertificateOutlined,
  SettingOutlined,
  UserOutlined,
} from '@ant-design/icons'
import { Button, Drawer, Layout, Menu, Space, Spin, Typography } from 'antd'
import type { MenuProps } from 'antd'

import { useLicenseStatus, useLogout, useSession } from '../shared/api/queries'
import { LoginPage } from '../pages/LoginPage'
import { formatRoleLabel } from '../shared/auth/permissions'
import { AppBrandLogo } from '../shared/ui/AppBrandLogo'
import {
  canAccessRoute,
  isLicenseExemptRoute,
  routeOwner,
  visibleNavigation,
} from './navigation'
import { prefetchRoute } from './routePages'
import { OnboardingGuide } from '../features/guide/OnboardingGuide'
import type { Session } from '../shared/api/types'

const navigationIcons: Record<string, ReactNode> = {
  situation: <DashboardOutlined />,
  risk: <AlertOutlined />,
  assets: <LaptopOutlined />,
  strategy: <SafetyCertificateOutlined />,
  system: <SettingOutlined />,
}

function buildNavItems(session: Session, licenseBlocked: boolean): MenuProps['items'] {
  return visibleNavigation(session).map((group) => ({
    key: group.key,
    label: group.title,
    icon: navigationIcons[group.key],
    children: group.items.map((entry) => {
      const locked = licenseBlocked && !isLicenseExemptRoute(entry.to)
      return {
        key: entry.key,
        disabled: locked,
        label: locked ? (
          <span>{entry.title}</span>
        ) : (
          <NavLink
            to={entry.to}
            onMouseEnter={() => prefetchRoute(entry.to)}
            onFocus={() => prefetchRoute(entry.to)}
            onClick={() => {
              if (entry.to.split('?')[0] === '/devices') {
                performance.clearMarks('device-inventory-enter')
                performance.mark('device-inventory-enter')
              }
            }}
          >
            {entry.title}
          </NavLink>
        ),
      }
    }),
  }))
}

function SentinelLogo() {
  return <AppBrandLogo className="brand-logo-svg" size={26} />
}

export function AppShell() {
  const [collapsed, setCollapsed] = useState(false)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const contentRef = useRef<HTMLElement | null>(null)
  const location = useLocation()
  const navigate = useNavigate()
  const session = useSession()
  const licenseStatus = useLicenseStatus(Boolean(session.data))
  const logout = useLogout()
  const owner = routeOwner(location.pathname, location.search)
  const ownerGroupKey = owner?.group.key
  const [openKeys, setOpenKeys] = useState<string[]>(() =>
    ownerGroupKey ? [ownerGroupKey] : ['situation', 'risk'],
  )

  useEffect(() => {
    if (ownerGroupKey) {
      setOpenKeys((keys) => (keys.includes(ownerGroupKey) ? keys : [...keys, ownerGroupKey]))
    }
  }, [ownerGroupKey])

  const isMockEnabled = !import.meta.env.PROD && import.meta.env.VITE_ENABLE_MOCKS !== 'false'

  useEffect(() => {
    contentRef.current?.scrollTo({ top: 0, behavior: 'auto' })
  }, [location.pathname, location.search])

  const sessionData = session.data
  const licenseBlocked = Boolean(licenseStatus.data?.blocked)
  const navItems = useMemo(
    () => (sessionData ? buildNavItems(sessionData, licenseBlocked) : []),
    [sessionData, licenseBlocked],
  )

  if (session.isLoading || (sessionData && licenseStatus.isLoading)) {
    return (
      <main className="app-bootstrap-loading" aria-busy="true">
        <SentinelLogo />
        <Spin size="large" />
        <Typography.Text type="secondary">
          {session.isLoading ? '正在恢复会话…' : '正在检查授权状态…'}
        </Typography.Text>
      </main>
    )
  }
  if (session.isError || !sessionData) return <LoginPage />

  const allowedRoute = canAccessRoute(sessionData, location.pathname, location.search)
  const isLicensePage = location.pathname === '/settings/license'
  const routeNeedsLicense =
    licenseBlocked && !isLicenseExemptRoute(location.pathname, location.search)
  const showLicenseBlockedNotice = Boolean(licenseBlocked && !isLicensePage && !routeNeedsLicense)
  const showLicenseWarning = Boolean(!licenseBlocked && licenseStatus.data?.warning)

  const menu = (
    <Menu
      inlineIndent={16}
      items={navItems}
      mode="inline"
      selectedKeys={owner ? [owner.entry.key] : []}
      openKeys={collapsed ? undefined : openKeys}
      onOpenChange={setOpenKeys}
      theme="light"
      onClick={() => setDrawerOpen(false)}
    />
  )

  return (
    <Layout className="app-shell">
      <Layout.Sider
        className="app-sider"
        collapsed={collapsed}
        collapsible
        onCollapse={setCollapsed}
        theme="light"
        trigger={null}
        width={232}
      >
        <div className="brand">
          <SentinelLogo />
          {!collapsed && (
            <div className="brand-copy">
              <div className="brand-title">防代理监测系统</div>
              <div className="brand-subtitle">高校共享上网治理平台</div>
            </div>
          )}
        </div>
        {menu}
      </Layout.Sider>
      <Layout className="app-main-layout">
        <Layout.Header className="app-header">
          <Space>
            <Button
              aria-label={collapsed ? '展开导航' : '收起导航'}
              className="desktop-menu-button"
              icon={collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
              onClick={() => setCollapsed(!collapsed)}
              type="text"
            />
            <Button
              aria-label="打开导航"
              className="mobile-menu-button"
              icon={<MenuUnfoldOutlined />}
              onClick={() => setDrawerOpen(true)}
              type="text"
            />
            {isMockEnabled && <span className="mock-badge">Mock API Active</span>}
            {owner && (
              <div className="app-current-page">
                <span className="app-current-group">{owner.group.title}</span>
                <h1 className="app-current-title">{owner.entry.title}</h1>
              </div>
            )}
          </Space>
          <Space size="middle">
            {!licenseBlocked && <OnboardingGuide session={sessionData} />}
            <div className="user-session-badge">
              <UserOutlined className="text-primary-color" />
              <Typography.Text strong className="font-size-md">
                {sessionData.user.name}
              </Typography.Text>
              <Typography.Text type="secondary" className="font-size-sm user-session-role">
                ({formatRoleLabel(sessionData.role)})
              </Typography.Text>
              <Button
                loading={logout.isPending}
                onClick={() => logout.mutate()}
                size="small"
                type="text"
              >
                退出
              </Button>
            </div>
          </Space>
        </Layout.Header>
        <Layout.Content className="app-content" ref={contentRef}>
          <OperationTaskProgress />
          {showLicenseBlockedNotice && (
            <div className="license-banner-wrap">
              <Alert
                showIcon
                type="warning"
                title="系统尚未激活授权：当前仅开放部署配置、认证对接与策略预配置，监测与自动处置已暂停"
                action={
                  <Button
                    size="small"
                    type="link"
                    onClick={() => navigate('/settings/license')}
                  >
                    前往授权管理
                  </Button>
                }
              />
            </div>
          )}
          {showLicenseWarning && (
            <div className="license-banner-wrap">
              <Alert
                showIcon
                type="warning"
                title={licenseStatus.data?.reason || '系统授权即将到期，请及时续期'}
                action={
                  !isLicensePage ? (
                    <Button
                      size="small"
                      type="link"
                      onClick={() => navigate('/settings/license')}
                    >
                      前往授权管理
                    </Button>
                  ) : undefined
                }
              />
            </div>
          )}
          {routeNeedsLicense ? (
            <Navigate replace to="/settings/license" />
          ) : licenseBlocked && isLicensePage ? (
            <Outlet />
          ) : allowedRoute ? (
            <Outlet />
          ) : (
            <Alert
              showIcon
              type="warning"
              title="没有访问权限"
              description="当前账号无权读取此功能，请联系管理员调整权限。"
            />
          )}
        </Layout.Content>
      </Layout>
      <Drawer
        rootClassName="mobile-nav"
        onClose={() => setDrawerOpen(false)}
        open={drawerOpen}
        placement="left"
        title="防代理监测系统"
        size={300}
      >
        {menu}
      </Drawer>
    </Layout>
  )
}
