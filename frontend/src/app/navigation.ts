import type { Permission, Session } from '../shared/api/types'
import { can } from '../shared/auth/permissions'
import { ROUTE_PATHS } from '../shared/routing/paths'
import {
  detailPath,
  deviceCenterTab,
  deviceCenterTabs,
  safeReturnTo,
  type DeviceCenterTab,
} from '../shared/routing/returnTo'

export {
  ROUTE_PATHS,
  detailPath,
  deviceCenterTab,
  deviceCenterTabs,
  safeReturnTo,
  type DeviceCenterTab,
}

export type NavigationItem = {
  key: string
  title: string
  to: string
  permission?: Permission
  hidden?: boolean
  readAlternatives?: { permission: Permission; to: string }[]
  owns: (path: string, params: URLSearchParams) => boolean
}
export type NavigationGroup = {
  key: string
  title: string
  items: NavigationItem[]
  hidden?: boolean
}

const item = (
  key: string,
  title: string,
  to: string,
  permission?: Permission,
  prefix = to.split('?')[0],
): NavigationItem => ({
  key,
  title,
  to,
  permission,
  owns: (path) => path === prefix || path.startsWith(`${prefix}/`),
})

// 五大业务域主导航：态势总览 / 共享上网管理 / 资产台账 / 规则与策略 / 系统运维。
export const navigation: NavigationGroup[] = [
  {
    key: 'situation',
    title: '态势总览',
    items: [
      item('overview', '防代理总览', ROUTE_PATHS.overview, 'risks:read'),
      {
        ...item('reports', '统计报表', ROUTE_PATHS.reports, 'identity:read'),
        readAlternatives: [
          { permission: 'cases:read', to: ROUTE_PATHS.reports },
          { permission: 'policies:read', to: ROUTE_PATHS.reports },
        ],
      },
    ],
  },
  {
    key: 'risk',
    title: '共享上网管理',
    items: [
      {
        ...item('observations', '共享上网监测与处置', '/shared-access', 'cases:read'),
        readAlternatives: [
          { permission: 'policies:read', to: '/actions?tab=decisions' },
          { permission: 'actions:read', to: '/actions?tab=actions' },
          { permission: 'behavior-reports:read', to: '/actions?tab=reports' },
          { permission: 'behavior-reports:manage', to: '/actions?tab=reports' },
        ],
        owns: (p) =>
          p === '/shared-access' ||
          p.startsWith('/shared-access/') ||
          p === '/cases' ||
          p.startsWith('/cases/') ||
          p === '/actions' ||
          p.startsWith('/actions/'),
      },
      item('ai-relay-usages', 'AI 代理检测', '/ai-relay', 'events:read'),
      item('behavior-anomalies', '异常上网行为', ROUTE_PATHS.behaviorAnomalies, 'events:read'),
    ],
  },
  {
    key: 'assets',
    title: '资产台账',
    items: [
      {
        ...item('devices', '终端列表', '/devices?tab=terminal', 'identity:read'),
        owns: (p, q) =>
          (p === '/devices' && deviceCenterTab(q) === 'terminal') ||
          (p.startsWith('/devices/') && !p.startsWith('/devices/network/')) ||
          p === '/discovery',
      },
      {
        ...item('routers', '路由器', '/devices?tab=network', 'identity:read'),
        owns: (p, q) =>
          (p === '/devices' && deviceCenterTab(q) === 'network') ||
          p.startsWith('/devices/network/') ||
          p.startsWith('/discovery/routers/'),
      },
    ],
  },
  {
    key: 'strategy',
    title: '规则与策略',
    items: [
      item('policies', '防代理策略', ROUTE_PATHS.policies, 'policies:read'),
      item('whitelist', '白名单', ROUTE_PATHS.whitelist, 'policies:read'),
      item('blacklist', '黑名单', ROUTE_PATHS.blacklist, 'policies:read'),
      {
        ...item('rules', '识别规则库', ROUTE_PATHS.rules, 'risks:read'),
        readAlternatives: [
          { permission: 'identity:read', to: `${ROUTE_PATHS.rules}?tab=fingerprints` },
        ],
      },
    ],
  },
  {
    key: 'system',
    title: '系统运维',
    items: [
      {
        ...item('sources', '数据源与认证对接', '/settings/sources', 'ingest:read'),
        readAlternatives: [{ permission: 'actions:read', to: '/settings/sources?tab=actions' }],
        owns: (p) =>
          p === '/settings/sources' ||
          p.startsWith('/settings/sources/') ||
          p === '/settings/actions',
      },
      {
        ...item('notifications', '通知与上报设置', '/settings/notifications', 'notifications:read'),
        readAlternatives: [
          { permission: 'behavior-reports:read', to: '/settings/notifications?tab=reports' },
          { permission: 'behavior-reports:manage', to: '/settings/notifications?tab=reports' },
        ],
        owns: (p) =>
          p === '/settings/notifications' ||
          p.startsWith('/settings/notifications/') ||
          p === '/settings/behavior-reports',
      },
      {
        ...item('users', '组织与权限', '/settings/security', 'users:manage'),
        readAlternatives: [
          { permission: 'organization:read', to: '/settings/security?tab=organization' },
        ],
        owns: (p) =>
          p === '/settings/security' ||
          p.startsWith('/settings/security/') ||
          p === '/settings/organization',
      },
      item('audit', '操作日志', '/audit', 'audit:read'),
      {
        ...item('license', '授权管理', ROUTE_PATHS.license, 'risks:read'),
        readAlternatives: [{ permission: 'users:manage', to: ROUTE_PATHS.license }],
      },
    ],
  },
]

export function routeOwner(path: string, search: string) {
  const params = new URLSearchParams(search)
  if (path.startsWith('/ingest')) return routeOwner('/settings/sources', search)
  if (path.startsWith('/review/')) return routeOwner('/cases', search)
  if (path.startsWith('/ips/') || path.startsWith('/events/')) {
    const source = new URL(
      safeReturnTo(params.get('return_to'), '/overview'),
      'https://sentinel.invalid',
    )
    return routeOwner(source.pathname, source.search)
  }
  // 具体子路径（如校园例外）优先于父路径匹配。
  const matches = navigation
    .flatMap((group) => group.items.map((entry) => ({ group, entry })))
    .filter(({ entry }) => entry.owns(path, params))
  return matches.sort(
    (a, b) => b.entry.to.split('?')[0].length - a.entry.to.split('?')[0].length,
  )[0]
}

export function routePermission(path: string, search: string): Permission | undefined {
  const params = new URLSearchParams(search)
  const tab = params.get('tab')
  if (path === '/settings/rules' && tab === 'fingerprints') return 'identity:read'
  if (path === '/settings/security' && tab === 'organization') return 'organization:read'
  if (path === '/settings/security' && tab === 'exceptions') return 'policies:read'
  if (path === '/settings/organization') return 'organization:read'
  if (path === '/settings/notifications' && tab === 'reports') return 'behavior-reports:read'
  if (path === '/settings/behavior-reports') return 'behavior-reports:read'
  if (path === '/settings/actions' && tab === 'executions') return 'policies:read'
  if (path === '/settings/actions') return 'actions:read'
  if (path === '/settings/sources' && tab === 'actions') return 'actions:read'
  if (path === '/policies/exceptions' || path === '/policies/destination-targets') {
    return 'policies:read'
  }
  if (path.startsWith('/ips/')) return 'risks:read'
  if (path.startsWith('/events/')) return 'events:read'
  if (path.startsWith('/ingest')) return 'ingest:read'
  if (path === '/actions') {
    return tab === 'actions'
      ? 'actions:read'
      : tab === 'reports'
        ? 'behavior-reports:read'
        : 'policies:read'
  }
  const entry = routeOwner(path, search)?.entry
  // 防代理报表页内部按区块分别校验各数据源权限。
  return entry?.key === 'reports' ? undefined : entry?.permission
}

export function routeRequiredPermissions(path: string, search: string): Permission[] {
  const params = new URLSearchParams(search)
  const tab = params.get('tab')
  if (
    (path === '/settings/notifications' && tab === 'reports') ||
    path === '/settings/behavior-reports' ||
    (path === '/actions' && tab === 'reports')
  ) {
    return ['behavior-reports:read', 'behavior-reports:manage']
  }
  if (path === ROUTE_PATHS.license) {
    return ['risks:read', 'users:manage']
  }
  const single = routePermission(path, search)
  return single ? [single] : []
}

export function canAccessRoute(session: Session, path: string, search: string): boolean {
  const required = routeRequiredPermissions(path, search)
  if (required.length === 0) return true
  return required.some((permission) => can(session, permission))
}

/** 档位 A 免授权放行路由：一线部署期可免授权完成认证对接、系统运维与规则策略预配置 */
export function isLicenseExemptRoute(path: string, search = ''): boolean {
  const cleanPath = path.split('?')[0]
  const owner = routeOwner(cleanPath, search)
  if (owner && (owner.group.key === 'system' || owner.group.key === 'strategy')) {
    return true
  }
  return (
    cleanPath === ROUTE_PATHS.license ||
    cleanPath === ROUTE_PATHS.sources ||
    cleanPath.startsWith(`${ROUTE_PATHS.sources}/`) ||
    cleanPath === '/ingest' ||
    cleanPath.startsWith('/ingest/') ||
    cleanPath === '/settings/actions' ||
    cleanPath === ROUTE_PATHS.notifications ||
    cleanPath.startsWith(`${ROUTE_PATHS.notifications}/`) ||
    cleanPath === '/settings/behavior-reports' ||
    cleanPath === ROUTE_PATHS.security ||
    cleanPath.startsWith(`${ROUTE_PATHS.security}/`) ||
    cleanPath === '/settings/organization' ||
    cleanPath === ROUTE_PATHS.rules ||
    cleanPath === ROUTE_PATHS.audit ||
    cleanPath === ROUTE_PATHS.policies ||
    cleanPath.startsWith(`${ROUTE_PATHS.policies}/`)
  )
}

export function defaultLandingRoute(session: Session | undefined): string {
  if (!session) return '/overview'
  const first = visibleNavigation(session)[0]?.items[0]?.to
  return first || '/overview'
}

export function visibleNavigation(session: Session) {
  return navigation
    .map((group) => ({
      ...group,
      items: group.items.flatMap((entry) => {
        if (entry.hidden) {
          return []
        }
        if (!entry.permission || can(session, entry.permission)) return [entry]
        const alternative = entry.readAlternatives?.find((option) =>
          can(session, option.permission),
        )
        return alternative ? [{ ...entry, ...alternative }] : []
      }),
    }))
    .filter((group) => group.items.length && !group.hidden)
}
