import { describe, expect, it } from 'vitest'
import {
  canAccessRoute,
  navigation,
  routeOwner,
  routePermission,
  safeReturnTo,
  visibleNavigation,
} from './navigation'
import type { Session } from '../shared/api/types'

describe('五大域菜单与溯源导航', () => {
  it('按五大域组织主导航并正确归属详情路由', () => {
    expect(navigation.map((g) => g.title)).toEqual([
      '态势总览',
      '共享上网管理',
      '资产台账',
      '规则与策略',
      '系统运维',
    ])
    expect(navigation.find((g) => g.key === 'situation')?.items.map((item) => item.title)).toEqual([
      '防代理总览',
      '统计报表',
    ])
    expect(navigation.find((g) => g.key === 'risk')?.items.map((item) => item.title)).toEqual([
      '共享上网监测与处置',
      'AI 代理检测',
      '异常上网行为',
    ])
    expect(
      visibleNavigation({
        user: { id: 'admin', name: 'admin' },
        role: 'admin',
        permissions: ['identity:read', 'events:read'],
      } as Session)
        .find((g) => g.key === 'assets')
        ?.items.map((item) => item.title),
    ).toEqual(['认证在线 IP', '路由器'])
    expect(navigation.find((g) => g.key === 'strategy')?.items.map((item) => item.title)).toEqual([
      '防代理策略',
      '白名单',
      '黑名单',
      '识别规则库',
    ])
    expect(navigation.find((g) => g.key === 'system')?.items.map((item) => item.title)).toEqual([
      '数据源与认证对接',
      '通知与上报设置',
      '组织与权限',
      '操作日志',
      '开放接口与 MCP',
      '授权管理',
    ])

    expect(routeOwner('/discovery', '')?.entry.key).toBe('devices')
    expect(routeOwner('/devices', '')?.entry.key).toBe('devices')
    expect(routeOwner('/devices', '?tab=network')?.entry.key).toBe('routers')
    expect(routeOwner('/devices', '?tab=iot')?.entry.key).toBe('devices')
    expect(routeOwner('/devices', '?tab=ip')?.entry.key).toBe('devices')
    expect(routePermission('/devices', '?tab=discovery')).toBe('identity:read')
    expect(routeOwner('/devices', '?tab=discovery')?.entry.key).toBe('devices')
    expect(routeOwner('/devices/mac:aa:bb', '')?.entry.key).toBe('devices')
    expect(routeOwner('/devices/network/assessment-1', '')?.entry.key).toBe('routers')
    expect(routeOwner('/discovery/routers/assessment-1', '')?.entry.key).toBe('routers')
    expect(routeOwner('/accounts/student-1', '')).toBeUndefined()
    expect(routeOwner('/policies/exceptions', '')?.entry.key).toBe('policies')
    expect(routeOwner('/policies/destination-targets', '')?.entry.key).toBe('policies')
    expect(routeOwner('/settings/actions', '')?.entry.key).toBe('sources')
    expect(routeOwner('/settings/behavior-reports', '')?.entry.key).toBe('notifications')
    expect(routeOwner('/settings/organization', '')?.entry.key).toBe('users')
    expect(routeOwner('/actions', '?tab=decisions')?.entry.key).toBe('observations')
    expect(routeOwner('/shared-access/reviews/review-1', '')?.entry.key).toBe('observations')
    expect(routeOwner('/cases/case-1', '')?.entry.key).toBe('observations')
    expect(routeOwner('/ips/10.0.0.1', '')?.entry.key).toBe('overview')
    expect(
      routeOwner('/ips/10.0.0.1', '?return_to=' + encodeURIComponent('/devices?tab=terminal'))
        ?.entry.key,
    ).toBe('devices')
    expect(
      routeOwner('/events/event-1', '?return_to=' + encodeURIComponent('/shared-access'))?.entry
        .key,
    ).toBe('observations')
  })

  it('系统运维整合入口支持各子权限按只读备选跳转', () => {
    const actionsOnly = {
      user: { id: 'operator', name: 'operator' },
      role: 'operator',
      permissions: ['actions:read'],
    } as Session
    expect(visibleNavigation(actionsOnly).find((g) => g.key === 'system')?.items[0].to).toBe(
      '/settings/sources?tab=actions',
    )
    const reportsOnly = {
      user: { id: 'operator', name: 'operator' },
      role: 'operator',
      permissions: ['behavior-reports:read'],
    } as Session
    expect(visibleNavigation(reportsOnly).find((g) => g.key === 'system')?.items[0].to).toBe(
      '/settings/notifications?tab=reports',
    )
    const orgOnly = {
      user: { id: 'operator', name: 'operator' },
      role: 'operator',
      permissions: ['organization:read'],
    } as Session
    expect(visibleNavigation(orgOnly).find((g) => g.key === 'system')?.items[0].to).toBe(
      '/settings/security?tab=organization',
    )
  })

  it('仅接受已注册站内返回路径并保留筛选条件', () => {
    for (const path of [
      'https://evil.test',
      '//evil.test',
      '/events/arbitrary/route',
      '/ips/10.0.0.1?return_to=/ips/10.0.0.1',
      '/settings/security/unregistered',
      '/events\\evil',
    ]) {
      expect(safeReturnTo(path)).toBe('/overview')
    }
    const source = '/shared-access?tab=associations&keyword=test'
    expect(safeReturnTo(source)).toBe(source)
    expect(
      safeReturnTo('/cases/case-1?return_to=' + encodeURIComponent('/cases?campus_id=east&page=2')),
    ).toContain('return_to=')
  })

  it('隐藏无权限分组并保持只读权限校验准确', () => {
    const session = {
      user: { id: 'viewer', name: 'viewer' },
      role: 'viewer',
      permissions: ['events:read'],
    } as Session
    expect(visibleNavigation(session).map((g) => g.key)).toEqual(['risk'])
    expect(visibleNavigation(session)[0].items.map((i) => i.key)).toEqual([
      'ai-relay-usages',
      'behavior-anomalies',
    ])
    expect(routeOwner('/reports', '?window=15m')?.entry.key).toBe('reports')
    expect(safeReturnTo('/reports?window=15m')).toBe('/reports?window=15m')
    expect(routePermission('/ai-relay', '')).toBe('events:read')
    expect(routePermission('/events/event-1', '')).toBe('events:read')
    expect(safeReturnTo('/ai-relay')).toBe('/ai-relay')
    const policyOnly = { ...session, permissions: ['policies:read'] } as Session
    expect(visibleNavigation(policyOnly).find((g) => g.key === 'risk')?.items[0].to).toBe(
      '/actions?tab=decisions',
    )
    const identityOnly = { ...session, permissions: ['identity:read'] } as Session
    expect(visibleNavigation(identityOnly).find((g) => g.key === 'system')).toBeUndefined()
    expect(routePermission('/policies/exceptions', '')).toBe('policies:read')
    expect(routePermission('/policies/destination-targets', '')).toBe('policies:read')
    expect(routePermission('/settings/security', '?tab=exceptions')).toBe('policies:read')
    expect(routePermission('/settings/security', '?tab=organization')).toBe('organization:read')
    expect(routePermission('/settings/security', '')).toBe('users:manage')
    expect(routePermission('/settings/sources', '?tab=actions')).toBe('actions:read')
    expect(routePermission('/settings/sources', '')).toBe('ingest:read')
    expect(routePermission('/settings/notifications', '?tab=reports')).toBe('behavior-reports:read')
    expect(routePermission('/actions', '?tab=actions')).toBe('actions:read')
    const viewerSession = { ...session, permissions: ['risks:read'] } as Session
    expect(visibleNavigation(viewerSession).find((g) => g.key === 'system')?.items.map((i) => i.key)).toEqual([
      'open-api',
      'license',
    ])
    expect(canAccessRoute(viewerSession, '/settings/open-api', '')).toBe(true)
    expect(canAccessRoute(viewerSession, '/settings/license', '')).toBe(true)
    const adminLicenseOnly = { ...session, role: 'admin', permissions: ['users:manage'] } as Session
    expect(canAccessRoute(adminLicenseOnly, '/settings/open-api', '')).toBe(true)
    expect(canAccessRoute(adminLicenseOnly, '/settings/license', '')).toBe(true)
  })
})
