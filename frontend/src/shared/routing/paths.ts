// 前端五大业务域核心路由路径单一事实源，供导航、路由表与预加载共同引用，避免散落硬编码漂移。
export const ROUTE_PATHS = {
  overview: '/overview',
  reports: '/reports',
  sharedAccess: '/shared-access',
  actions: '/actions',
  aiRelay: '/ai-relay',
  behaviorAnomalies: '/behavior-anomalies',
  devices: '/devices',
  discovery: '/discovery',
  cases: '/cases',
  policies: '/policies',
  whitelist: '/policies/whitelist',
  blacklist: '/policies/blacklist',
  rules: '/settings/rules',
  sources: '/settings/sources',
  notifications: '/settings/notifications',
  security: '/settings/security',
  openApi: '/settings/open-api',
  license: '/settings/license',
  audit: '/audit',
} as const

export type RoutePathKey = keyof typeof ROUTE_PATHS
