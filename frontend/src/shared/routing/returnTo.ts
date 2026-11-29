export const deviceCenterTabs = ['terminal', 'network'] as const
export type DeviceCenterTab = (typeof deviceCenterTabs)[number]
export const deviceCenterTab = (params: URLSearchParams): DeviceCenterTab =>
  params.get('tab') === 'network' ? 'network' : 'terminal'

const registeredRoutes = [
  /^\/(overview|reports|ai-relay|devices|discovery|cases|actions|audit|policies|shared-access|violation-observations|behavior-report-proposals)$/,
  /^\/(devices|events|cases|audit|review)\/[^/]+$/,
  /^\/devices\/network\/[^/]+$/,
  /^\/discovery\/routers\/[^/]+$/,
  /^\/shared-access\/(observations|reviews)\/[^/]+$/,
  /^\/policies\/(exceptions|whitelist|blacklist|destination-targets)$/,
  /^\/settings\/(sources|rules|organization|actions|security|notifications|behavior-reports)$/,
  /^\/(ingest|settings\/sources)\/diagnostics\/[^/]+$/,
  /^\/ingest$/,
]

function hasControlChars(value: string) {
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) <= 0x1f) return true
  }
  return false
}

export function safeReturnTo(
  value: string | null | undefined,
  fallback = '/overview',
  depth = 0,
): string {
  if (
    !value ||
    !value.startsWith('/') ||
    value.startsWith('//') ||
    value.includes('\\') ||
    hasControlChars(value)
  ) {
    return fallback
  }
  try {
    const url = new URL(value, 'https://sentinel.invalid')
    if (url.origin !== 'https://sentinel.invalid' || url.pathname.startsWith('/ips/')) {
      return fallback
    }
    if (!registeredRoutes.some((pattern) => pattern.test(url.pathname))) return fallback
    if (url.searchParams.has('return_to')) {
      if (depth >= 2) url.searchParams.delete('return_to')
      else
        url.searchParams.set(
          'return_to',
          safeReturnTo(url.searchParams.get('return_to'), fallback, depth + 1),
        )
    }
    return `${url.pathname}${url.search}${url.hash}`
  } catch {
    return fallback
  }
}

export function detailPath(path: string, source: string) {
  const safe = safeReturnTo(source)
  const query = new URLSearchParams({ return_to: safe })
  const context = new URL(safe, 'https://sentinel.invalid').searchParams
  for (const key of ['window', 'sensor_id', 'campus_id', 'from', 'to']) {
    if (context.get(key)) query.set(key, context.get(key)!)
  }
  return `${path}?${query}`
}
