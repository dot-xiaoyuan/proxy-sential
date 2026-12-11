import { QueryClient } from '@tanstack/react-query'
import { queryKeys } from '../shared/api/queries'
import { ApiError, setLicenseBlockedHandler, setUnauthorizedHandler } from '../shared/api/client'

// 对客户端错误、授权阻断、超时与服务过载禁止自动重试，避免机械盘高负载场景下并发雪崩。
const NON_RETRYABLE_STATUSES = new Set([400, 401, 402, 403, 404, 408, 409, 422, 429, 503, 504])

/** 统一判定查询失败后是否允许自动重试：超时/中止与非重试 HTTP 状态码一律不重试。 */
export function shouldRetryQuery(failureCount: number, error: unknown): boolean {
  if (failureCount >= 1) return false
  if (
    (error instanceof DOMException || error instanceof Error) &&
    (error.name === 'TimeoutError' || error.name === 'AbortError')
  ) {
    return false
  }
  if (error instanceof ApiError && NON_RETRYABLE_STATUSES.has(error.status)) {
    return false
  }
  return true
}

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      refetchIntervalInBackground: false,
      retry: shouldRetryQuery,
      staleTime: 60_000,
      gcTime: 30 * 60_000,
    },
  },
})

let unauthorizedResetInFlight = false

setUnauthorizedHandler(() => {
  if (unauthorizedResetInFlight) return
  unauthorizedResetInFlight = true
  // 先清空已失效的会话缓存再清理业务查询，防止子查询带着旧 session 持续触发 401 死循环。
  queryClient.setQueryData(queryKeys.session, undefined)
  queryClient.removeQueries({ predicate: (query) => query.queryKey[0] !== queryKeys.session[0] })
  void queryClient
    .invalidateQueries({ queryKey: queryKeys.session })
    .finally(() => {
      unauthorizedResetInFlight = false
    })
})

let licenseRefreshInFlight = false

setLicenseBlockedHandler(() => {
  if (licenseRefreshInFlight) return
  licenseRefreshInFlight = true
  void queryClient
    .invalidateQueries({ queryKey: ['license-status'] })
    .finally(() => {
      licenseRefreshInFlight = false
    })
})
