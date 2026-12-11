import { describe, expect, it } from 'vitest'
import { shouldRetryQuery } from './queryClient'
import { ApiError } from '../shared/api/client'

describe('shouldRetryQuery', () => {
  it('前端超时 TimeoutError 与中止 AbortError 不自动重试，防止 30s 超时放大成 60s+', () => {
    expect(shouldRetryQuery(0, new DOMException('Request timeout', 'TimeoutError'))).toBe(false)
    expect(shouldRetryQuery(0, new DOMException('Aborted', 'AbortError'))).toBe(false)

    const fallbackTimeout = new Error('timeout')
    fallbackTimeout.name = 'TimeoutError'
    expect(shouldRetryQuery(0, fallbackTimeout)).toBe(false)
  })

  it('非重试 HTTP 状态码禁止重试，500/502 仅最多重试 1 次', () => {
    for (const status of [400, 401, 402, 403, 404, 408, 409, 422, 429, 503, 504]) {
      expect(shouldRetryQuery(0, new ApiError(status, `HTTP ${status}`))).toBe(false)
    }

    expect(shouldRetryQuery(0, new ApiError(500, 'HTTP 500'))).toBe(true)
    expect(shouldRetryQuery(1, new ApiError(500, 'HTTP 500'))).toBe(false)
    expect(shouldRetryQuery(0, new Error('network error'))).toBe(true)
    expect(shouldRetryQuery(1, new Error('network error'))).toBe(false)
  })
})
