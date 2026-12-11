import { describe, expect, it, vi } from 'vitest'
import { getApiBase, request, setUnauthorizedHandler } from './client'

describe('getApiBase', () => {
  it('当未配置 VITE_API_BASE 时返回默认值 /api/v1', () => {
    vi.stubEnv('VITE_API_BASE', '')
    expect(getApiBase()).toBe('/api/v1')
  })

  it('当配置 VITE_API_BASE 时返回指定的绝对基地址并处理末尾斜杠', () => {
    vi.stubEnv('VITE_API_BASE', 'http://192.168.0.30:18080/api/v1/')
    expect(getApiBase()).toBe('http://192.168.0.30:18080/api/v1')

    vi.stubEnv('VITE_API_BASE', 'http://192.168.0.30:18080/api/v1')
    expect(getApiBase()).toBe('http://192.168.0.30:18080/api/v1')
  })
})

describe('request 401 handling', () => {
  it('非认证接口返回 401 时通知会话失效', async () => {
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('unauthorized', { status: 401 })))
    await expect(request('/overview')).rejects.toMatchObject({ status: 401 })
    expect(handler).toHaveBeenCalledTimes(1)
  })

  it('认证接口返回 401 不触发会话失效，避免登录页循环', async () => {
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async () => new Response('bad password', { status: 401 })),
    )
    await expect(request('/auth/login', { method: 'POST' })).rejects.toMatchObject({ status: 401 })
    await expect(request('/session')).rejects.toMatchObject({ status: 401 })
    expect(handler).not.toHaveBeenCalled()
  })
})

describe('request timeout & AbortSignal', () => {
  it('响应体 JSON 解析阶段仍受超时保护，避免慢响应体泄漏或提前清理计时器', async () => {
    let observedSignal: AbortSignal | undefined
    let resolveJson: ((value: unknown) => void) | undefined
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (_url: string, init?: RequestInit) => {
        observedSignal = init?.signal ?? undefined
        return {
          ok: true,
          status: 200,
          json: () =>
            new Promise((resolve) => {
              resolveJson = resolve
            }),
        } as unknown as Response
      }),
    )

    const pending = request<{ ok: boolean }>('/overview', { timeoutMs: 25 })
    await vi.waitFor(() => expect(observedSignal).toBeDefined())
    expect(observedSignal?.aborted).toBe(false)

    await new Promise((resolve) => setTimeout(resolve, 40))
    expect(observedSignal?.aborted).toBe(true)
    expect((observedSignal?.reason as DOMException | undefined)?.name).toBe('TimeoutError')

    resolveJson?.({ ok: true })
    await expect(pending).resolves.toEqual({ ok: true })
  })
})
