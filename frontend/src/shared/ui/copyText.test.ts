import { afterEach, describe, expect, it, vi } from 'vitest'

import { copyTextToClipboard } from './copyText'

describe('copyTextToClipboard', () => {
  const originalClipboard = navigator.clipboard
  const originalExecCommand = document.execCommand
  const originalIsSecureContext = window.isSecureContext

  afterEach(() => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: originalClipboard,
    })
    Object.defineProperty(window, 'isSecureContext', {
      configurable: true,
      value: originalIsSecureContext,
    })
    document.execCommand = originalExecCommand
    vi.restoreAllMocks()
  })

  it('在 HTTPS 安全上下文优先使用 navigator.clipboard.writeText', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(window, 'isSecureContext', { configurable: true, value: true })
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })

    const ok = await copyTextToClipboard('91e1b7883c984ee4a6733535bf65ebcd')

    expect(ok).toBe(true)
    expect(writeText).toHaveBeenCalledWith('91e1b7883c984ee4a6733535bf65ebcd')
  })

  it('在纯 HTTP 非安全上下文自动降级到 execCommand 复制成功', async () => {
    Object.defineProperty(window, 'isSecureContext', { configurable: true, value: false })
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined })
    const execCommand = vi.fn().mockReturnValue(true)
    document.execCommand = execCommand

    const ok = await copyTextToClipboard('91e1b7883c984ee4a6733535bf65ebcd')

    expect(ok).toBe(true)
    expect(execCommand).toHaveBeenCalledWith('copy')
    expect(document.querySelector('textarea')).toBeNull()
  })
})
