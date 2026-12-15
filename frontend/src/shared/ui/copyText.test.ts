import { afterEach, describe, expect, it, vi } from 'vitest'

import { copyTextToClipboard } from './copyText'

afterEach(() => {
  document.body.innerHTML = ''
  vi.restoreAllMocks()
})

describe('copyTextToClipboard', () => {
  it('在 HTTP 弹窗内降级复制时将临时输入框挂载到当前 dialog 容器内，避免焦点被 Modal 抢占', async () => {
    Object.defineProperty(window, 'isSecureContext', {
      configurable: true,
      value: false,
    })

    const dialog = document.createElement('div')
    dialog.setAttribute('role', 'dialog')
    const btn = document.createElement('button')
    btn.type = 'button'
    dialog.appendChild(btn)
    document.body.appendChild(dialog)
    btn.focus()

    let appendedInsideDialog = false
    const execSpy = vi.fn(() => {
      const ta = dialog.querySelector('textarea')
      appendedInsideDialog = Boolean(ta && ta.value === 'ps_live_test_secret')
      return true
    })
    Object.defineProperty(document, 'execCommand', {
      configurable: true,
      value: execSpy,
    })

    const ok = await copyTextToClipboard('ps_live_test_secret')
    expect(ok).toBe(true)
    expect(appendedInsideDialog).toBe(true)
    expect(dialog.querySelector('textarea')).toBeNull()
  })
})
