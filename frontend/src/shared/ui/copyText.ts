/** 兼容 HTTP 非安全上下文（含 Modal/Drawer 焦点锁定）与 HTTPS 安全上下文的文本复制工具 */
export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false

  // 优先在安全上下文使用现代 Clipboard API
  if (
    typeof navigator !== 'undefined' &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === 'function' &&
    (typeof window === 'undefined' || window.isSecureContext)
  ) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // 权限被拒或上下文受限时继续走 DOM 降级方案
    }
  }

  // 内网纯 HTTP 页面降级使用 DOM 复制：
  // 必须挂载在当前激活弹窗/抽屉的焦点容器内部，防止 Ant Design Modal Focus Trap 抢回焦点导致 execCommand('copy') 失败。
  if (typeof document === 'undefined' || !document.body) {
    return false
  }
  const activeElement = document.activeElement instanceof HTMLElement ? document.activeElement : null
  const container =
    activeElement?.closest<HTMLElement>(
      '[role="dialog"], .ant-modal-content, .ant-modal-wrap, .ant-drawer-content',
    ) ?? document.body

  const textarea = document.createElement('textarea')
  textarea.value = text
  textarea.setAttribute('readonly', 'true')
  textarea.setAttribute('aria-hidden', 'true')
  textarea.style.position = 'fixed'
  textarea.style.top = '0'
  textarea.style.left = '0'
  textarea.style.width = '1px'
  textarea.style.height = '1px'
  textarea.style.padding = '0'
  textarea.style.border = '0'
  textarea.style.outline = 'none'
  textarea.style.boxShadow = 'none'
  textarea.style.background = 'transparent'
  textarea.style.opacity = '0'
  textarea.style.fontSize = '16px'
  container.appendChild(textarea)

  let copied = false
  try {
    textarea.focus({ preventScroll: true })
    textarea.select()
    textarea.setSelectionRange(0, text.length)
    copied = typeof document.execCommand === 'function' && document.execCommand('copy')
  } catch {
    copied = false
  } finally {
    if (textarea.parentNode === container) {
      container.removeChild(textarea)
    }
  }

  // 若 textarea 在部分受限浏览器策略下仍未复制成功，回退到 Selection + Range 复制
  if (!copied && typeof window !== 'undefined' && typeof window.getSelection === 'function') {
    const span = document.createElement('span')
    span.textContent = text
    span.style.position = 'fixed'
    span.style.top = '0'
    span.style.left = '0'
    span.style.opacity = '0'
    span.style.whiteSpace = 'pre'
    span.style.userSelect = 'text'
    container.appendChild(span)
    const selection = window.getSelection()
    try {
      const range = document.createRange()
      range.selectNodeContents(span)
      selection?.removeAllRanges()
      selection?.addRange(range)
      copied = typeof document.execCommand === 'function' && document.execCommand('copy')
    } catch {
      copied = false
    } finally {
      selection?.removeAllRanges()
      if (span.parentNode === container) {
        container.removeChild(span)
      }
    }
  }

  activeElement?.focus({ preventScroll: true })
  return copied
}
