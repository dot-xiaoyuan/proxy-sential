/** 兼容 HTTP 非安全上下文与 HTTPS 安全上下文的文本复制工具 */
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

  // 内网纯 HTTP 页面降级使用离屏 textarea + execCommand('copy')
  if (typeof document === 'undefined' || !document.body) {
    return false
  }
  const activeElement = document.activeElement instanceof HTMLElement ? document.activeElement : null
  const textarea = document.createElement('textarea')
  textarea.value = text
  textarea.setAttribute('readonly', 'true')
  textarea.style.position = 'fixed'
  textarea.style.top = '-9999px'
  textarea.style.left = '-9999px'
  textarea.style.opacity = '0'
  document.body.appendChild(textarea)
  try {
    textarea.focus()
    textarea.select()
    textarea.setSelectionRange(0, text.length)
    return typeof document.execCommand === 'function' && document.execCommand('copy')
  } catch {
    return false
  } finally {
    document.body.removeChild(textarea)
    activeElement?.focus()
  }
}
