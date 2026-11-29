import { useEffect, useState } from 'react'

/**
 * Keeps a local text input in sync with a URL query parameter while debouncing
 * URL writes and reflecting browser back/forward navigation cleanly.
 */
export function useDebouncedUrlSearch(
  urlValue: string,
  setUrlValue: (value: string) => void,
  delayMs = 300,
) {
  const [input, setInput] = useState(urlValue)

  useEffect(() => {
    setInput(urlValue)
  }, [urlValue])

  useEffect(() => {
    const timer = globalThis.setTimeout(() => {
      const next = input.trim()
      if (next !== urlValue) setUrlValue(next)
    }, delayMs)
    return () => globalThis.clearTimeout(timer)
  }, [delayMs, input, setUrlValue, urlValue])

  return [input, setInput] as const
}
