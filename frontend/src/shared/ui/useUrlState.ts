import { useCallback, useRef } from 'react'
import { useSearchParams } from 'react-router-dom'

export function useUrlState(
  key: string,
  fallback: string,
  allowed?: readonly string[],
  resetKeys?: readonly string[],
) {
  const [params, setParams] = useSearchParams()
  const raw = params.get(key)
  const value = raw && (!allowed || allowed.includes(raw)) ? raw : fallback
  const resetKeysRef = useRef(resetKeys)
  resetKeysRef.current = resetKeys
  const setValue = useCallback(
    (nextValue: string) =>
      setParams(
        (current) => {
          const next = new URLSearchParams(current)
          if (nextValue) next.set(key, nextValue)
          else next.delete(key)
          const activeResetKeys = resetKeysRef.current
          for (const name of [...next.keys()])
            if (
              name !== key &&
              (activeResetKeys
                ? activeResetKeys.includes(name)
                : key !== 'tab' && (name === 'cursor' || name === 'page' || name.endsWith('_page')))
            )
              next.delete(name)
          return next
        },
        { replace: true },
      ),
    [key, setParams],
  )
  return [value, setValue] as const
}
