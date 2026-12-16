import { afterEach, describe, expect, it, vi } from 'vitest'

import { generateRandomId } from './randomId'

const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('generateRandomId', () => {
  it('在纯 HTTP 非安全上下文缺少 crypto.randomUUID 时平稳降级生成 UUID v4', () => {
    vi.stubGlobal('crypto', {
      getRandomValues: (arr: Uint8Array) => {
        for (let i = 0; i < arr.length; i++) {
          arr[i] = (i * 17 + 3) & 0xff
        }
        return arr
      },
    })

    const id = generateRandomId()
    expect(id).toMatch(UUID_V4_RE)
  })
})
