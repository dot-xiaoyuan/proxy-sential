export function normalizeIp(value: string) {
  return decodeURIComponent(value)
}

export function mockEventOffset(raw: string | null) {
  const value = Number(raw?.replace(/^event:/, '') ?? 0)
  return Number.isFinite(value) && value >= 0 ? value : 0
}

export function mockPage<T>(items: T[], url: URL) {
  const limit = Number(url.searchParams.get('limit') ?? 20)
  const cursor = Number(url.searchParams.get('cursor') ?? 0)
  const pageItems = items.slice(cursor, cursor + limit)
  return {
    items: pageItems,
    page: {
      limit,
      next_cursor:
        cursor + pageItems.length < items.length ? String(cursor + pageItems.length) : null,
      total: items.length,
    },
  }
}
