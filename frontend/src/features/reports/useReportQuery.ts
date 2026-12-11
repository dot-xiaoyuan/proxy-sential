import { useQuery } from '@tanstack/react-query'

export function useReportQuery<T>(
  key: string | readonly unknown[],
  read: (signal: AbortSignal) => Promise<T>,
  enabled = true,
) {
  return useQuery({
    queryKey: typeof key === 'string' ? ['reports', key] : key,
    queryFn: ({ signal }) => read(signal),
    enabled,
    staleTime: 60_000,
    retry: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
}
