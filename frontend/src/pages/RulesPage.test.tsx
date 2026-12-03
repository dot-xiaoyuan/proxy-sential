import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, expect, it, vi } from 'vitest'
import { RulesPage } from './RulesPage'

vi.mock('../shared/api/queries', () => ({
  useSession: () => ({
    isLoading: false,
    data: {
      permissions: ['identity:read', 'risks:read', 'dpi:read', 'device-fingerprint-library:update'],
    },
  }),
  useDeviceFingerprintLibrary: () => ({
    isLoading: false,
    isError: false,
    data: {
      version: 'offline-2026.11.03',
      status: 'ready',
      offline_mode: true,
      oui_count: 35000,
      rule_count: 500,
      dhcp_rule_count: 100,
      domain_rule_count: 1000,
    },
  }),
  useValidateDeviceFingerprintBundle: () => ({ isPending: false, isError: false, mutate: vi.fn() }),
  useImportDeviceFingerprintBundle: () => ({ isPending: false, mutate: vi.fn() }),
}))

vi.mock('../features/fingerprints/FingerprintCatalog', () => ({
  FingerprintCatalog: () => <div data-testid="fingerprint-catalog">设备特征目录</div>,
}))
vi.mock('../features/airelay/AIRelayIndicatorLibrary', () => ({
  AIRelayIndicatorLibrary: () => <div data-testid="ai-relay-library">AI 中转站库</div>,
}))

afterEach(cleanup)

function renderRules(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/settings/rules" element={<RulesPage />} />
      </Routes>
    </MemoryRouter>,
  )
}

it('仅展示设备特征库与 AI 中转站域名库，不再渲染应用域名特征库入口', () => {
  renderRules('/settings/rules')

  expect(screen.getByRole('tab', { name: '设备特征库' })).toBeTruthy()
  expect(screen.getByRole('tab', { name: 'AI 中转站域名库' })).toBeTruthy()
  expect(screen.queryByRole('tab', { name: '应用域名特征库' })).toBeNull()
  expect(screen.getByTestId('fingerprint-catalog')).toBeTruthy()
})

it('访问旧链接 tab=application-domains 时自动回退到设备特征库', () => {
  renderRules('/settings/rules?tab=application-domains')

  expect(screen.queryByRole('tab', { name: '应用域名特征库' })).toBeNull()
  expect(screen.getByTestId('fingerprint-catalog')).toBeTruthy()
})
