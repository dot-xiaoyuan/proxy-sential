import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import 'antd/dist/reset.css'
import './index.css'

import { App } from './app/App'

async function enableMocks() {
  const hasProxyTarget = Boolean(import.meta.env.VITE_DEV_PROXY_TARGET)
  const explicitMock = import.meta.env.VITE_ENABLE_MOCKS
  if (
    import.meta.env.PROD ||
    explicitMock === 'false' ||
    (hasProxyTarget && explicitMock !== 'true')
  ) {
    return
  }

  const { worker } = await import('./mocks/browser')
  await worker.start({ onUnhandledRequest: 'bypass' })
}

void enableMocks().then(() => {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  )
})
