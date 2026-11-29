import { Component, type ErrorInfo, type ReactNode } from 'react'
import { Button, Result } from 'antd'
import { isRouteErrorResponse, useNavigate, useRouteError } from 'react-router-dom'

type Props = {
  children: ReactNode
}

type State = {
  error: Error | null
}

function isChunkLoadError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error ?? '')
  return /Failed to fetch dynamically imported module|Importing a module script failed|Loading chunk/i.test(
    message,
  )
}

export class AppErrorBoundary extends Component<Props, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('应用渲染异常', error, info.componentStack)
  }

  render() {
    if (!this.state.error) return this.props.children
    const chunkError = isChunkLoadError(this.state.error)
    return (
      <main className="page">
        <Result
          status="error"
          title={chunkError ? '页面资源已更新，请刷新加载最新版本' : '页面渲染发生异常'}
          subTitle={chunkError ? '系统版本可能已完成切换，刷新页面即可恢复。' : this.state.error.message}
          extra={[
            <Button key="reload" type="primary" onClick={() => window.location.reload()}>
              刷新页面
            </Button>,
            <Button
              key="home"
              onClick={() => {
                this.setState({ error: null })
                window.location.assign('/overview')
              }}
            >
              返回总览
            </Button>,
          ]}
        />
      </main>
    )
  }
}

export function RouteErrorFallback() {
  const error = useRouteError()
  const navigate = useNavigate()
  if (isRouteErrorResponse(error) && error.status === 404) {
    return <NotFoundPage />
  }
  const chunkError = isChunkLoadError(error)
  const subtitle =
    error instanceof Error
      ? error.message
      : isRouteErrorResponse(error)
        ? `${error.status} ${error.statusText}`
        : '请尝试刷新页面或返回总览。'
  return (
    <main className="page">
      <Result
        status="error"
        title={chunkError ? '页面资源已更新，请刷新加载最新版本' : '页面加载失败'}
        subTitle={chunkError ? '系统版本可能已完成切换，刷新页面即可恢复。' : subtitle}
        extra={[
          <Button key="reload" type="primary" onClick={() => window.location.reload()}>
            刷新页面
          </Button>,
          <Button key="home" onClick={() => void navigate('/overview')}>
            返回总览
          </Button>,
        ]}
      />
    </main>
  )
}

export function NotFoundPage() {
  const navigate = useNavigate()
  return (
    <main className="page">
      <Result
        status="404"
        title="页面不存在"
        subTitle="当前访问的地址未匹配到任何可用页面。"
        extra={
          <Button type="primary" onClick={() => void navigate('/overview')}>
            返回总览
          </Button>
        }
      />
    </main>
  )
}
