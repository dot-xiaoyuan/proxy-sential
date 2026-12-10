import { LockOutlined, UserOutlined } from '@ant-design/icons'
import { Button, Form, Input } from 'antd'
import { useState } from 'react'

import { ApiError } from '../shared/api/client'
import { useLogin } from '../shared/api/queries'
import { AppBrandLogo, AppErrorAlert, SrunBrandMark, SrunNetworkBackdrop } from '../shared/ui'

function loginErrorMessage(error: unknown) {
  if (!(error instanceof ApiError)) return '无法连接登录服务，请检查网络后重试。'
  const detail = (() => {
    try {
      const parsed = JSON.parse(error.message) as { code?: string; message?: string }
      return `${parsed.code || ''} ${parsed.message || ''}`.toLowerCase()
    } catch {
      return error.message.toLowerCase()
    }
  })()
  if (error.status === 429 || detail.includes('too many login attempts'))
    return '登录尝试次数过多，请稍后再试。'
  if (error.status === 401) return '账号或密码不正确，请重新输入。'
  if (error.status === 409) return '当前环境不支持本地账号登录。'
  if (error.status === 400) return '账号和密码不能为空。'
  if (error.status >= 500) return '登录服务暂时不可用，请稍后重试。'
  return '登录失败，请稍后重试。'
}

export function LoginPage() {
  const login = useLogin()
  const [capsLock, setCapsLock] = useState(false)

  return (
    <main className="login-page">
      <div className="login-split">
        {/* 左侧：深澜软件品牌与产品视觉承载区 */}
        <aside className="login-brand-panel" aria-label="品牌与产品信息">
          <SrunNetworkBackdrop className="login-brand-backdrop" />

          <div className="login-brand-panel-inner">
            <header className="login-srun-header">
              <SrunBrandMark className="srun-brand-mark srun-brand-mark-light" />
            </header>

            <div className="login-product-hero">
              <div className="login-product-emblem-row">
                <AppBrandLogo className="login-product-logo" size={34} />
              </div>
              <h1 className="login-product-title">防代理监测系统</h1>
              <p className="login-product-subtitle">高校校园网共享上网监测与治理平台</p>
            </div>

            <footer className="login-brand-footer">
              <span>© 深澜软件 · SRUN SOFTWARE</span>
              <span>www.srun.com</span>
            </footer>
          </div>
        </aside>

        {/* 右侧：纯净账号认证区 */}
        <section className="login-auth-panel" aria-labelledby="login-card-title">
          <div className="login-auth-container">
            <div className="login-card">
              <div className="login-card-heading">
                <h2 id="login-card-title">账号登录</h2>
              </div>

              {login.isError && (
                <AppErrorAlert
                  className="margin-bottom-md"
                  title="登录失败"
                  message={loginErrorMessage(login.error)}
                />
              )}

              <Form
                className="login-form"
                layout="vertical"
                requiredMark={false}
                onFinish={(values: { username: string; password: string }) => login.mutate(values)}
                onValuesChange={() => {
                  if (login.isError) login.reset()
                }}
              >
                <Form.Item
                  label="账号"
                  name="username"
                  rules={[{ required: true, message: '请输入账号' }]}
                >
                  <Input
                    autoFocus
                    autoComplete="username"
                    placeholder="请输入账号"
                    prefix={<UserOutlined />}
                  />
                </Form.Item>

                <Form.Item
                  label="密码"
                  name="password"
                  rules={[{ required: true, message: '请输入密码' }]}
                >
                  <Input.Password
                    autoComplete="current-password"
                    placeholder="请输入密码"
                    prefix={<LockOutlined />}
                    onKeyDown={(event) => setCapsLock(event.getModifierState('CapsLock'))}
                    onKeyUp={(event) => setCapsLock(event.getModifierState('CapsLock'))}
                    onBlur={() => setCapsLock(false)}
                  />
                </Form.Item>

                {capsLock && (
                  <p className="login-caps-hint" role="status">
                    大写锁定已开启
                  </p>
                )}

                <Button block htmlType="submit" loading={login.isPending} type="primary">
                  登录
                </Button>
              </Form>
            </div>

            <footer className="login-auth-footer">
              <span>深澜软件提供技术支持</span>
            </footer>
          </div>
        </section>
      </div>
    </main>
  )
}
