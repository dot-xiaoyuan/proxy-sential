import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'
import { loadEnv } from 'vite'
import { fileURLToPath, URL } from 'node:url'

// https://vite.dev/config/
// VITE_DEV_PROXY_TARGET：把 /api 反向代理到远端后端（本地联调使用 http://127.0.0.1:18080）。
// 必须同源代理而不是直连跨域：会话 cookie 是 SameSite=Strict，跨站请求不会携带，
// 直连会出现“登录成功后立刻又回到登录页”。配合 VITE_API_BASE=/api/v1 使用。
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, fileURLToPath(new URL('.', import.meta.url)), 'VITE_')
  const devProxyTarget = process.env.VITE_DEV_PROXY_TARGET ?? env.VITE_DEV_PROXY_TARGET
  return {
    server: devProxyTarget
      ? {
          proxy: {
            '/api': { target: devProxyTarget, changeOrigin: true, secure: false },
          },
        }
      : undefined,
    build: {
      chunkSizeWarningLimit: 900,
      rolldownOptions: {
        output: {
          codeSplitting: {
            groups: [
              {
                name: 'echarts-core',
                test: /node_modules[\\/](echarts|zrender)/,
                priority: 30,
              },
              {
                name: 'react-vendor',
                test: /node_modules[\\/](react|react-dom|react-router|react-router-dom|scheduler)/,
                priority: 25,
              },
              {
                name: 'query-vendor',
                test: /node_modules[\\/]@tanstack/,
                priority: 20,
              },
              {
                name: 'antd-icons',
                test: /node_modules[\\/]@ant-design[\\/]icons/,
                priority: 18,
              },
              {
                name: 'antd-table',
                test: /node_modules[\\/](antd[\\/]es[\\/](table|pagination)|@rc-component[\\/](table|pagination))/,
                priority: 17,
              },
              {
                name: 'antd-core',
                test: /node_modules[\\/](antd|@ant-design|@rc-component|rc-)/,
                priority: 15,
              },
            ],
          },
        },
      },
    },
    plugins: [react()],
    resolve: {
      alias: {
        '@': fileURLToPath(new URL('./src', import.meta.url)),
      },
    },
    test: {
      exclude: ['tests/e2e/**', 'node_modules/**', 'dist/**'],
      environment: 'jsdom',
      setupFiles: './src/test/setup.ts',
      globals: true,
    },
  }
})
