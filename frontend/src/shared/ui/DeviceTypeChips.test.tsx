import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { DeviceTypeChips } from './DeviceTypeChips'

afterEach(cleanup)

describe('DeviceTypeChips', () => {
  it('优先直接展示具体设备品牌与型号芯片，超出 3 台显示 +N 台并支持 Popover 查看全部', () => {
    render(
      <DeviceTypeChips
        totalCount={4}
        devices={[
          {
            identity_id: 'dev-1',
            brand: 'Honor',
            model: 'MAA-AN00',
            os_family: 'Android',
            device_type: 'phone',
            observations: 12,
          },
          {
            identity_id: 'dev-2',
            brand: 'vivo',
            model: 'V2454DA',
            os_family: 'Android',
            device_type: 'phone',
            observations: 9,
          },
          {
            identity_id: 'dev-3',
            brand: 'TP-Link',
            model: 'TL-XDR3010',
            os_family: 'Linux',
            device_type: 'router',
            observations: 42,
          },
          {
            identity_id: 'dev-4',
            brand: 'Lenovo',
            model: 'ThinkPad X1',
            os_family: 'Windows',
            device_type: 'laptop',
            observations: 5,
          },
        ]}
      />,
    )

    expect(screen.getByText('荣耀 MAA-AN00')).toBeInTheDocument()
    expect(screen.getByText('vivo V2454DA')).toBeInTheDocument()
    expect(screen.getByText('TP-Link TL-XDR3010')).toBeInTheDocument()
    expect(screen.queryByText('联想 ThinkPad X1')).not.toBeInTheDocument()
    const moreTag = screen.getByText('+1 台')
    expect(moreTag).toBeInTheDocument()

    fireEvent.click(moreTag)
    expect(screen.getByText('已识别设备清单')).toBeInTheDocument()
    expect(screen.getByText('共 4 台')).toBeInTheDocument()
    expect(screen.getByText('联想 ThinkPad X1')).toBeInTheDocument()
    expect(screen.getByText('42 次观测')).toBeInTheDocument()
    expect(screen.getByText('5 次观测')).toBeInTheDocument()
  })

  it('known_devices 不足时从 feature_samples.device_model、ua_os 与关联路由器补充具体终端芯片', () => {
    render(
      <DeviceTypeChips
        totalCount={3}
        routerDetail="Xiaomi AX3000"
        devices={[
          {
            identity_id: 'dev-1',
            brand: 'Honor',
            model: 'MAA-AN00',
            os_family: 'Android',
            device_type: 'phone',
            observations: 8,
          },
        ]}
        featureSamples={{
          device_model: { 'iPhone16,1': { count: 4, buckets: [1] } },
          ua_os: { Android: { count: 6, buckets: [1] }, Windows: { count: 3, buckets: [1] } },
        }}
      />,
    )

    // 第 1 个为 Honor MAA-AN00（本地化为 荣耀 MAA-AN00），第 2 个补充 device_model，第 3 个补充未被覆盖的 Windows 电脑，第 4 个关联路由器折入 +1 台
    expect(screen.getByText('荣耀 MAA-AN00')).toBeInTheDocument()
    expect(screen.getByText('iPhone16,1')).toBeInTheDocument()
    expect(screen.getByText('Windows 电脑')).toBeInTheDocument()
    expect(screen.getByText('+1 台')).toBeInTheDocument()

    fireEvent.click(screen.getByText('+1 台'))
    expect(screen.getByText('Xiaomi AX3000')).toBeInTheDocument()
  })

  it('仅传入 feature_samples.ua_os 时映射为清晰的终端类型名称', () => {
    render(
      <DeviceTypeChips
        totalCount={2}
        featureSamples={{
          device_model: null,
          ua_os: { iOS: { count: 5, buckets: [1] }, macOS: { count: 2, buckets: [1] } },
        }}
      />,
    )

    expect(screen.getByText('iOS 终端')).toBeInTheDocument()
    expect(screen.getByText('macOS 电脑')).toBeInTheDocument()
  })
})
