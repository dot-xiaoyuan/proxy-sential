export const routerStatusLabels: Record<string, string> = {
  candidate: '初步疑似',
  likely: '高度疑似',
  confirmed: '已确认路由器',
}

export const routerRoleLabels: Record<string, string> = {
  router: '路由器',
  ap: '无线接入点',
  access_point: '无线接入点',
  switch: '交换机',
  firewall: '防火墙',
  gateway: '网关',
  shared_gateway: '共享网关',
  endpoint: '普通终端',
  camera: '监控摄像头',
  media_device: '影音设备',
}

export const routerSourceLabels: Record<string, string> = {
  oui: '网卡厂商特征',
  dhcp: '入网分配特征',
  software: '软件特征识别',
  lldp: '网络设备广播协议',
  cdp: '网络设备发现协议',
  ssdp: '局域网服务发现',
  snmp_management: '设备网管特征',
  first_hop_redundancy: '网关冗余协议',
  shared_gateway_behavior: '多设备共享行为',
  http_management: '管理后台页面特征',
  tls_management: '加密管理后台特征',
  weak_stack: '基础网络特征',
}

export const routerStrengthLabels: Record<string, string> = {
  strong: '直接证据',
  medium: '辅助证据',
  weak: '参考特征',
}

export const routerAssociationLabels: Record<string, string> = {
  endpoint: '终端记录关联',
  mac: '物理地址关联',
  event_window_mac: '同时间段物理地址关联',
  dhcp_lease: '地址分配记录关联',
  ip_vlan_window: '网段位置推测',
  shared_gateway_window: '共享行为推测',
}

export const routerConflictLabels: Record<string, string> = {
  ordinary_endpoint: '更像普通个人终端',
  infrastructure_ap: '属于校园无线接入点，已排除',
  infrastructure_switch: '属于校园交换机，已排除',
  infrastructure_firewall: '属于校园防火墙，已排除',
  infrastructure_role: '属于校园基础设施，已排除',
  ambiguous_association: '对应账号不唯一',
  brand_reference_only: '仅有品牌特征参考',
  strong_evidence_required: '缺少直接确认证据',
  shared_gateway_window_retired: '历史窗口已失效',
}
