export type DocMethodKind = 'GET' | 'POST' | 'TOOL' | 'GUIDE'

export type OpenApiParamRow = {
  key: string
  name: string
  type: string
  required: boolean
  description: string
  example: string
}

export type OpenApiFieldRow = {
  key: string
  name: string
  type: string
  description: string
  example?: string
}

export type OpenApiDocItem = {
  id: string
  groupId: string
  breadcrumb: string
  title: string
  method: DocMethodKind
  path: string
  scope: string
  description: string
  notes?: string[]
  headers?: OpenApiParamRow[]
  queryParams?: OpenApiParamRow[]
  bodyParams?: OpenApiParamRow[]
  bodyNote?: string
  responseFields?: OpenApiFieldRow[]
  responseExample?: string
  buildCurl?: (origin: string) => string
  buildHttp?: (origin: string) => string
  buildPython?: (origin: string) => string
  debugKind?: 'by-ip' | 'by-account' | 'routers'
  mcpClientConfigs?: boolean
}

export type OpenApiDocGroup = {
  id: string
  title: string
  items: OpenApiDocItem[]
}

function hostFromOrigin(origin: string): string {
  try {
    return new URL(origin).host
  } catch {
    return '222.204.3.184:8088'
  }
}

const STANDARD_AUTH_HEADERS: OpenApiParamRow[] = [
  {
    key: 'auth-bearer',
    name: 'Authorization',
    type: '字符串',
    required: true,
    description: 'Bearer 鉴权凭证（与 X-API-Key 二选一），在「凭证管理」中签发。',
    example: 'Bearer ps_live_xxxxxxxxxxxxxxxx',
  },
  {
    key: 'auth-key',
    name: 'X-API-Key',
    type: '字符串',
    required: false,
    description: '备用鉴权请求头，适合不便自定义 Authorization 头的脚本或网关。',
    example: 'ps_live_xxxxxxxxxxxxxxxx',
  },
]

const MCP_HEADERS: OpenApiParamRow[] = [
  ...STANDARD_AUTH_HEADERS,
  {
    key: 'mcp-ct',
    name: 'Content-Type',
    type: '字符串',
    required: true,
    description: '固定使用 JSON-RPC 2.0 载荷。',
    example: 'application/json',
  },
  {
    key: 'mcp-sid',
    name: 'Mcp-Session-Id',
    type: '字符串',
    required: false,
    description: '由 initialize 响应头返回，后续 tools/list 与 tools/call 可原样回传。',
    example: 'mcp_8a7c4f20b19e3d51',
  },
]

const COMMON_VERDICT_FIELDS: OpenApiFieldRow[] = [
  {
    key: 'using_router',
    name: 'using_router',
    type: '布尔值',
    description: '快捷字段：仅当 router_verdict 为 confirmed 时返回 true（便于 n8n IF 节点直接判断）。',
    example: 'true',
  },
  {
    key: 'suspected_router',
    name: 'suspected_router',
    type: '布尔值',
    description: '含疑似线索快捷字段：router_verdict 为 confirmed 或 suspected 时为 true。',
    example: 'true',
  },
  {
    key: 'using_shared_proxy',
    name: 'using_shared_proxy',
    type: '布尔值',
    description: '共享代理快捷字段：shared_proxy_verdict 为 confirmed 时为 true（与硬件路由器独立）。',
    example: 'false',
  },
  {
    key: 'router_verdict',
    name: 'router_verdict',
    type: '枚举',
    description: '路由器判定结论：confirmed（已确认）/ suspected（疑似线索）/ none（未发现）。',
    example: 'confirmed',
  },
  {
    key: 'shared_proxy_verdict',
    name: 'shared_proxy_verdict',
    type: '枚举',
    description: '多终端 NAT / 热点共享代理结论：confirmed / suspected / none。',
    example: 'none',
  },
  {
    key: 'verdict_scope',
    name: 'verdict_scope',
    type: '枚举',
    description: '顶层结论来源：current（当前实时在线会话）/ history（当前离线，回溯近期历史）/ none。',
    example: 'current',
  },
  {
    key: 'summary',
    name: 'summary',
    type: '字符串',
    description: '面向运维或工单的一句话中文结论摘要。',
    example: '当前在线且已确认使用 TP-Link TL-XDR3010 路由器（当前绑定账号 416100260049）',
  },
]

function buildMcpToolCurl(origin: string, toolName: string, argsObj: Record<string, unknown>): string {
  const payload = JSON.stringify(
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: toolName, arguments: argsObj },
    },
    null,
    2,
  )
  return `curl -sS -X POST \\\n  -H "Authorization: Bearer <API_TOKEN>" \\\n  -H "Content-Type: application/json" \\\n  -d '${payload}' \\\n  "${origin}/api/v1/mcp"`
}

function buildMcpToolHttp(origin: string, toolName: string, argsObj: Record<string, unknown>): string {
  const body = JSON.stringify(
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: toolName, arguments: argsObj },
    },
    null,
    2,
  )
  return `POST /api/v1/mcp HTTP/1.1\nHost: ${hostFromOrigin(origin)}\nAuthorization: Bearer <API_TOKEN>\nContent-Type: application/json\n\n${body}`
}

export const OPEN_API_DOC_GROUPS: OpenApiDocGroup[] = [
  {
    id: 'guide',
    title: '接入总览与规范',
    items: [
      {
        id: 'overview-auth',
        groupId: 'guide',
        breadcrumb: '接入总览与规范 / 认证与安全边界',
        title: '接入说明与认证方式',
        method: 'GUIDE',
        path: '/api/v1/open/*',
        scope: 'open-api:read / mcp:read',
        description:
          '开放接口与 MCP 服务采用统一的只读 API Token 鉴权，免浏览器 Cookie 与 X-CSRF-Token；Token 严格隔离在开放查询与 MCP 入口内，不可越权访问后台管理或任何写操作接口。',
        notes: [
          '支持 Authorization: Bearer <token> 与 X-API-Key: <token> 两种请求头，任选其一即可。',
          '单 Token 默认限流 120 次/分钟，超限返回 HTTP 429 与 Retry-After 响应头。',
          '所有调用均记录至「调用流水」，支持按 Token 查看近期来源 IP、耗时与状态码。',
        ],
        headers: STANDARD_AUTH_HEADERS,
        buildCurl: (origin) =>
          `curl -sS \\\n  -H "Authorization: Bearer <API_TOKEN>" \\\n  "${origin}/api/v1/open/router-status/by-ip?ip=10.133.3.149&include_history=false"`,
        buildHttp: (origin) =>
          `GET /api/v1/open/router-status/by-ip?ip=10.133.3.149&include_history=false HTTP/1.1\nHost: ${hostFromOrigin(origin)}\nAuthorization: Bearer <API_TOKEN>`,
        buildPython: (origin) =>
          `import requests\n\nresp = requests.get(\n    "${origin}/api/v1/open/router-status/by-ip",\n    params={"ip": "10.133.3.149", "include_history": "false"},\n    headers={"Authorization": "Bearer <API_TOKEN>"},\n    timeout=10,\n)\nresp.raise_for_status()\ndata = resp.json()\nprint(data["using_router"], data["summary"])`,
      },
      {
        id: 'overview-verdict',
        groupId: 'guide',
        breadcrumb: '接入总览与规范 / 判定口径与错误码',
        title: '判定口径与错误码对照',
        method: 'GUIDE',
        path: 'Verdict & Error Codes',
        scope: '全局统一契约',
        description:
          '为避免校园网动态 IP 复用造成张冠李戴，或将手机热点/共享代理误判为硬件路由器，系统将「实时在线 vs 近期历史」、「硬件路由器 vs 共享代理」严格分离。',
        notes: [
          '按 IP 查询时，若当前在线的是正常用户，即使前任用户几天前在该 IP 上挂过路由器，顶层 router_verdict 仍返回 none，同时历史明细标注 matches_current_account=false。',
          '高频实时查询（如 n8n 定时巡检）建议携带 include_history=false，纯内存热快照返回、0 数据库查询。',
          '错误码：400 参数无效（invalid_ip / invalid_account_id / invalid_days / batch_limit_exceeded）、401 凭证无效或已吊销（authentication_required）、403 缺少作用域（permission_denied）、429 触发限流（rate_limited）。',
        ],
        responseFields: COMMON_VERDICT_FIELDS,
      },
    ],
  },
  {
    id: 'open-query',
    title: '开放只读查询 API',
    items: [
      {
        id: 'api-by-ip',
        groupId: 'open-query',
        breadcrumb: '开放只读查询 API / 按 IP 判定',
        title: '按 IP 查询路由器状态',
        method: 'GET',
        path: '/api/v1/open/router-status/by-ip',
        scope: '需具备 open-api:read 作用域',
        description:
          '查询指定 IPv4 或 IPv6 地址当前是否在线使用路由器或共享代理，并返回品牌型号、绑定认证账号、识别度与近 N 天历史观测记录。',
        headers: STANDARD_AUTH_HEADERS,
        queryParams: [
          {
            key: 'ip',
            name: 'ip',
            type: '字符串',
            required: true,
            description: '待查询的 IPv4 或 IPv6 地址。',
            example: '10.133.3.149',
          },
          {
            key: 'days',
            name: 'days',
            type: '整数',
            required: false,
            description: '历史观测回溯天数（1–30，默认 7）。',
            example: '7',
          },
          {
            key: 'include_history',
            name: 'include_history',
            type: '布尔值',
            required: false,
            description: '是否附带历史观测回溯（默认 true；传 false 走纯内存毫秒级快查）。',
            example: 'false',
          },
        ],
        responseFields: [
          ...COMMON_VERDICT_FIELDS,
          {
            key: 'current',
            name: 'current',
            type: '对象',
            description: '当前实时认证在线会话信息（online、account_id、mac、brand、model、confidence、evidence_summary）。',
          },
          {
            key: 'history',
            name: 'history',
            type: '对象',
            description: '近 days 天历史观测汇总与 records 列表，含 matches_current_account 防误判标记。',
          },
        ],
        buildCurl: (origin) =>
          `curl -sS \\\n  -H "Authorization: Bearer <API_TOKEN>" \\\n  "${origin}/api/v1/open/router-status/by-ip?ip=10.133.3.149&days=7"`,
        buildHttp: (origin) =>
          `GET /api/v1/open/router-status/by-ip?ip=10.133.3.149&days=7 HTTP/1.1\nHost: ${hostFromOrigin(origin)}\nAuthorization: Bearer <API_TOKEN>`,
        buildPython: (origin) =>
          `import requests\n\nresp = requests.get(\n    "${origin}/api/v1/open/router-status/by-ip",\n    params={"ip": "10.133.3.149", "days": 7},\n    headers={"Authorization": "Bearer <API_TOKEN>"},\n    timeout=10,\n)\nprint(resp.json())`,
        responseExample: JSON.stringify(
          {
            query: { ip: '10.133.3.149', days: 7, include_history: true },
            as_of: '2026-12-15T07:30:00Z',
            using_router: true,
            suspected_router: true,
            using_shared_proxy: false,
            router_verdict: 'confirmed',
            shared_proxy_verdict: 'none',
            verdict_scope: 'current',
            summary: '当前在线且已确认使用 TP-Link TL-XDR3010 路由器（当前绑定账号 416100260049）',
            current: {
              online: true,
              ip: '10.133.3.149',
              ip_family: 'ipv4',
              account_id: '416100260049',
              mac: '9c:47:82:fa:15:fa',
              vlan: '3391',
              router_verdict: 'confirmed',
              shared_proxy_verdict: 'none',
              is_router: true,
              brand: 'TP-Link',
              model: 'TL-XDR3010',
              confidence: 88,
              evidence_summary: ['命中路由器协议指纹与 OUI 特征'],
            },
            history: {
              window_days: 7,
              router_verdict: 'confirmed',
              shared_proxy_verdict: 'none',
              record_count: 1,
              records: [],
            },
          },
          null,
          2,
        ),
        debugKind: 'by-ip',
      },
      {
        id: 'api-by-account',
        groupId: 'open-query',
        breadcrumb: '开放只读查询 API / 按账号判定',
        title: '按认证账号查询路由器状态',
        method: 'GET',
        path: '/api/v1/open/router-status/by-account',
        scope: '需具备 open-api:read 作用域',
        description:
          '按校园网认证账号聚合查询其名下所有当前在线与近期历史设备，返回账号级综合结论及每台在线设备的明细。',
        headers: STANDARD_AUTH_HEADERS,
        queryParams: [
          {
            key: 'account_id',
            name: 'account_id',
            type: '字符串',
            required: true,
            description: '校园网认证账号（最长 128 字符）。',
            example: '416100260049',
          },
          {
            key: 'days',
            name: 'days',
            type: '整数',
            required: false,
            description: '历史回溯天数（1–30，默认 7）。',
            example: '7',
          },
          {
            key: 'include_history',
            name: 'include_history',
            type: '布尔值',
            required: false,
            description: '是否附带历史观测回溯（默认 true；传 false 仅查在线热快照）。',
            example: 'true',
          },
        ],
        responseFields: [
          ...COMMON_VERDICT_FIELDS,
          {
            key: 'online',
            name: 'online',
            type: '布尔值',
            description: '该认证账号当前是否有在线终端。',
            example: 'true',
          },
          {
            key: 'online_device_count',
            name: 'online_device_count',
            type: '整数',
            description: '当前认证在线物理终端数量（同一 MAC 的 IPv4 / IPv6 双栈会话自动合并为 1 台设备）。',
            example: '1',
          },
          {
            key: 'online_devices',
            name: 'online_devices',
            type: '数组',
            description: '当前在线物理设备列表，每项结构与按 IP 查询的 current 一致，双栈设备同时附带 ipv4、ipv6、ips 字段。',
          },
        ],
        buildCurl: (origin) =>
          `curl -sS \\\n  -H "Authorization: Bearer <API_TOKEN>" \\\n  "${origin}/api/v1/open/router-status/by-account?account_id=416100260049&days=7"`,
        buildHttp: (origin) =>
          `GET /api/v1/open/router-status/by-account?account_id=416100260049&days=7 HTTP/1.1\nHost: ${hostFromOrigin(origin)}\nAuthorization: Bearer <API_TOKEN>`,
        buildPython: (origin) =>
          `import requests\n\nresp = requests.get(\n    "${origin}/api/v1/open/router-status/by-account",\n    params={"account_id": "416100260049", "days": 7},\n    headers={"Authorization": "Bearer <API_TOKEN>"},\n    timeout=10,\n)\nprint(resp.json())`,
        responseExample: JSON.stringify(
          {
            query: { account_id: '416100260049', days: 7, include_history: true },
            as_of: '2026-12-15T07:30:00Z',
            using_router: true,
            suspected_router: true,
            using_shared_proxy: false,
            router_verdict: 'confirmed',
            shared_proxy_verdict: 'none',
            verdict_scope: 'current',
            summary: '账号当前在线（1 台设备），已确认正在使用路由器',
            online: true,
            online_device_count: 1,
            online_devices: [
              {
                online: true,
                ip: '10.133.3.149',
                ip_family: 'ipv4',
                ipv4: '10.133.3.149',
                ipv6: '240c:c901:2:ce32:9e47:82ff:fefa:15fa',
                ips: ['10.133.3.149', '240c:c901:2:ce32:9e47:82ff:fefa:15fa'],
                account_id: '416100260049',
                brand: 'TP-Link',
                model: 'TL-XDR3010',
                router_verdict: 'confirmed',
                shared_proxy_verdict: 'none',
                confidence: 88,
              },
            ],
            history: {
              window_days: 7,
              router_verdict: 'confirmed',
              shared_proxy_verdict: 'none',
              record_count: 1,
              records: [],
            },
          },
          null,
          2,
        ),
        debugKind: 'by-account',
      },
      {
        id: 'api-batch',
        groupId: 'open-query',
        breadcrumb: '开放只读查询 API / 批量核查',
        title: '批量查询 IP 与账号状态',
        method: 'POST',
        path: '/api/v1/open/router-status/batch',
        scope: '需具备 open-api:read 作用域',
        description:
          '单次请求批量核查多个 IP 或认证账号（ips 与 account_ids 合计最多 100 个），自动去重，适合 n8n / 工单系统 / 定时对账任务调用。',
        headers: [
          ...STANDARD_AUTH_HEADERS,
          {
            key: 'batch-ct',
            name: 'Content-Type',
            type: '字符串',
            required: true,
            description: '必须为 application/json。',
            example: 'application/json',
          },
        ],
        bodyParams: [
          {
            key: 'ips',
            name: 'ips',
            type: '字符串数组',
            required: false,
            description: '待查询 IP 列表（与 account_ids 不可同时为空，合计不超过 100）。',
            example: '["10.133.3.149", "10.186.0.34"]',
          },
          {
            key: 'account_ids',
            name: 'account_ids',
            type: '字符串数组',
            required: false,
            description: '待查询认证账号列表。',
            example: '["416100260049"]',
          },
          {
            key: 'days',
            name: 'days',
            type: '整数',
            required: false,
            description: '历史回溯天数（1–30，默认 7）。',
            example: '7',
          },
          {
            key: 'include_history',
            name: 'include_history',
            type: '布尔值',
            required: false,
            description: '是否附带历史记录（默认 true；大批量轮询建议设为 false）。',
            example: 'false',
          },
        ],
        bodyNote: '请求体须使用 application/json，且必须为 JSON 对象。',
        responseFields: [
          { key: 'as_of', name: 'as_of', type: '时间字符串', description: '本次查询快照时间（RFC3339 UTC）。' },
          { key: 'days', name: 'days', type: '整数', description: '实际生效的回溯天数。' },
          { key: 'ips', name: 'ips', type: '对象数组', description: '逐个 IP 的判定结果，元素结构同按 IP 查询。' },
          { key: 'accounts', name: 'accounts', type: '对象数组', description: '逐个账号的判定结果，元素结构同按账号查询。' },
        ],
        buildCurl: (origin) =>
          `curl -sS -X POST \\\n  -H "Authorization: Bearer <API_TOKEN>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"ips":["10.133.3.149"],"account_ids":["416100260049"],"days":7,"include_history":false}' \\\n  "${origin}/api/v1/open/router-status/batch"`,
        buildHttp: (origin) =>
          `POST /api/v1/open/router-status/batch HTTP/1.1\nHost: ${hostFromOrigin(origin)}\nAuthorization: Bearer <API_TOKEN>\nContent-Type: application/json\n\n{\n  "ips": ["10.133.3.149"],\n  "account_ids": ["416100260049"],\n  "days": 7,\n  "include_history": false\n}`,
        buildPython: (origin) =>
          `import requests\n\nresp = requests.post(\n    "${origin}/api/v1/open/router-status/batch",\n    json={"ips": ["10.133.3.149"], "account_ids": ["416100260049"], "include_history": False},\n    headers={"Authorization": "Bearer <API_TOKEN>"},\n    timeout=15,\n)\nprint(resp.json())`,
        responseExample: JSON.stringify(
          {
            as_of: '2026-12-15T07:30:00Z',
            days: 7,
            ips: [{ query: { ip: '10.133.3.149', days: 7, include_history: false }, using_router: true, router_verdict: 'confirmed' }],
            accounts: [{ query: { account_id: '416100260049', days: 7, include_history: false }, using_router: true, online: true }],
          },
          null,
          2,
        ),
      },
      {
        id: 'api-routers',
        groupId: 'open-query',
        breadcrumb: '开放只读查询 API / 名单拉取',
        title: '分页拉取路由器与共享名单',
        method: 'GET',
        path: '/api/v1/open/routers',
        scope: '需具备 open-api:read 作用域',
        description:
          '按判定级别、风险类别与在线状态分页拉取路由器与共享代理名单，默认仅返回当前认证在线命中项（毫秒级热快照）。',
        headers: STANDARD_AUTH_HEADERS,
        queryParams: [
          { key: 'verdict', name: 'verdict', type: '枚举', required: false, description: 'all（默认）/ confirmed / suspected。', example: 'confirmed' },
          { key: 'category', name: 'category', type: '枚举', required: false, description: 'all（默认）/ router / shared_proxy。', example: 'router' },
          { key: 'online_only', name: 'online_only', type: '布尔值', required: false, description: '是否仅返回当前在线设备（默认 true）。', example: 'true' },
          { key: 'days', name: 'days', type: '整数', required: false, description: '当 online_only=false 时的历史回溯天数（1–30，默认 7）。', example: '7' },
          { key: 'q', name: 'q', type: '字符串', required: false, description: '按 IP、账号、MAC、品牌或型号关键词过滤。', example: 'TP-Link' },
          { key: 'page', name: 'page', type: '整数', required: false, description: '页码（从 1 开始，默认 1）。', example: '1' },
          { key: 'limit', name: 'limit', type: '整数', required: false, description: '每页数量（1–100，默认 20）。', example: '20' },
        ],
        responseFields: [
          { key: 'counts', name: 'counts', type: '对象', description: '当前筛选盘子按物理终端合并去重后的统计分布（total、online、router_confirmed、router_suspected、shared_confirmed、shared_suspected）。' },
          { key: 'items', name: 'items', type: '数组', description: '按物理终端合并去重后的路由器与共享代理明细列表，双栈设备同时附带 ipv4、ipv6、ips 字段。' },
          { key: 'page', name: 'page', type: '对象', description: '分页信息（page、limit、total、has_more）。' },
        ],
        buildCurl: (origin) =>
          `curl -sS \\\n  -H "Authorization: Bearer <API_TOKEN>" \\\n  "${origin}/api/v1/open/routers?category=router&online_only=true&limit=20"`,
        buildHttp: (origin) =>
          `GET /api/v1/open/routers?category=router&online_only=true&limit=20 HTTP/1.1\nHost: ${hostFromOrigin(origin)}\nAuthorization: Bearer <API_TOKEN>`,
        buildPython: (origin) =>
          `import requests\n\nresp = requests.get(\n    "${origin}/api/v1/open/routers",\n    params={"category": "router", "online_only": "true", "limit": 20},\n    headers={"Authorization": "Bearer <API_TOKEN>"},\n    timeout=10,\n)\nprint(resp.json()["counts"])`,
        responseExample: JSON.stringify(
          {
            as_of: '2026-12-15T07:30:00Z',
            counts: { total: 396, online: 396, router_confirmed: 12, router_suspected: 136, shared_confirmed: 4, shared_suspected: 248 },
            items: [
              {
                online: true,
                ip: '10.133.3.149',
                ip_family: 'ipv4',
                ipv4: '10.133.3.149',
                ipv6: '240c:c901:2:ce32:9e47:82ff:fefa:15fa',
                ips: ['10.133.3.149', '240c:c901:2:ce32:9e47:82ff:fefa:15fa'],
                account_id: '416100260049',
                mac: '9c:47:82:fa:15:fa',
                router_verdict: 'suspected',
                shared_proxy_verdict: 'confirmed',
                brand: 'TP-Link',
                model: 'TL-XDR3010',
                confidence: 65,
              },
            ],
            page: { page: 1, limit: 20, total: 148, has_more: true },
          },
          null,
          2,
        ),
        debugKind: 'routers',
      },
    ],
  },
  {
    id: 'open-docs',
    title: '文档与契约导出',
    items: [
      {
        id: 'api-doc-md',
        groupId: 'open-docs',
        breadcrumb: '文档与契约导出 / Markdown 文档',
        title: '下载中文接入指南',
        method: 'GET',
        path: '/api/v1/open/docs/guide.md',
        scope: '需具备 open-api:read 作用域或控制台登录态',
        description:
          '导出面向外部对接方的完整中文 Markdown 接入指南，服务端自动将示例中的服务地址替换为当前访问主机地址。',
        headers: STANDARD_AUTH_HEADERS,
        buildCurl: (origin) =>
          `curl -fsSL -o proxy-sentinel-guide.md \\\n  -H "Authorization: Bearer <API_TOKEN>" \\\n  "${origin}/api/v1/open/docs/guide.md"`,
      },
      {
        id: 'api-doc-yaml',
        groupId: 'open-docs',
        breadcrumb: '文档与契约导出 / OpenAPI 3.0',
        title: '下载 OpenAPI 3.0 契约',
        method: 'GET',
        path: '/api/v1/open/docs/openapi.yaml',
        scope: '需具备 open-api:read 作用域或控制台登录态',
        description:
          '导出精简后的外部开放接口 OpenAPI 3.0.3 YAML 文件（仅含开放只读接口），可直接导入 Postman、Apifox 或 n8n 生成客户端。',
        headers: STANDARD_AUTH_HEADERS,
        buildCurl: (origin) =>
          `curl -fsSL -o proxy-sentinel-open-api.yaml \\\n  -H "Authorization: Bearer <API_TOKEN>" \\\n  "${origin}/api/v1/open/docs/openapi.yaml"`,
      },
    ],
  },
  {
    id: 'mcp-service',
    title: 'MCP 只读服务（Streamable HTTP）',
    items: [
      {
        id: 'mcp-setup',
        groupId: 'mcp-service',
        breadcrumb: 'MCP 只读服务 / 客户端接入与握手',
        title: 'MCP 接入配置与协议说明',
        method: 'POST',
        path: '/api/v1/mcp',
        scope: '需具备 mcp:read 作用域',
        description:
          '内置标准 MCP 2025-03-26 Streamable HTTP 只读服务端，无需额外部署进程，直接接入 Cursor、Claude Code、Codex、Dify 与校内 AI Agent。全部 12 个工具均声明 readOnlyHint=true，严禁任何写操作。',
        headers: MCP_HEADERS,
        mcpClientConfigs: true,
        buildCurl: (origin) =>
          `curl -sS -X POST \\\n  -H "Authorization: Bearer <API_TOKEN>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"campus-ai","version":"1.0"}}}' \\\n  "${origin}/api/v1/mcp"`,
        buildHttp: (origin) =>
          `POST /api/v1/mcp HTTP/1.1\nHost: ${hostFromOrigin(origin)}\nAuthorization: Bearer <API_TOKEN>\nContent-Type: application/json\n\n{\n  "jsonrpc": "2.0",\n  "id": 1,\n  "method": "tools/list"\n}`,
      },
      {
        id: 'mcp-check-ip',
        groupId: 'mcp-service',
        breadcrumb: 'MCP 只读服务 / 路由器研判',
        title: 'check_ip_router_status',
        method: 'TOOL',
        path: 'tools/call → check_ip_router_status',
        scope: '需具备 mcp:read 作用域（严格只读）',
        description: '查询指定 IP 当前及近 N 天是否使用路由器或共享代理，返回与开放 API 完全一致的结构化研判结果。',
        bodyParams: [
          { key: 'ip', name: 'ip', type: '字符串', required: true, description: '目标 IPv4 或 IPv6 地址。', example: '10.133.3.149' },
          { key: 'days', name: 'days', type: '整数', required: false, description: '历史回溯天数（1–30，默认 7）。', example: '7' },
        ],
        buildCurl: (origin) => buildMcpToolCurl(origin, 'check_ip_router_status', { ip: '10.133.3.149', days: 7 }),
        buildHttp: (origin) => buildMcpToolHttp(origin, 'check_ip_router_status', { ip: '10.133.3.149', days: 7 }),
      },
      {
        id: 'mcp-check-account',
        groupId: 'mcp-service',
        breadcrumb: 'MCP 只读服务 / 路由器研判',
        title: 'check_account_router_status',
        method: 'TOOL',
        path: 'tools/call → check_account_router_status',
        scope: '需具备 mcp:read 作用域（严格只读）',
        description: '查询指定认证账号名下全部在线与近期设备是否使用路由器或共享代理。',
        bodyParams: [
          { key: 'account_id', name: 'account_id', type: '字符串', required: true, description: '校园网认证账号。', example: '416100260049' },
          { key: 'days', name: 'days', type: '整数', required: false, description: '历史回溯天数（1–30，默认 7）。', example: '7' },
        ],
        buildCurl: (origin) => buildMcpToolCurl(origin, 'check_account_router_status', { account_id: '416100260049', days: 7 }),
        buildHttp: (origin) => buildMcpToolHttp(origin, 'check_account_router_status', { account_id: '416100260049', days: 7 }),
      },
      {
        id: 'mcp-batch',
        groupId: 'mcp-service',
        breadcrumb: 'MCP 只读服务 / 批量核查',
        title: 'batch_check_router_status',
        method: 'TOOL',
        path: 'tools/call → batch_check_router_status',
        scope: '需具备 mcp:read 作用域（严格只读）',
        description: '批量核查最多 100 个 IP 或认证账号的路由器与共享代理状态。',
        bodyParams: [
          { key: 'ips', name: 'ips', type: '字符串数组', required: false, description: '待查询 IP 列表。', example: '["10.133.3.149"]' },
          { key: 'account_ids', name: 'account_ids', type: '字符串数组', required: false, description: '待查询账号列表。', example: '["416100260049"]' },
          { key: 'days', name: 'days', type: '整数', required: false, description: '历史回溯天数（1–30，默认 7）。', example: '7' },
        ],
        buildCurl: (origin) => buildMcpToolCurl(origin, 'batch_check_router_status', { ips: ['10.133.3.149'], account_ids: ['416100260049'], days: 7 }),
        buildHttp: (origin) => buildMcpToolHttp(origin, 'batch_check_router_status', { ips: ['10.133.3.149'], account_ids: ['416100260049'], days: 7 }),
      },
      {
        id: 'mcp-list-routers',
        groupId: 'mcp-service',
        breadcrumb: 'MCP 只读服务 / 名单筛选',
        title: 'list_router_devices',
        method: 'TOOL',
        path: 'tools/call → list_router_devices',
        scope: '需具备 mcp:read 作用域（严格只读）',
        description: '按判定级别、类别、在线状态与关键词分页拉取路由器与共享代理名单。',
        bodyParams: [
          { key: 'verdict', name: 'verdict', type: '枚举', required: false, description: 'all / confirmed / suspected。', example: 'confirmed' },
          { key: 'category', name: 'category', type: '枚举', required: false, description: 'all / router / shared_proxy。', example: 'router' },
          { key: 'online_only', name: 'online_only', type: '布尔值', required: false, description: '默认 true。', example: 'true' },
          { key: 'limit', name: 'limit', type: '整数', required: false, description: '每页数量（1–100，默认 20）。', example: '10' },
        ],
        buildCurl: (origin) => buildMcpToolCurl(origin, 'list_router_devices', { category: 'router', online_only: true, limit: 10 }),
        buildHttp: (origin) => buildMcpToolHttp(origin, 'list_router_devices', { category: 'router', online_only: true, limit: 10 }),
      },
      {
        id: 'mcp-device-profile',
        groupId: 'mcp-service',
        breadcrumb: 'MCP 只读服务 / 深度溯源',
        title: 'get_device_profile',
        method: 'TOOL',
        path: 'tools/call → get_device_profile',
        scope: '需具备 mcp:read 作用域（严格只读）',
        description: '查询单个终端的识别档案、历史账号与 IP 关联、接入位置（槽位/端口/VLAN）及协议指纹摘要。',
        bodyParams: [
          { key: 'endpoint_id', name: 'endpoint_id', type: '字符串', required: false, description: '终端标识（如 mac:9c:47:82:fa:15:fa）。', example: 'mac:9c:47:82:fa:15:fa' },
          { key: 'ip', name: 'ip', type: '字符串', required: false, description: '未传 endpoint_id 时按当前在线 IP 自动定位。', example: '10.133.3.149' },
          { key: 'mac', name: 'mac', type: '字符串', required: false, description: '未传 endpoint_id 时按 MAC 定位。', example: '9c:47:82:fa:15:fa' },
        ],
        buildCurl: (origin) => buildMcpToolCurl(origin, 'get_device_profile', { ip: '10.133.3.149' }),
        buildHttp: (origin) => buildMcpToolHttp(origin, 'get_device_profile', { ip: '10.133.3.149' }),
      },
      {
        id: 'mcp-ip-evidence',
        groupId: 'mcp-service',
        breadcrumb: 'MCP 只读服务 / 深度溯源',
        title: 'get_ip_shared_evidence',
        method: 'TOOL',
        path: 'tools/call → get_ip_shared_evidence',
        scope: '需具备 mcp:read 作用域（严格只读）',
        description: '查询指定 IP 的共享与路由器判定摘要、风险快照及底层证据时间线。',
        bodyParams: [
          { key: 'ip', name: 'ip', type: '字符串', required: true, description: '目标 IP 地址。', example: '10.133.3.149' },
          { key: 'limit', name: 'limit', type: '整数', required: false, description: '证据条数上限（1–50，默认 20）。', example: '10' },
        ],
        buildCurl: (origin) => buildMcpToolCurl(origin, 'get_ip_shared_evidence', { ip: '10.133.3.149', limit: 10 }),
        buildHttp: (origin) => buildMcpToolHttp(origin, 'get_ip_shared_evidence', { ip: '10.133.3.149', limit: 10 }),
      },
      {
        id: 'mcp-overview',
        groupId: 'mcp-service',
        breadcrumb: 'MCP 只读服务 / 全局态势',
        title: 'get_overview_summary',
        method: 'TOOL',
        path: 'tools/call → get_overview_summary',
        scope: '需具备 mcp:read 作用域（严格只读）',
        description: '获取防代理监测系统实时全局态势：认证在线 IP 总数、IPv4/IPv6、确认与疑似风险数、异常行为与案件汇总。',
        buildCurl: (origin) => buildMcpToolCurl(origin, 'get_overview_summary', {}),
        buildHttp: (origin) => buildMcpToolHttp(origin, 'get_overview_summary', {}),
      },
      {
        id: 'mcp-anomalies',
        groupId: 'mcp-service',
        breadcrumb: 'MCP 只读服务 / 异常行为',
        title: 'list_behavior_anomalies',
        method: 'TOOL',
        path: 'tools/call → list_behavior_anomalies',
        scope: '需具备 mcp:read 作用域（严格只读）',
        description: '按关键词、异常分类、紧急程度或核实状态检索近期异常上网行为告警（被控外连、挖矿/木马、违规占网等）。',
        bodyParams: [
          { key: 'q', name: 'q', type: '字符串', required: false, description: '按 IP、账号或目标域名检索。', example: '10.133.3.149' },
          { key: 'severity', name: 'severity', type: '枚举', required: false, description: 'critical / high / medium / low。', example: 'high' },
          { key: 'status', name: 'status', type: '枚举', required: false, description: 'open / confirmed / false_positive / whitelisted。', example: 'open' },
          { key: 'limit', name: 'limit', type: '整数', required: false, description: '每页条数（1–50，默认 20）。', example: '10' },
        ],
        buildCurl: (origin) => buildMcpToolCurl(origin, 'list_behavior_anomalies', { severity: 'high', status: 'open', limit: 10 }),
        buildHttp: (origin) => buildMcpToolHttp(origin, 'list_behavior_anomalies', { severity: 'high', status: 'open', limit: 10 }),
      },
      {
        id: 'mcp-violation-tools',
        groupId: 'mcp-service',
        breadcrumb: 'MCP 只读服务 / 观察案件兼容组',
        title: '观察案件只读工具组（4 个）',
        method: 'TOOL',
        path: 'list_violation_cases / get_violation_case / get_violation_timeline / list_violation_observations',
        scope: '需具备 mcp:read 作用域（严格只读）',
        description: '向下兼容保留的 4 个违规观察案件查询工具，用于查询本地观察案件、拟提醒次数、观察时间线与观察记录。',
        bodyParams: [
          { key: 'account_id', name: 'account_id', type: '字符串', required: false, description: '用于 list_violation_cases 与 list_violation_observations 按账号过滤。', example: '416100260049' },
          { key: 'case_id', name: 'case_id', type: '字符串', required: false, description: '用于 get_violation_case 与 get_violation_timeline 指定案件编号。', example: 'vc_20261215_001' },
        ],
        buildCurl: (origin) => buildMcpToolCurl(origin, 'list_violation_cases', { account_id: '416100260049' }),
        buildHttp: (origin) => buildMcpToolHttp(origin, 'list_violation_cases', { account_id: '416100260049' }),
      },
    ],
  },
]

export const ALL_OPEN_API_DOC_ITEMS: OpenApiDocItem[] = OPEN_API_DOC_GROUPS.flatMap((g) => g.items)
