# 184 现场真实流量异常上网行为只读试算报告

- **试算时间**：2026-12-07（只读查询，零写入、零造数，单次查询严格限定 `max_threads=2, max_memory_usage=256~512MiB`）
- **数据源**：184 ClickHouse `proxy_sentinel`
  - `ai_relay_domain_candidates_v1`（约 488 万行，含实时 TLS `snis[]` / HTTP `hosts[]` / `dns_query`）
  - `discovery_observed_flow_ports_10m`（约 2554 万行，10 分钟窗口源 IP 协议与目的端口）
  - `stream_event_search`（约 1.6 亿行，含 `syn_attempt` / `syn_ack_observed` / `handshake`）

## 一、四类场景真实试算发现

### 1. 失陷主机与 C2 / 隐蔽通道
- **Cloudflare Quick Tunnel 临时内网穿透**（高危关注）：
  - `10.151.135.29` -> `cho-areas-detailed-basics.trycloudflare.com`（5 次）
  - `222.204.16.98` -> `pot-travelers-consistently-infinite.trycloudflare.com`（且该主机同时命中 7 天基线暴涨 **68.44 倍**）
  - `10.202.176.154` -> `memorabilia-glenn-equity-assembled.trycloudflare.com`
- **传统 DDNS / 载荷托管**：
  - `10.152.36.36` -> `www.3322.org`
  - `10.202.27.133` -> `pastebin.com`（21 次）
- **RITA 周期心跳信标（Beaconing）**：
  - 检出 `210.35.249.1` / `210.35.249.2` -> `000158.face.ispt.com.cn`（连续 12 小时每 30 秒 1 次，CV=0，疑似校园人脸门禁设备）与 `222.204.15.241` -> `bj-pro.oberyun.com`（739 次，每 30 秒，CV=0）。

### 2. 恶意通联与挖矿 / 高危端口
- **矿池常见 Stratum 端口**（24h 聚合）：
  - `14444`（`tcp_synack` 29 台，`tcp` 3 台，含 `10.202.148.13` 等）
  - `3333`（`tcp` 4 台，`tcp_synack` 3 台）、`14433`（`tcp_synack` 3 台）
- **高危横向 / 远控 / 代理端口**：
  - `445`（SMB）：65 台发起 TCP 尝试，10 台完成 `syn_ack` 建连
  - `2375`（Docker 未授权端口）：8 台 `tcp_synack` 建连
  - `4444`（常见反向 Shell 端口）：5 台 TCP 尝试
  - `9050` / `9001`（Tor 代理/中继常见端口）：多台建连

### 3. 账号行为基线偏离与突发滥用
- **极端端口扇出 / P2P 或全端口扫描**（24h `discovery_observed_flow_ports_10m`）：
  - `10.202.192.165`：24 小时外联 **14,278 个不同目的端口**
  - `10.202.148.13`：24 小时外联 **6,185 个不同目的端口**（同时命中 `14444` 端口）
  - 另有 18 台终端 24h 不同目的端口在 1,390 ~ 3,063 之间
- **7 天历史基线暴涨 & 深夜异常爆发**（`Asia/Shanghai` 01:00–05:00）：
  - `10.133.3.10`：7 天中位数 `4`，24h 单小时峰值 `719`（暴涨 **179.75 倍**）
  - `10.139.17.246`：7 天中位数 `9`，峰值 `621`（**69 倍**），且 **89%** 请求发生在凌晨 01:00–05:00
  - `222.204.16.222`：7 天中位数 `14`、P90 `57.2`，峰值 `645`（**46 倍**），凌晨爆发 2,535 次（占比 **69%**）
  - `222.204.16.98`：7 天中位数 `27`，峰值 `1,848`（**68.44 倍**），与 Quick Tunnel 交叉命中

### 4. 高风险合规与内容外联
- 最近 24 小时检出 3 台主机访问高危违规站点：`210.35.241.3` (`stripchats.io`)、`10.202.177.186` (`cultpixvideos.com`)、`10.202.43.254` (`missav01.com`)。

## 二、算法与性能校准结论（已固化到产品引擎）

1. **eTLD+1 公共后缀解析**：必须正确识别 `.com.cn` / `.edu.cn` / `.org.cn` 等二级后缀，避免将 `*.vivo.com.cn` 误合并到 `com.cn`。
2. **校园噪声白名单预置**：184 实测中频繁触发心跳或随机子域的合法服务需内置排除：
   - 终端/云厂商与广告遥测：`vivo.com.cn`、`googlesyndication.com`、`edgapi.com`、`apple.com`、`microsoft.com`、`tencent.com`、`wpscdn.com`、`officeplus.cn`、`cmcm.com`、`douyinvod.com`、`amemv.com`、`bilivideo.com`、`mgtv.com`、`gitv.tv`、`codebuddy.cn` 等；
   - 向日葵远控（`oray.net`）在校园有 148 台常规使用，默认不归类为高危 C2，仅保留高危临时穿透（`trycloudflare.com`、`ngrok`、`cpolar`、`sakurafrp`、`serveo.net`）。
3. **ClickHouse 内存保护**：7 天基线查询使用 `sum(length(snis) + length(hosts))` 与近似基数 `quantile(0.5/0.9)` 替代 `uniqExact(arrayJoin(...))`，单次查询内存压至 `< 256MiB`、耗时 `< 2s`。
