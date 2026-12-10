# 南昌大学双机热备与 A/B 无中断滚动升级方案

> **适用对象**：现场实施工程师、校园网运维团队与平台研发人员。  
> **基准版本与代码依据**：基于现网 184 单机生产架构（[生产数据架构](production-data-architecture.md)、[应用版本更新](application-only-upgrade.md)、[高校生产版运维说明](university-production-operations.md)、`scripts/deploy/upgrade-application.sh` 与 `scripts/deploy/proxy-sentinelctl`）。  
> **安全红线**：观察运行期间，任何节点与切换阶段均不得向校园网网关或用户发送真实通知、下线、封禁或解封；共享处置记录保持“仅记录、未执行”；所有数据库迁移坚持只增不删、向前兼容，严禁改写已应用迁移。

---

## 1. 架构目标与现状基线

### 1.1 184 单机现网基线（演进起点）

当前 184（`222.204.3.184`）运行单机全量拓扑（根目录 `/opt/proxy-sentinel`），核心组件如下：

| 层次 | 现网组件 / 服务单元 | 端口 / 路径 | 职责与状态特征 |
| --- | --- | --- | --- |
| 控制面与授权 | `proxy-sentinel-control-plane` | `:18080`（`/readyz`、`/api/v1/*`） | 对外 API、Web UI、RBAC/CSRF、内嵌 `shared_observation_worker` 与异步动作/通知/行为体检后台工作循环 |
| 身份桥接 | `legacy-4k-identity-bridge` | `:18082`（`/readyz`） | 对接深澜 4K 在线 Redis（`16380`）与产品目录 Redis（`16382`），向控制面投递身份批次与目录快照 |
| 旁路采集 | `device-signal`（BPF `--router-protocols-only --bucket 5s`）、`handshake-signal`、`zeek`（DHCP）、`router-prober` | 镜像网卡（如 `ens1f1` / `enp3s0f3`） | 提取路由器/终端被动信号、TLS/HTTP 握手线索与 DHCP 租约事实，写入本地 spool 或入库 |
| 关系存储 | PostgreSQL 18 容器（`proxy-sentinel-postgres`） | `127.0.0.1:25432` | 存储策略、案件、审计、身份当前态、共享观察发现、`schema_migrations` |
| 分析存储 | ClickHouse 容器（`proxy-sentinel-clickhouse`） | `28123`（HTTP）/ `29000`（Native） | 存储 `normalized_events`、`ingest_diagnostics`、设备画像流水与物化视图 |
| 发布布局 | `/opt/proxy-sentinel/releases/<VERSION>` | `current` / `previous` 软链 | 不可变二进制发布目录（`YYYY.MM.DD-<short-sha>`），支持原子软链切换与回滚 |

### 1.2 双机高可用与无中断升级核心指标

| 指标维度 | 目标值 | 边界说明 |
| --- | --- | --- |
| 控制面 API / UI 切换中断时间（RTO） | ≤ 5 秒（VIP 漂移 + `/readyz` 探针接管） | 依赖 PostgreSQL 共享会话表，管理员无须重新登录 |
| 数据零丢失目标（RPO） | PostgreSQL 趋近于 0（半同步/流复制）；ClickHouse 双副本零丢数 | 断电极端场景下允许本地采集 spool 重放追平 |
| A/B 滚动升级业务中断时间 | 0 秒（用户无感知灰度切流） | 严格要求数据库迁移向前兼容至少一个旧版（`N-1`） |
| 单机脑裂防护 | 禁止双节点同时以主身份执行北向动作或 4K 写入 | 后台调度强制绑定 PG Advisory Lock / 租约主控 |

---

## 2. 总体双机热备拓扑设计

面向南昌大学生产机房双物理机（下称 **Node-A** 与 **Node-B**）及可选轻量第三仲裁虚机（**Arbiter**，仅用于 ClickHouse Keeper / Patroni 奇数法定人数防脑裂），推荐采用 **「VIP 入口主备切换 + 控制面 API 无状态待命 + 后台 Worker 单活互斥 + 存储主从/双副本」** 架构：

```mermaid
flowchart TB
    Admin["运维/集成调用方 & 深澜4K回调"] -->|HTTPS / 18080| VIP["控制面浮动 VIP (Keepalived VRRP)"]
    Switch["核心交换机镜像流量 (SPAN / 分光器)"] -->|镜像口 A| NicA["Node-A 镜像网卡"]
    Switch -->|镜像口 B| NicB["Node-B 镜像网卡"]

    VIP -->|主用流向| CPA["Node-A: control-plane + bridge + 采集"]
    VIP -.->|VIP漂移备用| CPB["Node-B: control-plane(热备) + 采集待命"]

    subgraph NodeA["Node-A (Primary 节点)"]
        CPA
        PGA["PostgreSQL Primary (25432)"]
        CHA["ClickHouse Replica-1 (28123/29000)"]
    end

    subgraph NodeB["Node-B (Standby 节点)"]
        CPB
        PGB["PostgreSQL Standby 流复制 (25432)"]
        CHB["ClickHouse Replica-2 (28123/29000)"]
    end

    subgraph Quorum["轻量仲裁节点 (可选/推荐)"]
        Keeper["ClickHouse Keeper / Patroni Etcd 仲裁"]
    end

    PGA <-->|WAL 流复制 + pg_rewind| PGB
    CHA <-->|Replicated 表同步| CHB
    Keeper -.-> CHA
    Keeper -.-> CHB
```

### 2.1 主备与双活职责划分

1. **控制面 HTTP 层（热备 / 可扩展只读双活）**：
   - 两节点均常驻运行 `proxy-sentinel-control-plane`，挂载同一套 PostgreSQL 认证会话库（`sessions` 表），因此任意节点接管请求后已有登录 Cookie 与 `X-CSRF-Token` 均持续有效。
   - **默认建议 VIP 主备模式**：所有业务写请求、页面访问、4K 回调均打向 Keepalived 托管的浮动 VIP；Keepalived 健康检查脚本每 2 秒探测本机 `http://127.0.0.1:18080/readyz`（返回 HTTP 200 且 `status == "ready"`）。
   - **关键约束**：两节点必须配置完全一致的 `PROXY_SENTINEL_ACTION_MASTER_KEY`、`PROXY_SENTINEL_IDENTITY_INGEST_KEY`、`--auth-cookie-secure=true` 及受信任 TLS 证书；深澜 License 需为 Node-A 与 Node-B 的 DMI UUID 分别申请或配置同步许可策略，避免备机接管后触发 `402 license_required`。
2. **有状态后台 Worker 与 `legacy-4k-identity-bridge`（严格单活防重）**：
   - 控制面内嵌的 `shared_observation_worker`、动作投递队列、行为异常周期扫描、通知发件箱以及独立的 `legacy-4k-identity-bridge`（`:18082`）**同一时刻只允许在一台主机运行主循环**：
     - Node-B 作为热备节点时，可选择以下任一隔离方式：
       - **方式一（推荐，操作最简）**：Node-B 的 `proxy-sentinel-control-plane` 启动时附加 `--read-only`（或仅由 Keepalived `notify_master` / `notify_backup` 状态脚本动态启停 `legacy-4k-identity-bridge` 与切换写入权）；当 Node-B 升主时，`notify_master` 立即拉起桥接服务与采集任务，并通过 `/readyz` 对外放行流量。
       - **方式二（数据库租约锁）**：利用 PostgreSQL `pg_try_advisory_lock` 为 `shared_observation_worker` 与动作派发器持有唯一会话租约，只有抢占到租约的节点才执行写入调度；未抢占节点仅响应只读查询。

---

## 3. 旁路采集分流与数据高可用设计

### 3.1 旁路镜像采集双机方案对比

校园网镜像流量具有高吞吐、无重传特性，双机部署时**严禁两台机器用相同的 `sensor_id` 同时向共享数据库写入同一份未分片镜像流量**（会导致 `stream-*` 代次竞争与重复统计）。现场按以下两种口径二选一落地：

| 维度 | 口径 A：双接入 + 主备单活采集（推荐起步） | 口径 B：硬件分流器/交换机按网段分片双活采集 |
| --- | --- | --- |
| **硬件依赖** | 交换机提供双份镜像口（Dual-SPAN）或无源分光器至 A/B 两机 | 需网络分流器或核心交换机按源 IP/VLAN 对称策略分流 |
| **运行方式** | 两机镜像网卡均保持 `UP`；仅 Primary 节点运行 `device-signal`、`handshake-signal` 与 Zeek；Standby 节点保持采集服务 stopped，由 VIP `notify_master` 秒级拉起 | 两机同时运行采集，各自分配唯一 `sensor_id`（如 `ncu-node-a` / `ncu-node-b`）与互斥 `capture-scope.json` 网段范围 |
| **切换耗时** | 2–5 秒（systemd 拉起耗时），极低概率丢失切换瞬间 2–5 秒旁路报文 | 0 秒（分担各自网段），单机故障时需网络侧改配镜像策略将全量镜像并入存活机 |
| **适用阶段** | 184 平滑升级双机、日均峰值在单机处理能力内的校园网 | 超大规模流量（单机网卡/CPU 接近上限）横向扩展阶段 |

> **注意**：无论采用口径 A 还是口径 B，均须保留现网验证有效的低开销采集参数：BPF `--router-protocols-only --bucket 5s`、轻量过滤 Zeek DHCP（`PROXY_SENTINEL_ZEEK_CAPTURE_MODE=dhcp`）及 `128 MiB` 抓包内核缓冲。

### 3.2 PostgreSQL 18 高可用方案

1. **复制拓扑**：Node-A 与 Node-B 各自运行持久化 PostgreSQL 18，通过 **Patroni + Keepalived**（或主从流复制 + VIP）组建一主一从高可用集群，对外暴露统一数据库 VIP（`25432`）。
2. **关键参数继承与保护**：
   - 保留 `deploy/compose/storage.yml` 验证过的写优化基线：`shared_buffers=3GB`、`effective_cache_size=12GB`、`max_wal_size=4GB`、`wal_compression=lz4`、`commit_delay=5000`、`commit_siblings=5`、`jit=off`。
   - 高可用新增参数：`wal_level=replica`、`max_wal_senders=6`、`max_replication_slots=6`、`wal_keep_size=2GB`、`wal_log_hints=on`（开启 `wal_log_hints` 是使用 `pg_rewind` 快速修复旧主脑裂回切的前提）。
3. **防脑裂原则**：
   - 若仅有 2 台物理机且无第 3 台仲裁节点，**严禁配置全自动无仲裁双主切换**，应配置“心跳断开 + 上层网关连通性检测（Ping 校园网关）”或由人工确认后一键 `patroni failover`，防止网线瞬断导致双机同时成为 PG Primary 写花数据。

### 3.3 ClickHouse 高可用方案

1. **三节点仲裁 + 双副本存储（推荐生产态）**：
   - Node-A 与 Node-B 部署 ClickHouse Server（`28123` / `29000`），作为同一个分片的两个副本（`1 Shard × 2 Replicas`），核心大表（`normalized_events`、`ingest_diagnostics` 及滚动统计表）使用 `ReplicatedReplacingMergeTree` / `ReplicatedMergeTree` 引擎。
   - **ClickHouse Keeper 部署**：Keeper 必须为奇数节点。推荐在校园网轻量管理虚机部署第 3 个独立 Keeper 节点（仅需 1C/1G），与 Node-A、Node-B 组成 3 节点 Raft 仲裁集群，确保任一主机掉电时剩余副本仍可正常建表、写入和 DDL 复制。
2. **过渡期无仲裁备选（仅 2 台物理机阶段）**：
   - 若现场暂无法提供第 3 台虚机，不要在 2 节点强行部署双节点 Keeper；应采用「单主写 ClickHouse + 定时增量表同步 / 逻辑备份至备节点 + 7 天系统日志 TTL」方案，并纳入后续扩容清单。

### 3.4 可选 EventBus（Redpanda/Kafka）高可用边界

- 参考 `deploy/compose/eventbus.yml`：单节点 Redpanda 仅适用于单机缓冲验证；双机环境下，由于 Raft/KRaft 共识协议同样要求奇数 Broker（≥ 3），若后续开启 EventBus，需在独立的第 3 台服务器/虚机补充第 3 个节点构成 3-Broker 集群并开启 SASL/TLS。

---

## 4. A/B 蓝绿与灰度滚动升级方案（零业务中断）

### 4.1 核心前提：向前兼容（Expand-and-Contract）约束

Proxy Sentinel 的应用热升级脚本 `scripts/deploy/upgrade-application.sh` 明确强制校验 **`verify-applied-migrations.py`**：候选包内的全部 PostgreSQL、ClickHouse 迁移必须已经在目标数据库执行且校验值一致。因此，**带数据库变更的双机零中断升级**必须遵循以下三阶段兼容纪律：

1. **Expand（扩展准备，N-1 兼容）**：先在主库执行“只增不删”的前向迁移（新增列允许 NULL 或带默认值、新增表、新增索引），确保正在运行旧版本（`N-1`）的 Node-A 不受影响。
2. **Rolling Switch（A/B 蓝绿滚动切换）**：依次在备机（Slot B）与主机（Slot A）完成应用切换与灰度验证。
3. **Contract（收缩清理，跨窗口延后）**：待双机均稳定运行新版本（`N`）超过完整观察周期后，才允许在独立维护窗口清理废弃列或旧表，**严禁在同一升级窗口内删除旧版本仍在读写的字段**。

### 4.2 双机 A/B 无中断滚动升级标准操作步骤

假设当前 **Node-A 为 Active（持有业务 VIP）**，**Node-B 为 Standby（备机）**，目标发布包为唯一不可变归档 `proxy-sentinel-current.tar.gz`（版本 `VERSION=YYYY.MM.DD-<short-sha>`）。

```mermaid
sequenceDiagram
    participant Ops as 运维操作员
    participant VIP as 浮动 VIP / 网关
    participant NodeA as Node-A (Active/旧版)
    participant NodeB as Node-B (Standby/待升)
    participant DB as PG主从 + CH双副本

    Note over Ops,DB: 阶段 0: 预检 PG/CH 复制零积压、磁盘余量 ≥ 1GiB、上传单一发布包
    Ops->>DB: 1. 仅向前兼容 DDL 预处理 (若有迁移，确保 N-1 兼容)
    Ops->>NodeB: 2. 备机执行 upgrade-application.sh 升级至新版本 N
    NodeB-->>Ops: 3. 备机 127.0.0.1:18080/readyz == ready & /proc/pid/exe 校验通过
    Ops->>NodeB: 4. 本地 SSH 隧道灰度验收页面与核心接口 (零外部切流)
    Ops->>VIP: 5. 灰度/原子切流 VIP 至 Node-B，Node-A 停桥接与写入采集
    Note over VIP,NodeB: 6. 观察 Node-B 5~15 分钟：/readyz、18082/readyz、信号到达全绿
    Ops->>NodeA: 7. 原主机 Node-A 执行 upgrade-application.sh 升级至版本 N
    NodeA-->>Ops: 8. Node-A 就绪，双机恢复 N 版本对称热备状态
```

#### 步骤明细

1. **阶段 0：只读预检与包校验**
   - 在 Node-A 与 Node-B 均核对根盘剩余空间 ≥ `1 GiB` 及可用 inode ≥ `1024`（`df -h /opt/proxy-sentinel/releases`、`df -i`）。
   - 核对 PostgreSQL 主从复制延迟（`SELECT now() - pg_last_xact_replay_timestamp();` < 1s）及 ClickHouse 副本同步队列无错误。
   - 若候选包包含新数据库迁移，先在隔离测试库回放验证；184/联调环境按约定传 `--skip-backup` 跳过全库逻辑备份，生产环境执行 `proxy-sentinelctl backup` 或确认增量快照可用后，在 PG 主库与 CH 集群执行前向兼容迁移并核对 `schema_migrations`。
2. **阶段 1：备机（Slot B / Node-B）离线升级与本地验收**
   - 将 `proxy-sentinel-current.tar.gz`、`proxy-sentinel-current.tar.gz.sha256` 与 `scripts/deploy/` 工具放入 Node-B 暂存目录。
   - 执行应用升级：
     ```bash
     bash upgrade-application.sh \
       --version "$VERSION" \
       --archive proxy-sentinel-current.tar.gz \
       --checksum proxy-sentinel-current.tar.gz.sha256
     ```
     （若备机运行了分片采集且存在内存队列，追加 `--defer-discovery-restart`，最长等待 45 分钟自然排空切换。）
   - 核对 Node-B 上所有活动服务的 `/proc/<pid>/exe` 均指向 `/opt/proxy-sentinel/releases/$VERSION/bin/...` 且 inode 一致。
   - 通过本机环回（`curl -fsS http://127.0.0.1:18080/readyz`）及 SSH 隧道访问 Node-B UI，完成只读页面与新增接口冒烟测试。此时 **VIP 仍在 Node-A，线上业务零感知**。
3. **阶段 2：灰度切流与服务接管**
   - 若前面使用硬件/Nginx 七层负载均衡，先将 `10% → 50% → 100%` 只读 API 与 Web 会话切至 Node-B，观察 P95 响应时间及 5xx 计数为 0。
   - 若使用 Keepalived VIP：平稳调低 Node-A 优先级或触发受控切换，使 VIP 漂移至 Node-B（`notify_master` 拉起 Node-B 4K 桥接与采集，Node-A `notify_backup` 优雅排空当前批次后停写）。
   - 持续观察 Node-B 5–15 分钟：确认 `18080/readyz` 全必需组件 `ready`、`18082/readyz` 为 `healthy`、`/api/v1/shared-access/status` `source_progress` 正常推进、`proxy_sentinel_signal_stale == 0`。
4. **阶段 3：原主机（Slot A / Node-A）升级与热备恢复**
   - 确认 Node-B 承载线上全部流量无异常后，在已摘流的 Node-A 执行完全相同的 `upgrade-application.sh` 命令将其升级至 `$VERSION`。
   - 核对 Node-A 的 `/readyz` 与进程路径一致性，恢复为 Standby 热备节点（保留 Node-B 为主，或择低峰窗口按需切回 Node-A）。
5. **阶段 4：旧版本收敛与清理**
   - 确认双机稳定运行新版本并完成验收后，按单版本约定（或双机保留 1 个 `previous` 应急窗口）清理暂存归档与无引用的历史发布目录，确保本地与现场仅保留单一当前发布包 `proxy-sentinel-current.tar.gz`。

---

## 5. 回滚策略与应急故障处置

### 5.1 分级回滚策略（RTO < 60 秒）

| 异常发现时机 | 影响范围 | 标准回滚动作 |
| --- | --- | --- |
| **L1：备机升级后、切流前失败** | 线上零影响 | 保持 VIP 在 Node-A 不动；`upgrade-application.sh` 失败时会自动回退软链，若已切换则在 Node-B 执行 `proxy-sentinelctl rollback` 退回 `previous`。 |
| **L2：VIP 切至 Node-B 后发现异常** | 短暂局部异常 | **第一步（秒级止血）**：立即将 VIP 切回仍运行稳定旧版（`N-1`）的 Node-A（1–3 秒恢复全部业务）；**第二步**：在摘流后的 Node-B 执行 `proxy-sentinelctl rollback` 并排查根因。 |
| **L3：双机均已升级至新版后发现严重回归** | 整体版本回归 | 先对备机（如 Node-A）执行 `proxy-sentinelctl rollback` 并验证 `/readyz` 就绪 → 切 VIP 至已回退节点 → 再回退另一台节点。 |

> **回滚注意事项**：
> 1. `proxy-sentinelctl rollback` 只回切 `current` / `previous` 软链并重启应用进程，**绝不反向回滚数据库迁移**（依赖前向兼容原则保证 `N-1` 版本可继续读写）。
> 2. 若使用了 `--device-fingerprint-stream4-keys` 等不可逆格式新键写入，回退前须先关闭写入开关并排空队列，确保目标回退版本为兼容读者版本（详见 [应用版本更新](application-only-upgrade.md)）。
> 3. 回退操作严禁触发真实下线、通知或封禁，且不得清理未核验的原始事件与案件证据。

### 5.2 常见双机故障场景响应矩阵

| 故障场景 | 探测现象 | 自动/人工处置流程 | 恢复后核查点 |
| --- | --- | --- | --- |
| **主节点硬件掉电 / 宕机** | Keepalived VRRP 心跳超时；`/readyz` 不可达 | 1. VIP 自动漂移至 Node-B（≤ 3s）；<br>2. PG 升主（有仲裁自动 / 无仲裁人工确认后 promote）；<br>3. Node-B 拉起 `legacy-4k-identity-bridge` 与采集服务。 | 核查 `identity_pipeline_scopes` pending 积压清零；检查 4K 在线人数与产品目录一致性；旧节点修复上线后用 `pg_rewind` 重建为从库。 |
| **主节点单控制面进程崩溃** | systemd 自动重启或 `/readyz` 连续失败 | systemd 3 秒内自动拉起；连续 3 次探测失败则 Keepalived 降权切走 VIP 至 Node-B。 | 查看 `journalctl -u proxy-sentinel-control-plane` OOM/panic 日志；核对 `shared_observation_worker` 租约转移。 |
| **镜像口光衰或链路中断** | `proxy_sentinel_signal_stale == 1`；`/api/v1/system/status` 报 `degraded` | `/readyz` 保持 `ready` 不误切控制面；告警通知网络侧核查交换机 SPAN/分光器；若单机网卡硬件故障，切 VIP 及主采集至 Node-B。 | 恢复后确认 `ttl`/`dhcp`/`ssdp` 信号年龄回落至阈值内（默认 10m–30m）。 |
| **PG 主从复制延迟增大** | `replay_lag > 5s`；磁盘 I/O 飙升 | 检查备机硬盘 I/O 与 autovacuum 负载；临时禁止将备机用于复杂导出/报表大查询，优先保障 WAL 应用速度。 | `replay_lag` 回归 1s 内；核对 `wal_keep_size` 未耗尽。 |
| **疑似网络隔离导致的双主脑裂** | 两节点均声称持有 VIP 或 PG 均为读写主 | **立即隔离后起节点网络/停写**；对比 PG `pg_current_wal_lsn()` 保留数据最新一侧为权威主库；另一侧以从库角色 `pg_rewind` 重接。 | 审计 `audit_logs` 与 `action_deliveries` 确认无重复动作记录。 |

---

## 6. 单机（184）向双机平滑演进路线图

184 测试联调环境可按以下四个可控阶段平滑演进至南昌大学双机生产架构，**每阶段均可独立验收与回退，无需重建历史库**：

```mermaid
flowchart LR
    P1["Phase 1: 单机标准化加固<br/>(当前 184 已完成)"] --> P2["Phase 2: 存储高可用解耦<br/>(PG 主从 + CH 双副本 + 仲裁)"]
    P2 --> P3["Phase 3: 双机热备与 VIP 切换<br/>(口径 A 主备采集 + A/B 升级演练)"]
    P3 --> P4["Phase 4: 容量按需双活扩展<br/>(口径 B 网段分片双活采集)"]
```

- **Phase 1（已完成基线）**：完成 `enable-shared-observation` 一键接入、BPF 路由器协议降载、单机械盘 PG 组提交调优与不可变包 `upgrade-application.sh` 规范化。
- **Phase 2（存储主从化，零业务停机）**：上架 Node-B 与轻量仲裁虚机；以 184 现有 PG 为初始 Primary 做 `pg_basebackup` 建立 Node-B Standby；在 ClickHouse 侧增量新建 `Replicated*` 副本表并切换写入路由（保留旧表只读核对）。
- **Phase 3（双机热备成型）**：在 Node-A 与 Node-B 部署 Keepalived VIP 与分布式后台锁；接入镜像流量至 Node-B 网卡；完成“断网拔线切换 + A/B 滚动升级 + 回滚”全流程演练。
- **Phase 4（高吞吐双活扩展，按需启用）**：当校园网流量持续超过单机采集上限时，通过硬件分流器按网段/VLAN 拆分流量，配置各自独立 `sensor_id` 进入双活采集形态。

---

## 7. 现场实施与升级操作预检清单

每次在南昌大学双机环境执行切换、演练或 A/B 滚动升级前，实施人员须逐项核对以下清单（全部通过方可继续）：

### 7.1 架构与安全基线预检

- [ ] **观察态与处置红线**：确认本次任务是否仍处于观察运行期；若处于观察期，确认所有策略与北向连接器均保持 `shadow` / “仅记录、未执行”，全局紧急停止与真实动作门禁状态符合预期。
- [ ] **凭据一致性**：确认 Node-A 与 Node-B 的 `/opt/proxy-sentinel/config/runtime.env` 与 `srun4k-secrets.env`（权限 `0600`）中 `PROXY_SENTINEL_ACTION_MASTER_KEY`、`PROXY_SENTINEL_IDENTITY_INGEST_KEY`、数据库密码、TLS 证书与 `--auth-cookie-secure=true` 完全一致。
- [ ] **License 授权状态**：确认 Node-A 与 Node-B 均具备有效离线/在线深澜 License 授权且未触发时钟回拨锁定（两节点 NTP 时间偏差 < 100ms）。
- [ ] **唯一发布包校验**：确认仅使用单一构建包 `proxy-sentinel-current.tar.gz`，包外与包内 `SHA256SUMS` 校验通过，版本格式为 `YYYY.MM.DD-<short-sha>`。

### 7.2 存储与系统容量预检

- [ ] **磁盘与 inode 余量**：两节点 `/opt/proxy-sentinel/releases` 与数据盘可用空间均 ≥ `1 GiB`（建议生产余量 ≥ 20%），可用 inode ≥ `1024`。
- [ ] **PostgreSQL 主从健康**：主从流复制处于 `streaming` 状态，延迟 < 1 秒；候选包新增迁移已校验且全部为只增向前兼容（`verify-applied-migrations.py` 预检通过）。
- [ ] **ClickHouse 副本健康**：所有 `Replicated*` 表 `is_readonly == 0`、`queue_size == 0`、`absolute_delay < 5s`，3 节点 Keeper 状态健康。
- [ ] **备份/回滚基线**：生产环境已完成切换前 `proxy-sentinelctl backup`（184 测试联调按约定传 `--skip-backup`）；确认两节点 `previous` 目录完整或已留存上一可用包副本。

### 7.3 旁路采集与切换验收检查

- [ ] **镜像口链路状态**：`ip link show` 与 `ethtool` 确认两节点镜像网卡均为 `Link detected: yes` 且处于混杂模式（promiscuous）。
- [ ] **防重复写入确认**：若采用口径 A（主备采集），确认切换前 Standby 节点未启动同 `sensor_id` 写入进程；若采用口径 B，确认两节点 `sensor_id` 与 `capture-scope.json` 无网段重叠。
- [ ] **升级后实证核对**：
  - [ ] 控制面 `http://<VIP>:18080/readyz` 返回 `200 ready`，所有必需组件 `ready`；
  - [ ] 桥接服务 `http://<Active-IP>:18082/readyz` 返回 `healthy`；
  - [ ] `ps` 与 `/proc/<pid>/exe` 确认活动进程全部指向同一目标版本目录 `/opt/proxy-sentinel/releases/$VERSION/bin/...`；
  - [ ] Playwright/人工登录 VIP 验证 `/overview`、`/shared-access`、`/policies`、`/reports` 零 5xx、零报错。
