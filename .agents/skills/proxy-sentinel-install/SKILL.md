---
name: proxy-sentinel-install
description: 在任意受支持的 Linux x86_64 服务器上一次性完成 Proxy Sentinel（防代理/共享上网检测系统）的全新安装、离线安装或就地升级验收。当用户要求“安装 Proxy Sentinel”“用 skill 一键部署到某台服务器”“离线安装/初始化新节点”时激活。
---

# Proxy Sentinel 一键安装与验收 Skill

本 Skill 将 Proxy Sentinel 的跨发行版安装、离线交付、HTTPS 入口、4K 认证连通性预检与健康验收收敛为可重复执行的标准流程，确保 AI 能在一次会话内完成从“裸机探针”到“可登录、可同步、已验收”的完整交付。

## 适用边界与安全铁律

1. **先探针、后确认、再写入**：必须先运行只读探针采集目标机硬件/OS/端口/已有安装状态，再一次性向用户确认最小必填项，绝不盲目覆盖已有运行环境。
2. **默认观察模式**：除非用户明确书面授权切换，新装节点一律保持 `--read-only=true`（观察期仅记录、不真实下发封禁/下线/通知）。
3. **禁止硬编码或泄露密钥**：管理员初始口令、数据库密码、4K 凭据、镜像仓密码一律随机生成或由用户现场提供，严禁写入 Git 提交、对话总结或明文日志。
4. **单版本与可回退**：升级已有节点时使用 `upgrade-application.sh`，验收通过后清理旧发布目录、旧包与暂存目录，仅保留当前单版本与标准包 `proxy-sentinel-current.tar.gz`。

---

## 标准 5 阶段执行流程

### 阶段 1：只读环境探针（1 条命令收集全部决策信息）

对目标机（本机或通过 `ssh root@<target-host>`）执行本 Skill 附带的只读探针脚本 `scripts/preflight-probe.sh`：

```bash
ssh root@<target-host> 'bash -s' < .agents/skills/proxy-sentinel-install/scripts/preflight-probe.sh
```

探针将自动返回：
- **系统与架构**：`ID`、`VERSION_ID`、`arch`（支持 openEuler / Ubuntu / Debian / Rocky / Alma / CentOS / Kylin / Anolis / UOS 等 Linux x86_64）。
- **内存与推荐档位**：`<16 GiB → small`、`16~27 GiB → medium`、`>=28 GiB → large`（对应 `--size auto|small|medium|large`）。
- **磁盘余量**：根盘与 `/opt` 剩余空间（建议至少保留 50 GiB 以上；离线包 + 镜像需额外预留 10 GiB）。
- **容器运行时**：`docker` 与 `docker compose` 版本及运行态。
- **端口占用**：`80`、`443`、`18080`、`25432`、`28123`、`29000` 占用情况。
- **网络接口与时钟**：物理网卡列表（供镜像口选择）与 `timedatectl` NTP 同步状态。
- **已有安装态**：`/opt/proxy-sentinel/current` 指向版本、活动 systemd 服务与数据库容器状态。

### 阶段 2：一次性向用户确认最小必填参数

根据探针结果，仅针对未确定的项一次性向用户确认（已有默认值直接给推荐选项）：

| 参数 | 默认/推荐值 | 说明 |
| --- | --- | --- |
| 安装模式 | 在线（`install-linux.sh`） / 离线（`install-airgap-openeuler.sh`） / 已有节点应用升级（`upgrade-application.sh`） | 已有完整安装且无迁移变更直接走应用升级 |
| 资源档位 `--size` | `auto`（按探针内存推荐） | 自动设置 PG/CH CPU、内存与 `shared_buffers`，并持久化至 `runtime.env` |
| 控制面访问端口 | `80`（独立演示/现场节点）或 `18080`（前有反代） | 写入 `PROXY_SENTINEL_CONTROL_ADDR` 与 `PROXY_SENTINEL_HEALTH_URL` |
| 是否部署 443 HTTPS 入口 | 推荐开启（自签或校方证书） | 内网 HTTP 已放开 4K 凭据编辑，但公网/正式环境仍建议开启 443 HTTPS 入口 |
| 镜像流量网卡 | 按探针网卡选择或 `none`（仅控制面/4K 同步） | 启用镜像采集时，安装器默认启用轻量过滤 Zeek（DHCP 主力终端识别，宿主机已装 Zeek 时自动开启）、`device-signal`、`handshake-signal` 并生效抓包 `sysctl`（`128 MiB`） |
| 完整离线设备指纹库（可选） | `PROXY_SENTINEL_DEVICE_FINGERPRINT_BUNDLE` 或 `--fingerprint-bundle` | 未提供时仅装极简引导库；若需完整终端类型/厂商/型号识别覆盖率，安装时传入完整离线 OUI/Fingerbank 指纹包 |
| 深澜 4K 拓扑（可选） | 接口机 IP（如 `.3`）+ 授权库/Redis IP（如 `.4`） | 探针可同步测试 `8001`/`3506`/`16380~16384` TCP 连通性 |

### 阶段 3：执行安装或升级

#### 场景 A：全新跨发行版安装（在线 / 自建内网镜像源）

1. 若本地需要从当前仓库构建发布包，必须在干净隔离的临时 `git worktree` 中构建，避免夹带未提交实验文件：
   ```bash
   SHA=$(git rev-parse --short=8 HEAD)
   VER="$(date +%Y.%m.%d)-${SHA}"
   ./scripts/deploy/build-release.sh --version "$VER" --output dist/proxy-sentinel-current.tar.gz
   ```
2. 将 `proxy-sentinel-current.tar.gz` 与 `.sha256` 上传至目标机 `/tmp/ps-install/`，解压后执行跨发行版统一入口：
   ```bash
   cd /tmp/ps-install
   sha256sum -c proxy-sentinel-current.tar.gz.sha256
   tar -xzf proxy-sentinel-current.tar.gz scripts/install-linux.sh scripts/install-openeuler.sh scripts/platform-lib.sh
   ./scripts/install-linux.sh \
     --version "$VER" \
     --archive /tmp/ps-install/proxy-sentinel-current.tar.gz \
     --checksum /tmp/ps-install/proxy-sentinel-current.tar.gz.sha256 \
     --env-file /tmp/ps-install/runtime.env \
     --size auto \
     --skip-backup
   ```
   - 镜像源要求使用 `@sha256:<64hex>` 固定（支持 `repo@sha256:...` 与 `repo:tag@sha256:...`，禁止 `:latest`）。
   - `install-openeuler.sh` 开启镜像采集时默认联动开启：① 轻量过滤 Zeek（`PROXY_SENTINEL_ZEEK_CAPTURE_MODE=dhcp`，宿主机存在 `zeek` 时自动启用并仅抓 UDP 67/68 DHCP 供手机/平板/电脑/OS 主力识别，附 24 小时轮转清理）；② `device-signal` 与原生 `handshake-signal`（`--handshake-only` 接入 `ingest --handshake-signals`）；③ 生效 `/etc/sysctl.d/90-proxy-sentinel-capture-rmem.conf`（`128 MiB` 接收缓冲）；④ 自动生成规范 `capture-scope.json`（`capture-scope/v1`），且当存在 `/opt/proxy-sentinel/config/identity-sources.json` 时自动生成 `shared-access-sources.json` 并默认开启实时共享认证出口归因与路由器强确认链路（`PROXY_SENTINEL_SHARED_OBSERVATION_ENABLED=true`，A 链路）。
   - 若先装系统后接入深澜 4K 认证源，配好 `identity-sources.json` 与 4K 桥接后执行一条命令即可启用完整 A 链路：`proxy-sentinelctl enable-shared-observation`。
   - 传入 `PROXY_SENTINEL_DEVICE_FINGERPRINT_BUNDLE=/path/to/full-fingerprints.tar.gz` 可在安装时直接校验并激活完整离线设备指纹库（该临时路径不会残留至持久化 `runtime.env`）。

#### 场景 B：完全离线一键安装（Airgap Bundle）

上传离线集成包目录或 tarball 至目标机后直接执行：

```bash
./install-airgap-openeuler.sh \
  --interface <mirror-nic> \
  --size auto \
  --control-addr 0.0.0.0:80 \
  --sensor-id <sensor-id> \
  --fingerprint-bundle /path/to/device-fingerprints-full.tar.gz
```

脚本会自动加载并校验离线 PG/CH 镜像、安装轻量过滤 Zeek 8.x（默认 `anti-proxy-hdd` 档位亦自带并启用 DHCP 过滤模式，仅跳过重型 Suricata）、安装 Proxy Sentinel、开启 `device-signal` 与 `handshake-signal`、生效抓包 `sysctl` 缓冲与完整指纹库（若包内附带 `device-fingerprints-full.tar.gz` 会自动识别）、执行全部数据库迁移、收敛 ClickHouse 7 天托管日志 TTL（自动携带 `--readyz http://127.0.0.1:${control_port}/readyz`）、配置防火墙并运行 `proxy-sentinelctl doctor`。

#### 场景 C：已有节点应用升级（零迁移或前向兼容升级）

```bash
/opt/proxy-sentinel/current/scripts/upgrade-application.sh \
  --version "$VER" \
  --archive /tmp/ps-upgrade/proxy-sentinel-current.tar.gz \
  --checksum /tmp/ps-upgrade/proxy-sentinel-current.tar.gz.sha256
```

> `upgrade-application.sh` 已自动从 `/opt/proxy-sentinel/config/runtime.env` 读取 `PROXY_SENTINEL_HEALTH_URL` / `PROXY_SENTINEL_CONTROL_ADDR` 进行就绪探测，非 18080 端口节点无需再手动覆盖环境变量。

### 阶段 4：验收清单（全部绿灯才算安装到位）

1. **服务与进程路径**：核对 `/opt/proxy-sentinel/current` 指向目标版本，且所有活动服务进程可执行路径均指向新版本目录。
2. **健康检查**：
   - `curl -fsS http://127.0.0.1:<port>/readyz` 返回 HTTP 200；
   - 若部署了 443 HTTPS 入口，`curl -kfsS https://127.0.0.1:443/readyz` 返回 HTTP 200；
   - 若启用了 4K 认证桥接，`curl -fsS http://127.0.0.1:18082/readyz` 返回 HTTP 200。
3. **只读保护核对**：确认 `proxy-sentinel-control-plane.service` 命令行保留 `--read-only=true`。
4. **数据库与迁移**：运行 `proxy-sentinelctl doctor` 确认 PostgreSQL / ClickHouse 均健康且迁移完整。
5. **单版本清理**：将当前安装包归位至 `/opt/proxy-sentinel/releases/proxy-sentinel-current.tar.gz`（含 `.sha256`），清理暂存目录 `/tmp/ps-*` 与无活动引用的旧发布目录。

### 阶段 5：常见现场异常速查

| 现象 | 原因与处理 |
| --- | --- |
| 终端设备类型与厂商分布为空、或手机/平板/操作系统识别率极低 | 依次核查四项：① `proxy-sentinel-zeek.service`（或集群）已启用 DHCP 过滤模式且 `ingest` 挂载 `--zeek-dhcp`（手机/平板/电脑/OS 主力识别来源）；② `proxy-sentinel-handshake-signal.service` 已启用且 `ingest` 挂载 `--handshake-signals`；③ `/opt/proxy-sentinel/data/device-fingerprints/current` 已导入完整离线 OUI/Fingerbank 指纹库（非极简 `bootstrap`）；④ `/proc/sys/net/core/rmem_max` 已升至 `134217728` 消除抓包内核丢包 |
| 4K 北向 API 报 1024-bit RSA 弱密钥或证书域名不匹配 | 未配置固定 PEM 时系统默认兼容自签证书；遇到旧版 4K 8001 使用 1024 位 RSA 证书时，在 `runtime.env` 补充 `GODEBUG='rsa1024min=0,tlsrsakex=1'` 并重启控制面 |
| 4K 认证桥快照上传报 `invalid observation time` (HTTP 400) | 离线/内网宿主机无法访问公网 NTP 导致时钟落后或超前 4K 服务器 >1 秒；与校方内网 NTP 或 4K Redis `TIME` 对齐宿主机时钟并执行 `hwclock --systohc` 后重启认证桥 |
| `proxy-sentinelctl upgrade` 报不支持发行版 | 确保 `/usr/local/lib/proxy-sentinel/platform-lib.sh` 与 `install-openeuler.sh` 同目录存在（新版安装器已自动同步安装） |
| 离线节点 CH 磁盘增长快 | 核对 `/opt/proxy-sentinel/data/db/clickhouse/config.d/production-system-logs.xml` 已挂载且 7 天 `query_log` TTL 已生效 |
