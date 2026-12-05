# Proxy Sentinel 官网 + 在线演示与标注门户

本目录提供一套**零侵入主业务代码**的单体 Go 轻量服务，将以下三部分统一整合：

- **官网首页（`/`）**：公开可读，托管仓库 `website/`，顶部导航新增「在线体验与标注」与「优化进度」入口。
- **在线体验与标注（`/demo/`）**：托管演示版前端（`frontend/dist-demo`），自动注入悬浮标注层，所有 `/api/v1/*` 请求从一次性脱敏快照 `snapshot.json` 回放并拦截一切写操作。
- **优化进度看板（`/progress`）**：实时统计全站标注数、待处理/处理中/已解决状态与完成率，支持管理员更新整改状态、填写处理说明、点击条目直达演示页对应图钉，以及一键导出 Markdown / JSON 清单。

## 1. 一次性抓取 184 脱敏快照（仅脱敏账号与姓名）

```bash
# 1) 在另一个终端通过 SSH 将 184 控制面只读转发到本机 18080
ssh -NL 18080:127.0.0.1:18080 root@222.204.3.184

# 2) 运行一次性抓取与一致性脱敏脚本（交互输入 184 登录账号与密码）
python3 tools/review-portal/scripts/capture_184_snapshot.py \
  --base-url http://127.0.0.1:18080 \
  --output tools/review-portal/data/snapshot.json
```

## 2. 构建演示版前端（不影响默认 184 生产构建）

```bash
cd frontend
VITE_BASE_PATH=/demo/ pnpm build --outDir dist-demo
```

## 3. 本地启动并验收

```bash
go run ./tools/review-portal/cmd/review-portal \
  --listen :18880 \
  --website-dir website \
  --demo-dir frontend/dist-demo \
  --snapshot tools/review-portal/data/snapshot.json \
  --data-file tools/review-portal/data/annotations.json \
  --auth-mode dev \
  --admins yuantong
```

启动后访问：
- 官网：`http://127.0.0.1:18880/`
- 在线体验与标注：`http://127.0.0.1:18880/demo/`
- 优化进度看板：`http://127.0.0.1:18880/progress`

## 4. 后续公网部署与钉钉标准 CAS 切换

构建 Linux amd64 单二进制后，与 `website/`、`frontend/dist-demo/`、`snapshot.json` 一同上传至目标公网服务器，启动时传入：

```bash
./review-portal \
  --listen :18880 \
  --auth-mode cas \
  --cas-base-url https://cas.srun.com:6780 \
  --admins yuantong
```
