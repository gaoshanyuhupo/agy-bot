# agy-bot

**简体中文** | [English](./README.en.md) · [MIT License](./LICENSE) · [Python 3.11+](./pyproject.toml) · [Non-Root Multi-Stage Docker](./Dockerfile)

基于官方 **Google Antigravity CLI (`agy`)** 与原生 **`PiDriver`** 双引擎构建的开源 AI 协作工作台与多渠道智能体套件——直连本地官方 `agy` / `pi` 会话，统一接入 **9 大 IM 渠道**、**独立 `browser-hub` MCP 浏览器接管**与 **Hermes / Muse / 远程 MCP 联邦枢纽**，让你在 **Telegram、多 IM 渠道、桌面 WebUI 与移动 WebUI** 无缝指挥自己的 AI 工程团队。

- **项目展示页**：[aibigbigworld.com/agy-bot](https://aibigbigworld.com/agy-bot/)
- **在线交互 Demo**：[aibigbigworld.com/agy-bot/demo](https://aibigbigworld.com/agy-bot/demo/)（免部署直开体验 AGY Studio 桌面/移动工作台）
- **零猜测部署指南**：[docs/AI-INSTALL.md](./docs/AI-INSTALL.md)（可直接交由 AI 助手按步骤完成安装、体检与容器拉起）

---

## 真实 Demo 界面

> **[▶ 立即体验在线 Live Demo · 无需安装](https://aibigbigworld.com/agy-bot/demo/)** — 全部为合成数据与本地模拟交互；不会连接真实后端、调用麦克风或外部语音识别。真实 Bot、凭据托管、续流和浏览器接管需要部署并配置后端。

| 桌面暗色 / Canvas 标注 | 桌面亮色 / 双模 STT |
| :--- | :--- |
| ![Dark workbench](docs/images/demo-workbench-dark.webp) | ![Light workbench](docs/images/demo-workbench-light.webp) |
| ![Canvas annotation](docs/images/demo-annotator.webp) | ![STT settings](docs/images/demo-stt-settings.webp) |

![Mobile workbench](docs/images/demo-mobile.webp)

### 三级上手路径

| 级别 | 操作与能力 |
| :--- | :--- |
| **L1 · 0 秒在线体验** | [Live Demo](https://aibigbigworld.com/agy-bot/demo/) · 免注册、免密钥、纯模拟 |
| **L2 · 3 分钟 Docker Compose** | `docker compose -f docker-compose.example.yml up -d` · [Docker](docs/AI-INSTALL.md) |
| **L3 · 本机完整部署** | `agy-bot setup` → `agy-bot doctor` · [AI-INSTALL](docs/AI-INSTALL.md) · 多 Bot / 9 渠道 / 联邦协作 / Live Browser；生产使用前配置账号与密钥 |

### 最新交互能力

- **Wave 1** — 有界 `seq` 事件重放与 `epoch` 校验，移动端切后台/切网后自动续流；在保留窗口与有效会话范围内恢复，过期时安全重新同步。
- **Wave 2** — 纯前端 Canvas 截图标注后直发；双模 STT 支持浏览器原生识别与 OpenBao 托管密钥的 OpenAI 兼容后端。只填入草稿，不自动发送；浏览器原生识别可能使用厂商云服务。

![Architecture](docs/images/architecture.svg)

---

## 核心能力一览

| 核心模块 | 解决什么痛点 |
| :--- | :--- |
| **1. 双引擎驱动（`agy` CLI + Native `PiDriver`）与多方言网关** | 同时支持 `AGY_AGENT_DRIVER=agy` 与原生 `pi`（`~/.pi/agent/models.json` 目录）；两级按 Provider 分组的 `/model` 与 `/team` 切换；内置本地回环 `gateway_adapter` 兼容 OpenAI Chat / Responses / Anthropic Messages API 并严密脱敏密钥 |
| **2. Telegram 多 Bot 协作 + 9 渠道多 IM 接入** | 覆盖 Telegram、Discord、Slack、飞书/Lark、钉钉、企业微信、个人微信、Email 与通用 HMAC Webhook（**9 渠道中 8 个支持零公网 IP 主动出站**）；群组 Coordinator + Dev + 只读 QA 闭环协作 |
| **3. 图片与 `.md` 交付文档自动安全推送** | `AGY_TG_AUTO_SEND_MD` 自动以 `sendDocument` 推送本轮新生成 Markdown 交付文档，内置图文分流、系统文档黑名单、跨 Bot 抢占锁、`dir_fd` `O_NOFOLLOW` + `BytesIO` 防 TOCTOU 与发送前 Fail-Closed 凭据扫描 |
| **4. 解耦 `browser-hub` CLI / MCP 与多指纹浏览器接管** | 零第三方依赖 `browser-hub` CLI / `browser-hub-mcp`（支持 `live-browser attach-cdp` 挂载任意外部 Agent Harness）、Telegram Mini App 实时同屏与一键人工接管、1:1 账号指纹/出口隔离与 3 级 `BROWSER_HUB_GOOGLE_POLICY` |
| **5. 外部 Agent 与远程 MCP 联邦枢纽（`/hub/mcp`）** | 统一接入本机/远端 Hermes、Muse、HTTP/A2A、内网 NAT Pull Worker 与 **Streamable HTTP `/hub/mcp`** 远程 MCP 客户端，与本地多 Bot 同权协同并统一收敛至 `/bots` 与 `/workspace` |
| **6. 模拟桌面工作台（AGY Studio）+ 记忆与 OpenBao 托管** | 7 项主导航（`/workspace`、`/attention`、`/schedules`、`/bots`、`/models`、`/openbao`、`/overview`）+ 独立 `/browser`，桌面/移动与 Telegram 三端实时同步；内置跨会话防遗忘记忆栈与 OpenBao 密钥托管 |
| **7. 3 分钟非 Root 多阶段 Docker 全栈 & `agy-bot setup`/`doctor`** | `node:22-slim` + `python:3.12-slim` 非 root 构建、全量 `127.0.0.1:` 回环端口、`docker-compose.example.yml` 默认栈 + 4 个可选 Profile，以及原子 `0600` 无软链 `setup` 与 Driver 感知 `doctor` |

---

## 核心特性详解

### 1. 双引擎驱动（`agy` CLI + Native `PiDriver`）与多方言本地网关

除原生直连官方 **Google Antigravity CLI (`agy`)** 外，`agy-bot` 现已提供原生 **`PiDriver`（`AGY_AGENT_DRIVER=pi`）** 与多方言本地回环代理 **`bridge/gateway_adapter.py`**，支持按角色、任务与成本自由组合官方及第三方模型：

- **双引擎无缝切换**：原生读取 `~/.pi/agent/models.json` 模型目录（零明文 API Key，支持环境变量或密钥库引用），与 `agy` 会话共存于同一多 Bot 团队。
- **两级按 Provider 分组切换**：Telegram 内 `/model` 与 `/team` 面板提供按 Provider 分组的二级内联按钮导航，一键切换不同 Bot 的默认模型、Thinking Effort 与模型自动故障转移链（`AGY_TG_FALLBACK_MODELS`）。
- **多方言本地 `gateway_adapter`**：内置进程内与独立模式回环代理（`127.0.0.1:0` 每路由独立 Token），完整适配 **OpenAI Chat Completions**、**OpenAI Responses API** 与 **Anthropic Messages API**（兼容主流中转及本地 Ollama / vLLM），具备 HTTP 400 自适应降级、SSE `tool_calls` 修复与全链路密钥脱敏。

![外部模型接入、OpenBao 托管与三端互通全景](./docs/images/showcase-models-openbao.svg)

---

### 2. Telegram 多 Bot 团队协作 & 9 渠道多 IM 统一接入

告别单兵模式与单一聊天工具限制。`agy-bot` 既支持在 Telegram 群组/话题中以 `@example_bot`（Coordinator）、`@bot_one`（Dev）、`@bot_two`（只读 QA）组建闭环协作团队，也通过 **`bridge/channel_adapter.py`、`bridge/channel_runners.py`、`bridge/channel_manager.py`、`bridge/channel_gateway.py`** 统一接入 **9 大 IM 渠道**：

| # | 渠道 | 传输模式 | 零公网 IP 主动出站 |
| :--- | :--- | :--- | :---: |
| 1 | **Telegram** | Bot API 长轮询 / Webhook 适配 | ✅ |
| 2 | **Discord** | Discord Gateway WebSocket v10 | ✅ |
| 3 | **Slack** | Slack Socket Mode WebSocket | ✅ |
| 4 | **Feishu / Lark（飞书）** | 原生 WebSocket（`lark-oapi`）+ 零依赖 Webhook 降级 | ✅ |
| 5 | **DingTalk（钉钉）** | DingTalk Stream WebSocket + 严格 `sessionWebhook` SSRF 校验 | ✅ |
| 6 | **WeCom（企业微信）** | 企业微信 AI Bot WebSocket | ✅ |
| 7 | **Weixin（个人微信）** | `ilinkai` 纯 `requests` 长轮询 + 扫码登录 + `O_NOFOLLOW`/`0600` 令牌持久化 | ✅ |
| 8 | **Email（邮件）** | 标准库 `IMAP4_SSL` + `SMTP_SSL`/`STARTTLS`（CRLF 头防注入与防回环） | ✅ |
| 9 | **Generic Webhook** | 通用 HMAC-SHA256 签名入站网关（`channel_gateway.py`） | 入站签名校验 |

- **9 渠道中 8 个零公网 IP 即连**：无需公网域名或暴露端口即可在家庭主机/内网服务器稳定收发消息。
- **跨渠道零信任护栏**：默认 Fail-Closed 的 `allow_from` / `allow_channels` RBAC、可选 DM Pairing（`PairingStore` ≥40-bit CSPRNG + 恒定时间比对 + 暴力破解冷却）、有界 LRU 去重、有界异步 Outbox 重试队列与强制 `<untrusted_channel_message>` 污点隔离。
- **真实自驱迭代**：本项目多轮核心开发、只读红队验收与双仓同步，均由这套多 Bot 协作体系自驱完成。

![Telegram 群组多 Bot 团队协作闭环](./docs/images/showcase-tg-team.svg)

---

### 3. 图片与 `.md` 交付文档自动安全推送

Agent 在工作区生成图片、图表或长篇 Markdown 调研/方案文档时，无需手动 `cat` 或切终端拷文件：

- **图文自动分流推送**：启用 `AGY_TG_AUTO_SEND_MD=1`（单轮上限由 `AGY_TG_AUTO_SEND_MD_MAX` 控制，默认 `3`、硬上限 `10`）后，图片继续走媒体发送，本轮新生成的 `.md` 交付文档自动通过 Telegram `sendDocument` 以附件直达聊天窗口。
- **防刷屏与多 Bot 边界保护**：内置系统文档黑名单（自动跳过 `README.md`、`AGENTS.md`、`CLAUDE.md` 等仓库说明文件），并结合工作区隔离与跨 Bot 原子抢占锁防止多 Bot 群聊重复或串群投递。
- **发送前纵深安全校验**：全程采用 `dir_fd` + `O_NOFOLLOW` 打开文件并一次性读入 `BytesIO` 消除 TOCTOU 竞争条件，发送前执行 Fail-Closed 凭据、私钥与二进制/UTF-16 异常内容扫描，命即拦截绝不外发。

---

### 4. 解耦 `browser-hub` CLI / MCP 与多指纹浏览器接管

围绕「账号风控隔离、人机验证人工接管、跨 Agent 框架复用浏览器」三大核心场景，`agy-bot` 将浏览器控制层彻底解耦为纯 Python 3.11+ 标准库组件：

- **独立 `browser-hub` CLI 与 `browser-hub-mcp`**：零第三方依赖的 stdio MCP Server 与 CLI，支持 `pi`、`dsh`、`Claude Code`、`Hermes`、`OpenCode`、`agy` 等任意外部 Agent Harness 直接接入；配合 `live-browser attach-cdp` 可将外部隔离 Chromium/CDP 会话无缝挂载至 Live Browser Hub。
- **双引擎 + 1:1 指纹与出口隔离**：同时支持 **Camoufox**（反指纹持久化/即焚环境）与 **独立外部 Chromium**，按账号维度锁定 1:1 独立持久化指纹与固定代理/直连出口，默认防静默漂移；核心主力 Profile 硬锁定不可覆盖。
- **3 级 `BROWSER_HUB_GOOGLE_POLICY` 策略**：公仓默认 **`dedicated_only`**（仅允许显式授权的专用持久化 Profile 访问 Google 域，普通与临时 Profile 默认 Fail-Closed），亦支持宿主机显式切换 `persistent_open` 或 `all_open`。
- **Telegram Mini App 实时同屏与一键接管**：在 Telegram 中发送 `/browser` 实时查看画面；遇登录确认、2FA 或验证码时一键暂停 AI 进入触控接管，通过远端剪贴板与中文输入辅助栏完成操作后**一键交还 AI**，AI 通过有界 `browser_wait_human` 闭环无损续跑。

> 详细文档：[docs/TELEGRAM_LIVE_BROWSER_GUIDE.md](./docs/TELEGRAM_LIVE_BROWSER_GUIDE.md) · [docs/browser-hub/MCP_CONFIGS.md](./docs/browser-hub/MCP_CONFIGS.md) · [docs/browser-hub/SKILL.md](./docs/browser-hub/SKILL.md)

![多指纹多出口 Camoufox 浏览器与 Telegram Mini App 人工接管](./docs/images/showcase-live-browser.svg)

---

### 5. 外部 Agent 联邦与远程 MCP Federation Hub（`/hub/mcp`）

当你的工程团队跨越单一框架或跨主机分布时，`agy-bot` 提供异构外部 Agent 双向联邦体系与 **Streamable HTTP `/hub/mcp`** 入站联邦接口：

- **远程 MCP Federation Hub（`POST /hub/mcp`）**：内置 Streamable HTTP MCP 服务端及回环 stdio 桥接（`bridge/federation_mcp_stdio.py`），按调用方动态生成 `tools/list`，让远程 MCP 客户端可直接接入本地多 Bot Coordinator Bus 参与协作派单与状态观测。
- **多形态异构 Agent 统一编排**：支持本机/远程 **Hermes**（多 Profile 并行）、远程 **Muse**、标准 **HTTP / A2A**、无需公网端口的内网 **NAT Pull Worker** 及 **MCP / REST** 节点；所有外部节点与本机 Bot 现已统一收敛至 **`Bot 团队（/bots）`** 进行同权编排与多团队管理，并在 **`工作台（/workspace）`** 顶栏一键切换 `✦ 联邦` 群聊室（与 Telegram 群双向实时镜像）与 `[联邦]` 节点对话及 Presence Heartbeat 监测，告别割裂的独立联邦页签。
- **外部联邦同权化安全提示（Option A）**：
  - 经 **`Bearer agy_fed_*`** 认证的外部联邦 Bot **等同宿主机同权 Bot 凭证**（已取消旧版独立的联邦防自我提权硬锁限制，使已认证外部节点可与本机 Bot 无缝同权协作）。
  - 系统仍严格保留并执行最小安全底线：`Federation Hub` 默认仅回环监听（`127.0.0.1:18799`），强制入站零缓存 Bearer 令牌校验与 **HMAC-SHA256** 防重放验签、节点停用/吊销即时失效、**AGY Studio 四层写门禁**（Cookie 会话 + CSRF + RBAC 鉴权 + 只读角色拦截）、凭据仅接受 OpenBao `secret_ref` / 零明文落盘、`0600` 脱敏审计日志及严格公开脱敏审计。
  - **操作建议**：请仅向完全受信任的自有节点签发 `agy_fed_*` 令牌，像宿主机高权限凭证一样妥善保管，并在 `/bots` 页面按需轮换或立即吊销不再使用的节点令牌。

![AGY Studio 统一工作台与 Hermes / Muse 外部 Agent 联邦协同](./docs/images/showcase-federation.svg)

---

### 6. 模拟桌面工作台（AGY Studio）、跨会话记忆与 OpenBao 密钥托管

- **AGY Studio 终态 7 项主导航 + 独立实时浏览器**：三栏桌面/移动 WebUI 与 Telegram 三端实时同步对话、团队动态、默认模型与工作区状态。主导航精简收敛为 **7 项**，并配独立浏览器入口：
  - **`工作台 /workspace`**：顶栏统一选择器无缝切换 **`✦ Team`**（默认主群双向镜像）、**`✦ 联邦`**（联邦群聊镜像）以及 **`[Team]`** 本机 Bot / **`[联邦]`** 外部同权节点，支持项目置顶/归档、多窗格分屏、`@` 文件引用、排队发送与 `⚡ 马上执行` 插队。
  - **`审批中心 /attention`**：三合一聚合待处理确认（Pending）、协作任务流（Jobs）与文件变更 Diff 审查（Files）。
  - **`定时任务 /schedules`**：多 Bot / 多渠道定时计划编排与执行回溯。
  - **`Bot 团队 /bots`**：融合本机 Bot 与外部同权联邦节点配置、多团队协作编排及 `agy_fed_*` 令牌轮换/吊销。
  - **`外部模型 /models`**：多方言本地网关与外部模型目录管理。
  - **`OpenBao /openbao`**：合并密钥库管理与凭证托管状态面板（整合原独立安全卡视图）。
  - **`总览 /overview`**：合并服务健康监控、账单成本统计与账号管理面板。
  - **独立 `实时浏览器 /browser`**：抽屉/全屏实时画面与一键人工接管入口；旧版路径（`/federation-workbench`、`/federation`、`/rooms`、`/jobs`、`/files`、`/costs`、`/security-card`）自动客户端兼容跳转。可直接体验 **[AGY Studio 在线 Demo](https://aibigbigworld.com/agy-bot/demo/)**。
- **跨会话防遗忘（记忆管理）**：上下文压缩后自动还原关键指令时间线、近期对话脉络与文件读取索引，结合跨会话检索与防投毒守卫（完整能力已就绪，持续在真实场景下打磨优化）。
- **自部署 OpenBao 统一密钥托管**：API Key、代理凭据与服务令牌集中托管按需内存注入，彻底告别把密钥明文贴进聊天上下文；未部署 OpenBao 时自动降级至本机 `0600` 私有凭据存储。详见 [docs/OPENBAO_SECRETOPS_GUIDE.md](./docs/OPENBAO_SECRETOPS_GUIDE.md)。

![AGY Studio 模拟桌面版反重力工作台](./docs/images/showcase-workbench.svg)

---

## 3 分钟快速开始

> 完整的单 Bot / 多 Bot / PiDriver / 9 渠道 / Docker 一键部署说明请参阅 **[docs/AI-INSTALL.md](./docs/AI-INSTALL.md)**。

### 方式 A：非 Root 多阶段 Docker Compose 全栈（推荐 3 分钟上手）

仓库内置两阶段非 Root [`Dockerfile`](./Dockerfile)（Stage 1 `node:22-slim` 构建 `webui/dist` → Stage 2 `python:3.12-slim` 白名单拷贝 + `USER agy` + 无密钥 `HEALTHCHECK`）与安全加固的 [`docker-compose.example.yml`](./docker-compose.example.yml)（全服务 `read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`，全部宿主机端口锁定 `127.0.0.1:` 回环）：

```bash
git clone https://github.com/gaoshanyuhupo/agy-bot.git
cd agy-bot

# 1. 准备 0600 权限的运行环境配置（填入 Bot Token 与允许的 Chat ID，绝不提交到 Git）
cp bridge/.env.example .env.coordinator && chmod 600 .env.coordinator

# 2. 启动默认全栈：agy-coordinator + agy-studio (http://127.0.0.1:18796)
docker compose -f docker-compose.example.yml up -d

# 3. 按需组合启用 4 个可选 Profile（team / pi / federation / channels）
docker compose -f docker-compose.example.yml \
  --profile team --profile pi --profile federation --profile channels \
  up -d
```

- **默认栈**：`agy-coordinator` + `agy-studio`（`http://127.0.0.1:18796`）
- **`--profile team`**：追加协作 `agy-worker`（共享 `agy-bot-bus`）
- **`--profile pi`**：追加原生 `PiDriver` 节点 `agy-pi-worker`（`AGY_AGENT_DRIVER=pi`）
- **`--profile federation`**：追加 `agy-federation-hub`（`http://127.0.0.1:18799`，含 `/hub/mcp`）
- **`--profile channels`**：追加统一 9 渠道 `agy-channels`（`bridge/channel_manager.py`；构建镜像时可附 `--build-arg INSTALL_CHANNELS_EXTRA=1` 安装 `aiohttp` 与 `lark-oapi`）

### 方式 B：本机 Python 环境 + `agy-bot setup` / `doctor`

```bash
git clone https://github.com/gaoshanyuhupo/agy-bot.git
cd agy-bot

python3 -m venv "$HOME/agy-tg-bridge/venv"
# 按需安装可选 extras：studio / channels / feishu
"$HOME/agy-tg-bridge/venv/bin/pip" install -e ".[studio,channels,feishu]"

# 原子初始化（dir_fd + O_NOFOLLOW 防软链 + 0600 .env，支持 --driver agy|pi 与 --check-only 预演）
"$HOME/agy-tg-bridge/venv/bin/agy-bot" setup \
  --target-dir "$HOME/agy-tg-bridge" \
  --driver agy \
  --google-policy dedicated_only

# 运行 Driver 感知环境体检（检查 agy/pi CLI、models.json、Studio、Browser Hub 策略与多渠道依赖）
"$HOME/agy-tg-bridge/venv/bin/agy-bot" doctor \
  --env-file "$HOME/agy-tg-bridge/.env" \
  --fix --json
```

<details>
<summary>展开查看：手工复制运行文件、AGY Studio WebUI、MCP 与 Systemd 模板</summary>

```bash
# 手工复制核心桥接文件与环境变量模板
mkdir -p "$HOME/agy-tg-bridge"
cp bridge/bridge.py bridge/scheduler.py bridge/bot_bus.py bridge/bot_bus_mcp.py "$HOME/agy-tg-bridge/"
cp bridge/.env.example "$HOME/agy-tg-bridge/.env"
chmod 600 "$HOME/agy-tg-bridge/.env"

# 构建前端并启动本地工作台（默认监听 127.0.0.1:18796）
(cd webui && npm ci && npm run build)
python3 -m studio.auth set-user --username admin --bot main --user-id 123456789 --role admin
python3 -m studio.server
```

- MCP 配置模板：[config/mcp_config.example.json](./config/mcp_config.example.json) · [docs/browser-hub/MCP_CONFIGS.md](./docs/browser-hub/MCP_CONFIGS.md)
- Systemd 托管模板：[systemd/examples/](./systemd/examples)（含 [`agy-tg-bridge.service.example`](./systemd/examples/agy-tg-bridge.service.example)、[`agy-studio.service.example`](./systemd/examples/agy-studio.service.example)、[`agy-federation-hub.service.example`](./systemd/examples/agy-federation-hub.service.example)）

</details>

### 提交前安全自检、Lint 与测试

```bash
# 严格公仓脱敏与 Git 历史防泄漏扫描
python3 scripts/security_audit.py --mode public-release --check-history

# Ruff 代码规范检查 & 完整单元测试套件
ruff check --no-cache .
python3 -m unittest discover -s tests -v
```

---

## 致谢与设计参考

`agy-bot` 的演进借鉴并致敬了以下优秀开源项目：

- **记忆管理与持续学习**：
  - [`thedotmack/claude-mem`](https://github.com/thedotmack/claude-mem) — 跨会话持久化记忆与三步检索思路
  - [`affaan-m/ECC`](https://github.com/affaan-m/ECC) — 原子级经验观察、置信度评分与技能演化架构
  - [`NousResearch/hermes-agent`](https://github.com/NousResearch/hermes-agent) & [`HKUDS/nanobot`](https://github.com/HKUDS/nanobot) — 提示词缓存友好边界、后台记忆整理与多 Agent 协作启发
- **多渠道桥接、人机协同与工程实践**：
  - [`banteg/takopi`](https://github.com/banteg/takopi) — CLI 初始化与体检体验、单实例防冲突与离线测试范式
  - [`overwirehq/claude-code-telegram`](https://github.com/overwirehq/claude-code-telegram) — 流式回复体验与开源安全治理参考
  - [`grinev/opencode-telegram-bot`](https://github.com/grinev/opencode-telegram-bot) — Telegram 长消息代码块分片与人机确认交互启发
  - [`openclaw/openclaw`](https://github.com/openclaw/openclaw) — 多模态媒体消息处理与长轮询自愈实践
  - [`chenhg5/cc-connect`](https://github.com/chenhg5/cc-connect) — 轻量上手文档组织、多渠道桥接与定时任务参考
  - [`emreturkmencom/antigravity-telegram-suite`](https://github.com/emreturkmencom/antigravity-telegram-suite) & [`pavel-molyanov/telegram-ai-agent`](https://github.com/pavel-molyanov/telegram-ai-agent) — 同领域 Antigravity / AI CLI Telegram 桥接先驱项目

---

## 社区与友情链接

- **[LINUX.DO](https://linux.do/)** —— 友情社区入口，欢迎前往交流 AI 工程实践、自动化工具与开源项目心得。

---

## 安全策略、贡献与协议

- 发现安全问题请查阅 [SECURITY.md](./SECURITY.md) 按规范私密反馈。
- 欢迎通过 Issue / PR 参与改进，提交前请阅读 [CONTRIBUTING.md](./CONTRIBUTING.md)。
- 本项目基于 [MIT License](./LICENSE) 开源。
