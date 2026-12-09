# agy-bot

[简体中文](./README.md) | **English** · [MIT License](./LICENSE) · [Python 3.11+](./pyproject.toml) · [Non-Root Multi-Stage Docker](./Dockerfile)

An open-source AI collaborative workbench and multi-channel agent suite built natively on a **dual-engine driver stack (`agy` CLI + Native `PiDriver`)**—connecting directly to local `agy` / `pi` sessions, unifying **9 IM channels**, a **decoupled `browser-hub` MCP browser takeover stack**, and an **external agent & remote MCP Federation Hub** so you can orchestrate your AI engineering team seamlessly across **Telegram, multi-IM platforms, Desktop WebUI, and Mobile WebUI**.

- **Showcase Site**: [aibigbigworld.com/agy-bot](https://aibigbigworld.com/agy-bot/)
- **Live Interactive Demo**: [aibigbigworld.com/agy-bot/demo](https://aibigbigworld.com/agy-bot/demo/) (explore AGY Studio Desktop & Mobile WebUI directly in your browser—no setup required)
- **Zero-Guesswork Setup Guide**: [docs/AI-INSTALL.md](./docs/AI-INSTALL.md) (ready to hand directly to your AI coding agent for deterministic installation, diagnostics, and Docker launch)

---

## Real Demo Screenshots

> **[▶ Open Live Demo · no installation](https://aibigbigworld.com/agy-bot/demo/)** — Synthetic data and locally simulated interactions only: no real backend, microphone, or external transcription. Real bots, secret custody, stream recovery and browser takeover require a configured deployment.

| Desktop dark / Canvas annotation | Desktop light / dual-mode STT |
| :--- | :--- |
| ![Dark workbench](docs/images/demo-workbench-dark.webp) | ![Light workbench](docs/images/demo-workbench-light.webp) |
| ![Canvas annotation](docs/images/demo-annotator.webp) | ![STT settings](docs/images/demo-stt-settings.webp) |

![Mobile workbench](docs/images/demo-mobile.webp)

### Three Levels to Get Started

| Level | Action and capabilities |
| :--- | :--- |
| **L1 · 0-second online preview** | [Live Demo](https://aibigbigworld.com/agy-bot/demo/) · No signup, keys or backend required |
| **L2 · 3-minute Docker Compose** | `docker compose -f docker-compose.example.yml up -d` · [Docker](docs/AI-INSTALL.md) |
| **L3 · Full local deployment** | `agy-bot setup` → `agy-bot doctor` · [AI-INSTALL](docs/AI-INSTALL.md) · Multi-bot / 9 channels / federation / Live Browser; configure accounts and secrets before production use |

### Latest Interaction Capabilities

- **Wave 1** — Bounded `seq` event replay with `epoch` validation automatically resumes streams after mobile backgrounding or network changes, within the retained window and valid session; expired state safely resynchronizes.
- **Wave 2** — Pure frontend Canvas screenshot annotation and direct send; dual-mode STT supports browser-native recognition and an OpenAI-compatible backend with OpenBao-managed secrets. Transcripts populate drafts, never auto-send; native recognition may use the browser vendor cloud.

![Architecture](docs/images/architecture.svg)

---

## Feature Highlights at a Glance

| Core Capability | Pain Point Solved |
| :--- | :--- |
| **1. Dual-Engine Drivers (`agy` CLI + Native `PiDriver`) & Multi-Dialect Gateway** | Runs both `AGY_AGENT_DRIVER=agy` and native `pi` (`~/.pi/agent/models.json` catalog); 2-level provider-grouped `/model` & `/team` switching; local loopback `gateway_adapter` supporting OpenAI Chat / Responses / Anthropic Messages APIs with strict key redaction |
| **2. Telegram Multi-Bot Team & 9-Channel Multi-IM Access** | Connects Telegram, Discord, Slack, Feishu/Lark, DingTalk, WeCom, Weixin, Email, and Generic HMAC Webhook (**8 of 9 channels work with zero public IP**); Coordinator + Dev + Read-Only QA closed-loop collaboration |
| **3. Auto-Delivery of Images & `.md` Deliverable Documents** | `AGY_TG_AUTO_SEND_MD` automatically sends newly created Markdown deliverables via `sendDocument` with image/doc split routing, system-doc denylist, cross-bot claim locks, `dir_fd` `O_NOFOLLOW` + `BytesIO` anti-TOCTOU, and pre-send fail-closed credential scanning |
| **4. Decoupled `browser-hub` CLI / MCP & Multi-Fingerprint Takeover** | Zero-dependency stdlib `browser-hub` CLI & `browser-hub-mcp` (plus `live-browser attach-cdp` for external agent harnesses), Telegram Mini App live mirroring & 1-click human takeover, 1:1 account fingerprint/egress isolation, and 3-tier `BROWSER_HUB_GOOGLE_POLICY` |
| **5. External Agent & Remote MCP Federation Hub (`/hub/mcp`)** | Unifies local/remote Hermes, Muse, HTTP/A2A, NAT Pull Workers, and **Streamable HTTP `/hub/mcp`** remote MCP clients as peer-equal collaborators inside `/bots` and `/workspace` |
| **6. Desktop-Style Workbench (AGY Studio), Memory & OpenBao Custody** | Consolidated 7-item main navigation (`/workspace`, `/attention`, `/schedules`, `/bots`, `/models`, `/openbao`, `/overview`) + standalone `/browser`, real-time Telegram sync, cross-session anti-forgetting memory, and OpenBao secret custody |
| **7. 3-Minute Non-Root Multi-Stage Docker Stack & `agy-bot setup`/`doctor`** | 2-stage `node:22-slim` + `python:3.12-slim` non-root build, loopback-locked `127.0.0.1:` ports, `docker-compose.example.yml` default stack + 4 optional profiles, atomic `0600` anti-symlink `setup`, and driver-aware `doctor` |

---

## Core Features in Detail

### 1. Dual-Engine Drivers (`agy` CLI + Native `PiDriver`) & Multi-Dialect Loopback Gateway

Alongside direct integration with the official **Google Antigravity CLI (`agy`)**, `agy-bot` ships a native **`PiDriver` (`AGY_AGENT_DRIVER=pi`)** and a multi-dialect local loopback proxy (**`bridge/gateway_adapter.py`**) so you can mix official and third-party models freely per role and task:

- **Native Dual-Engine Support**: Reads `~/.pi/agent/models.json` natively (zero plaintext keys—references env vars or vault commands) and runs `pi` workers side by side with `agy` bots on the same team bus.
- **2-Level Provider-Grouped `/model` & `/team` UI**: Inline Telegram menus group models by provider for fast per-bot switching of default models, thinking effort, and automatic model failover chains (`AGY_TG_FALLBACK_MODELS`).
- **Multi-Dialect Local `gateway_adapter`**: Runs embedded (`127.0.0.1:0` with isolated per-route tokens) or standalone, normalizing **OpenAI Chat Completions**, **OpenAI Responses API**, and **Anthropic Messages API** (compatible with major relays and local Ollama/vLLM) with adaptive HTTP 400 fallback, SSE `tool_calls` repair, and strict credential redaction.

![External Models, OpenBao Secret Custody & 3-Platform Sync](./docs/images/showcase-models-openbao.svg)

---

### 2. Telegram Multi-Bot Team Collaboration & 9-Channel Multi-IM Access

Move beyond single-bot workflows and single-messenger lock-in. `agy-bot` orchestrates multi-role Telegram group teams—such as `@example_bot` (Coordinator), `@bot_one` (Dev), and `@bot_two` (Read-Only QA)—and unifies **9 IM channels** through **`bridge/channel_adapter.py`**, **`bridge/channel_runners.py`**, **`bridge/channel_manager.py`**, and **`bridge/channel_gateway.py`**:

| # | Channel | Transport | Zero-Public-IP Outbound |
| :--- | :--- | :--- | :---: |
| 1 | **Telegram** | Bot API long-polling / Webhook adapter | ✅ |
| 2 | **Discord** | Discord Gateway WebSocket v10 | ✅ |
| 3 | **Slack** | Slack Socket Mode WebSocket | ✅ |
| 4 | **Feishu / Lark** | Native WebSocket (`lark-oapi`) + zero-dependency Webhook fallback | ✅ |
| 5 | **DingTalk** | DingTalk Stream WebSocket + strict `sessionWebhook` SSRF guard | ✅ |
| 6 | **WeCom** | WeCom AI Bot WebSocket | ✅ |
| 7 | **Weixin (Personal WeChat)** | `ilinkai` pure-`requests` long-polling + QR login + `O_NOFOLLOW`/`0600` token persistence | ✅ |
| 8 | **Email** | Stdlib `IMAP4_SSL` + `SMTP_SSL`/`STARTTLS` (CRLF header guard & anti-loop filtering) | ✅ |
| 9 | **Generic Webhook** | HMAC-SHA256 signed inbound gateway (`channel_gateway.py`) | Signed inbound |

- **8 of 9 Channels Require Zero Public IP**: Run reliably behind NAT on a home server or private LAN without exposing public ports.
- **Cross-Channel Zero-Trust Guardrails**: Fail-closed `allow_from` / `allow_channels` RBAC, optional DM Pairing (`PairingStore` with ≥40-bit CSPRNG entropy, constant-time verification, and brute-force cooldown), bounded LRU deduplication, bounded async Outbox retries, and mandatory `<untrusted_channel_message>` taint isolation.
- **Battle-Tested by Itself**: Recent development waves, independent read-only QA reviews, and dual-repo releases of this project were executed by this multi-bot team itself.

![Telegram Group Multi-Bot Team Collaboration](./docs/images/showcase-tg-team.svg)

---

### 3. Safe Auto-Delivery of Images & `.md` Deliverable Documents

When an agent produces charts, screenshots, or long Markdown design/audit reports in the workspace, deliverables arrive directly in chat without manual copy-paste:

- **Split Media & Document Delivery**: With `AGY_TG_AUTO_SEND_MD=1` (per-turn cap via `AGY_TG_AUTO_SEND_MD_MAX`, default `3`, hard cap `10`), images continue through Telegram media routes while newly generated `.md` deliverables are automatically sent as `sendDocument` attachments.
- **Noise Suppression & Multi-Bot Isolation**: Built-in system-doc denylist skips repository boilerplate (`README.md`, `AGENTS.md`, `CLAUDE.md`, etc.), while scoped workspace tracking and atomic cross-bot claim locks prevent duplicate or cross-chat delivery.
- **Defense-in-Depth Pre-Send Guard**: Files are opened via `dir_fd` + `O_NOFOLLOW` and buffered into `BytesIO` to eliminate TOCTOU races, then scanned fail-closed for leaked credentials, private keys, and binary/UTF-16 anomalies before transmission.

---

### 4. Decoupled `browser-hub` CLI / MCP & Multi-Fingerprint Browser Takeover

Designed around **account fingerprint isolation, human-in-the-loop verification takeover, and cross-harness reusability**, the browser automation layer is decoupled into pure Python 3.11+ standard-library tooling:

- **Standalone `browser-hub` CLI & `browser-hub-mcp`**: Zero-dependency stdio MCP server and CLI usable from any external agent harness (`pi`, `dsh`, `Claude Code`, `Hermes`, `OpenCode`, `agy`), paired with `live-browser attach-cdp` to attach external isolated Chromium/CDP sessions into the Live Browser Hub.
- **Dual-Engine + 1:1 Fingerprint & Egress Isolation**: Supports both **Camoufox** (anti-fingerprinting persistent/ephemeral sessions) and **isolated external Chromium**, binding accounts 1:1 to dedicated persistent fingerprints and fixed proxy/direct egress with anti-drift guards and immutable primary pinned profiles.
- **3-Tier `BROWSER_HUB_GOOGLE_POLICY`**: Defaults to **`dedicated_only`** in the public repository (blocking Google domains on ordinary/ephemeral profiles fail-closed), with explicit host opt-in for `persistent_open` or `all_open`.
- **Telegram Mini App Live Mirroring & 1-Click Takeover**: Send `/browser` in Telegram to watch live frames; tap to pause AI and take over via touch, remote clipboard sync, and a mobile CJK/IME input helper bar when 2FA or CAPTCHAs appear—then **hand control back with one tap** so AI resumes seamlessly via bounded `browser_wait_human`.

> Guides: [docs/TELEGRAM_LIVE_BROWSER_GUIDE.md](./docs/TELEGRAM_LIVE_BROWSER_GUIDE.md) · [docs/browser-hub/MCP_CONFIGS.md](./docs/browser-hub/MCP_CONFIGS.md) · [docs/browser-hub/SKILL.md](./docs/browser-hub/SKILL.md)

![Multi-Fingerprint Camoufox Browser & Telegram Mini App Takeover](./docs/images/showcase-live-browser.svg)

---

### 5. External Agent Federation & Remote MCP Federation Hub (`/hub/mcp`)

When workflows span multiple frameworks or hosts, `agy-bot` provides bidirectional heterogeneous agent federation alongside a **Streamable HTTP `/hub/mcp`** inbound federation endpoint:

- **Remote MCP Federation Hub (`POST /hub/mcp`)**: Exposes a Streamable HTTP MCP server (plus loopback stdio bridge `bridge/federation_mcp_stdio.py`) with dynamic per-caller `tools/list`, allowing remote MCP clients to coordinate directly with the local multi-bot Coordinator Bus.
- **Unified Heterogeneous Multi-Agent Orchestration**: Connects local/remote **Hermes** (multi-profile parallel instances), remote **Muse**, standard **HTTP / A2A**, zero-public-port **NAT Pull Workers**, and **MCP / REST** nodes. All external nodes and multi-team topologies are now unified with local bots inside **`Bot Teams /bots`**, while **`Workspace /workspace`** provides a single top-bar switcher for **`✦ 联邦`** (federation chatroom with bidirectional Telegram group mirroring), **`[联邦]`** node sessions, and live Presence Heartbeat monitoring—replacing fragmented standalone federation tabs.
- **External Federation Equal-Privilege Security Notice (Option A)**:
  - External federated bots authenticated via **`Bearer agy_fed_*`** are **equivalent to host peer-equal bot credentials** (legacy standalone federation self-privilege-escalation hard locks have been removed so trusted external nodes collaborate on equal footing with local host bots).
  - Essential security baselines remain strictly enforced: `Federation Hub` binds to loopback by default (`127.0.0.1:18799`), with zero-cache Bearer verification, **HMAC-SHA256** anti-replay signatures, instant invalidation on node disable/revocation, **AGY Studio 4-layer write gates** (Session Cookie + CSRF + RBAC auth + read-only write blocking), OpenBao `secret_ref`-only credential references (zero plaintext on disk), `0600` redacted audit logs, and strict public sanitization audits.
  - **Operator Guidance**: Issue `agy_fed_*` tokens strictly to fully trusted self-owned nodes, safeguard them like high-privilege host credentials, and rotate or revoke them immediately in `/bots` whenever needed.

![AGY Studio Unified Workbench with Hermes / Muse External Agent Collaboration](./docs/images/showcase-federation.svg)

---

### 6. Desktop-Style Workbench (AGY Studio), Cross-Session Memory & OpenBao Custody

- **AGY Studio Final 7-Item Main Navigation + Standalone Live Browser**: Clean three-column Desktop/Mobile WebUI synced continuously with Telegram across conversations, team feeds, default models, and workspace state. Navigation is streamlined into **7 primary views** plus an independent browser panel:
  - **`Workspace /workspace`**: Unified top-bar selector switching seamlessly across **`✦ Team`** (default main group bidirectional mirror), **`✦ 联邦`** (federation chatroom mirror), **`[Team]`** local bots, and **`[联邦]`** external peer-equal nodes—with project pinning/archiving, split panes, `@` workspace file references, and Queue vs. `⚡ Run Now` execution.
  - **`Attention Center /attention`**: 3-in-1 hub consolidating Pending approvals, collaborative Jobs, and workspace Files Diff reviews.
  - **`Schedules /schedules`**: Recurring multi-bot / multi-channel schedule management and execution logs.
  - **`Bot Teams /bots`**: Unified management of local bots and external peer-equal federation nodes, multi-team orchestration, and `agy_fed_*` token rotation/revocation.
  - **`External Models /models`**: Multi-dialect local gateway and external model catalog management.
  - **`OpenBao /openbao`**: Secret vault operations merged with credential custody status (consolidating the legacy Security Card view).
  - **`Overview /overview`**: Unified service health, billing/cost analytics, and account panel.
  - **Standalone `Live Browser /browser`**: Dedicated drawer/fullscreen live view and 1-click human takeover panel. Legacy paths (`/federation-workbench`, `/federation`, `/rooms`, `/jobs`, `/files`, `/costs`, `/security-card`) redirect transparently on the client. Try the **[AGY Studio Live Demo](https://aibigbigworld.com/agy-bot/demo/)**.
- **Cross-Session Anti-Forgetting (Memory)**: Restores key request timelines, recent dialogue context, and workspace file references after compaction, combined with cross-session retrieval and anti-poisoning guards (full capability built; ongoing long-term real-world tuning).
- **Self-Hosted OpenBao Secret Custody**: Centralizes API keys, proxy credentials, and service tokens for on-demand in-memory injection—never plaintext in chat context—with automatic fallback to a user-private `0600` local store when OpenBao is absent. See [docs/OPENBAO_SECRETOPS_GUIDE.md](./docs/OPENBAO_SECRETOPS_GUIDE.md).

![AGY Studio Desktop-Style Workbench](./docs/images/showcase-workbench.svg)

---

## 3-Minute Quickstart

> For complete single-bot, multi-bot, `PiDriver`, 9-channel, and Docker Compose instructions, see **[docs/AI-INSTALL.md](./docs/AI-INSTALL.md)**.

### Option A: Non-Root Multi-Stage Docker Compose Stack (Fastest)

The repository ships a 2-stage non-root [`Dockerfile`](./Dockerfile) (Stage 1 `node:22-slim` builds `webui/dist` → Stage 2 `python:3.12-slim` strict whitelist `COPY` + `USER agy` + zero-secret `HEALTHCHECK`) and a hardened [`docker-compose.example.yml`](./docker-compose.example.yml) (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, all host ports locked to `127.0.0.1:`):

```bash
git clone https://github.com/gaoshanyuhupo/agy-bot.git
cd agy-bot

# 1. Prepare a 0600 runtime env file (fill in your Bot Token & Allowed Chat IDs; never commit .env*)
cp bridge/.env.example .env.coordinator && chmod 600 .env.coordinator

# 2. Launch the default stack: agy-coordinator + agy-studio (http://127.0.0.1:18796)
docker compose -f docker-compose.example.yml up -d

# 3. Optionally enable any combination of the 4 profiles (team / pi / federation / channels)
docker compose -f docker-compose.example.yml \
  --profile team --profile pi --profile federation --profile channels \
  up -d
```

- **Default stack**: `agy-coordinator` + `agy-studio` (`http://127.0.0.1:18796`)
- **`--profile team`**: adds collaborative `agy-worker` sharing `agy-bot-bus`
- **`--profile pi`**: adds native `PiDriver` node `agy-pi-worker` (`AGY_AGENT_DRIVER=pi`)
- **`--profile federation`**: adds `agy-federation-hub` (`http://127.0.0.1:18799`, including `/hub/mcp`)
- **`--profile channels`**: adds unified 9-channel `agy-channels` (`bridge/channel_manager.py`; build with `--build-arg INSTALL_CHANNELS_EXTRA=1` to bundle `aiohttp` + `lark-oapi`)

### Option B: Local Python Install + `agy-bot setup` / `doctor`

```bash
git clone https://github.com/gaoshanyuhupo/agy-bot.git
cd agy-bot

python3 -m venv "$HOME/agy-tg-bridge/venv"
# Install optional extras as needed: studio / channels / feishu
"$HOME/agy-tg-bridge/venv/bin/pip" install -e ".[studio,channels,feishu]"

# Atomic bootstrap (dir_fd + O_NOFOLLOW anti-symlink + 0600 .env; supports --driver agy|pi & --check-only)
"$HOME/agy-tg-bridge/venv/bin/agy-bot" setup \
  --target-dir "$HOME/agy-tg-bridge" \
  --driver agy \
  --google-policy dedicated_only

# Driver-aware health diagnostics (checks agy/pi CLI, models.json, Studio, Browser Hub policy & channel deps)
"$HOME/agy-tg-bridge/venv/bin/agy-bot" doctor \
  --env-file "$HOME/agy-tg-bridge/.env" \
  --fix --json
```

<details>
<summary>Expand: Manual Bridge Copy, AGY Studio Launch, MCP & Systemd Templates</summary>

```bash
# Manual copy of core bridge runtime files and env template
mkdir -p "$HOME/agy-tg-bridge"
cp bridge/bridge.py bridge/scheduler.py bridge/bot_bus.py bridge/bot_bus_mcp.py "$HOME/agy-tg-bridge/"
cp bridge/.env.example "$HOME/agy-tg-bridge/.env"
chmod 600 "$HOME/agy-tg-bridge/.env"

# Build React WebUI and launch the local workbench server (listens on 127.0.0.1:18796 by default)
(cd webui && npm ci && npm run build)
python3 -m studio.auth set-user --username admin --bot main --user-id 123456789 --role admin
python3 -m studio.server
```

- MCP templates: [config/mcp_config.example.json](./config/mcp_config.example.json) · [docs/browser-hub/MCP_CONFIGS.md](./docs/browser-hub/MCP_CONFIGS.md)
- Systemd service templates: [systemd/examples/](./systemd/examples) (including [`agy-tg-bridge.service.example`](./systemd/examples/agy-tg-bridge.service.example), [`agy-studio.service.example`](./systemd/examples/agy-studio.service.example), [`agy-federation-hub.service.example`](./systemd/examples/agy-federation-hub.service.example))

</details>

### Pre-Commit Desensitization Audit, Lint & Tests

```bash
# Strict desensitization and secret-leak check across workspace & Git history
python3 scripts/security_audit.py --mode public-release --check-history

# Ruff lint gate & full automated test suite
ruff check --no-cache .
python3 -m unittest discover -s tests -v
```

---

## Acknowledgements & Design References

`agy-bot` draws inspiration from and builds alongside several outstanding open-source projects:

- **Memory Management & Continuous Learning**:
  - [`thedotmack/claude-mem`](https://github.com/thedotmack/claude-mem) — Cross-session persistent memory and 3-step retrieval workflow
  - [`affaan-m/ECC`](https://github.com/affaan-m/ECC) — Atomic instinct observation, confidence scoring, and skill evolution concepts
  - [`NousResearch/hermes-agent`](https://github.com/NousResearch/hermes-agent) & [`HKUDS/nanobot`](https://github.com/HKUDS/nanobot) — Prefix-cache-friendly ruleset boundaries, background memory consolidation, and multi-agent collaboration ideas
- **Multi-Channel Bridging, HITL & Engineering Practices**:
  - [`banteg/takopi`](https://github.com/banteg/takopi) — CLI setup/doctor onboarding experience, single-instance locking, and offline mock testing
  - [`overwirehq/claude-code-telegram`](https://github.com/overwirehq/claude-code-telegram) — Streaming reply boundaries and open-source security governance
  - [`grinev/opencode-telegram-bot`](https://github.com/grinev/opencode-telegram-bot) — Resilient Telegram code-block chunking and human-in-the-loop interaction ideas
  - [`openclaw/openclaw`](https://github.com/openclaw/openclaw) — Multimodal media routing and long-polling backoff resilience
  - [`chenhg5/cc-connect`](https://github.com/chenhg5/cc-connect) — Clean quickstart documentation structure, multi-channel bridging, and task scheduling references
  - [`emreturkmencom/antigravity-telegram-suite`](https://github.com/emreturkmencom/antigravity-telegram-suite) & [`pavel-molyanov/telegram-ai-agent`](https://github.com/pavel-molyanov/telegram-ai-agent) — Pioneering Antigravity / AI CLI Telegram bridge projects in the same ecosystem

---

## Community & Friendly Links

- **[LINUX.DO](https://linux.do/)** — Friendly community link for engineering discussions, AI workflows, and open-source sharing.

---

## Security, Contributing & License

- To report security issues responsibly, please follow [SECURITY.md](./SECURITY.md).
- Contributions are welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request.
- Released under the [MIT License](./LICENSE).
