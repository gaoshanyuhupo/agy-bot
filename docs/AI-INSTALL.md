# AI-INSTALL: Zero-Guesswork Deployment & Verification Guide

This document is structured for both **AI coding agents** (Antigravity CLI, Pi CLI, Claude Code, Codex) and **human operators** to install, configure, run, and verify `agy-bot` deterministically in one pass.

---

## 1. Prerequisites & Pre-Flight Checks

Verify the host satisfies the minimum runtime contract before writing any configuration:

```bash
python3 --version          # Must be >= 3.11
which agy || ls -la "$HOME/.local/bin/agy"   # Required for AGY_AGENT_DRIVER=agy
which pi  || ls -la "$HOME/.local/bin/pi"    # Required for AGY_AGENT_DRIVER=pi
git --version
```

- **Python**: `>= 3.11` (stdlib `fcntl`, `sqlite3`, `zoneinfo` + `requests >= 2.31.0`).
- **Agent Driver**:
  - `AGY_AGENT_DRIVER=agy` (default): Google Antigravity CLI (`agy`) installed on the host.
  - `AGY_AGENT_DRIVER=pi`: Pi CLI (`pi --mode rpc`) with `$HOME/.pi/agent/models.json` (zero plaintext API keys — reference env vars or vault commands).
- **Telegram Bot Token(s)**: obtained from BotFather (`1234567890:REPLACE_WITH_TELEGRAM_BOT_TOKEN`).
- **Allowed Chat ID(s)**: your Telegram user ID (e.g. `123456789`) or supergroup chat ID (e.g. `-1001234567890`).

---

## 2. Install Package (`agy-bot` CLI & Optional Extras)

```bash
python3 -m venv "$HOME/agy-tg-bridge/venv"
"$HOME/agy-tg-bridge/venv/bin/pip" install --upgrade pip

# Core bridge only:
"$HOME/agy-tg-bridge/venv/bin/pip" install -e .

# Optional extras:
#   studio   -> aiohttp>=3.9,<4.0 (AGY Studio WebUI sidecar)
#   channels -> aiohttp>=3.9.0    (Discord / Slack / DingTalk / WeCom WS runners)
#   feishu   -> lark-oapi>=1.4.0  (Feishu / Lark native WebSocket mode)
"$HOME/agy-tg-bridge/venv/bin/pip" install -e ".[studio,channels,feishu]"

"$HOME/agy-tg-bridge/venv/bin/agy-bot" --help
```

---

## 3. Bootstrap Configuration (`agy-bot setup`)

`agy-bot setup` uses anti-symlink checks (`dir_fd` + `O_NOFOLLOW`), atomic `0600` file writes (`O_CREAT | O_EXCL` + `fchmod` + `os.replace`), and strict CR/LF/NUL control-character rejection across all inputs.

### Option A: Single-Bot Quickstart (`--driver agy`)

Preview first (`--check-only` writes zero files and creates zero directories):

```bash
"$HOME/agy-tg-bridge/venv/bin/agy-bot" setup \
  --target-dir "$HOME/agy-tg-bridge" \
  --driver agy \
  --google-policy dedicated_only \
  --non-interactive \
  --check-only
```

Initialize runtime files, `.env` (`0600`), and an optional systemd unit:

```bash
"$HOME/agy-tg-bridge/venv/bin/agy-bot" setup \
  --target-dir "$HOME/agy-tg-bridge" \
  --driver agy \
  --google-policy dedicated_only \
  --non-interactive \
  --allowed-chats "123456789" \
  --workdir "$HOME/agy-workspace" \
  --fallback-models "gemini-4-hydrogen-high,claude-sonnet-5-5" \
  --systemd-out "$HOME/agy-tg-bridge/systemd-units"
```

### Option B: PiDriver Quickstart (`--driver pi`)

Bootstrap a PiDriver worker (`AGY_AGENT_DRIVER=pi`, `PI_MODEL`, and a zero-secret `$HOME/.pi/agent/models.json` skeleton if absent — existing `models.json` files are always preserved):

```bash
"$HOME/agy-tg-bridge/venv/bin/agy-bot" setup \
  --target-dir "$HOME/agy-tg-bridge" \
  --driver pi \
  --pi-model "example-openai/example-model" \
  --pi-agent-dir "$HOME/.pi/agent" \
  --non-interactive \
  --allowed-chats "123456789" \
  --workdir "$HOME/agy-workspace"
```

Edit `$HOME/.pi/agent/models.json` to reference environment variables or vault commands (never plaintext API keys). Example endpoint format uses RFC 2606 domains (`https://api.example.com/v1`).

### Option C: Multi-Bot Team + Multi-Channel Guidance (`--bots` + `--channels`)

Generate a Coordinator + Workers team sharing a single `AGY_BOT_BUS_DIR` and `AGY_TG_ALLOWED_CHATS`, with isolated `STATE_FILE` / `RELOAD_FILE` and atomic `0600` permissions on every `.env*` file:

```bash
"$HOME/agy-tg-bridge/venv/bin/agy-bot" setup \
  --target-dir "$HOME/agy-tg-bridge" \
  --non-interactive \
  --bots main,dev,qa \
  --roles coordinator,worker,worker \
  --allowed-chats "-1001234567890,123456789" \
  --workdir "$HOME/agy-workspace" \
  --bus-dir "$HOME/.gemini/antigravity-cli/bot-bus" \
  --channels "telegram,discord,slack,feishu,email" \
  --channel-config "$HOME/.config/agy-tg-bridge/channels.json" \
  --fallback-models "gemini-4-hydrogen-high,claude-sonnet-5-5" \
  --systemd-out "$HOME/agy-tg-bridge/systemd-units"
```

Generated artifacts:
- `$HOME/agy-tg-bridge/.env` (`AGY_TG_BOT_ROLE=coordinator`, placeholder handle `@your_bot_1` / `main`)
- `$HOME/agy-tg-bridge/.env.dev` (`AGY_TG_BOT_ROLE=worker`, placeholder handle `@your_bot_2`)
- `$HOME/agy-tg-bridge/.env.qa` (`AGY_TG_BOT_ROLE=worker`)
- `$HOME/agy-tg-bridge/systemd-units/agy-tg-bridge*.service` (`Restart=on-failure`, `NoNewPrivileges=true`, `EnvironmentFile=`)

> **Important**: `setup` never overwrites an existing `.env*` unless `--force` is passed, and always refuses symlink targets fail-closed. Replace `REPLACE_WITH_*` placeholders manually or inject via your secret manager.

---

## 4. Automated Verification Gate (`agy-bot doctor`)

Run driver-aware offline diagnostics and optionally auto-fix safe local directory/permission issues (`--fix` rejects symlink `.env` files fail-closed):

```bash
"$HOME/agy-tg-bridge/venv/bin/agy-bot" doctor \
  --env-file "$HOME/agy-tg-bridge/.env" \
  --fix \
  --json
```

Diagnostic coverage:
- `python_version` / `dependencies` / `env_file` (anti-symlink + `0600`)
- `agent_driver`: validates `AGY_AGENT_DRIVER` (`agy` | `pi`, fail-closed on unknown values)
  - `agy` mode checks `agy_cli` (does not fail if `pi` / `models.json` is absent)
  - `pi` mode checks `pi_cli` and `pi_models` (validates `models.json` schema without leaking secrets; does not fail if `agy` is absent)
- `bot_token` / `allowed_chats` / `dir_permissions` / `gateways`
- `studio`: reports `aiohttp` and `webui/dist` readiness and validates `AGY_STUDIO_AUTH_MODE`
- `browser_hub`: validates `BROWSER_HUB_GOOGLE_POLICY` (`dedicated_only` | `persistent_open` | `all_open`, fail-closed on invalid values)
- `channels`: reports `aiohttp` & `lark-oapi` availability and validates configured IM channels (all `bridge/.env.example` placeholders are cleanly treated as unconfigured)

After populating a real `AGY_TG_BOT_TOKEN`, verify Telegram Bot API connectivity (`getMe`):

```bash
"$HOME/agy-tg-bridge/venv/bin/agy-bot" doctor \
  --env-file "$HOME/agy-tg-bridge/.env" \
  --online \
  --json
```

---

## 5. Multi-Stage Non-Root Docker & Docker Compose Stack

The `Dockerfile` uses a strict 2-stage build:
- **Stage 1 (`node:22-slim`)**: `npm ci` + `npm run build` producing only `webui/dist`.
- **Stage 2 (`python:3.12-slim`)**: strict whitelist `COPY` (zero `host-private/`, `.git/`, `systemd/`, `.env*`, or `node_modules/`), installs Core + `studio` (`aiohttp`), optional `--build-arg INSTALL_CHANNELS_EXTRA=1` for `channels` + `feishu`, runs as non-root `USER agy` (UID/GID `1000`), and includes a zero-secret `HEALTHCHECK`.

Build the image:

```bash
# Default image (Core + AGY Studio WebUI + aiohttp):
docker build -t agy-bot:latest .

# Optional image with extra IM channel dependencies (aiohttp + lark-oapi):
docker build --build-arg INSTALL_CHANNELS_EXTRA=1 -t agy-bot:channels .
```

### Docker Compose Topology (`docker-compose.example.yml`)

All services enforce `read_only: true`, `cap_drop: ["ALL"]`, `security_opt: ["no-new-privileges:true"]`, `tmpfs: ["/tmp"]`, `env_file` with `required: false`, independent `AGY_TG_STATE_FILE` paths, and loopback-locked host ports (`127.0.0.1:<port>:<port>`):

- **Default stack** (no `--profile`): `agy-coordinator` + `agy-studio` (`http://127.0.0.1:18796`, healthcheck `GET /healthz`)
- **`--profile team`**: adds `agy-worker` sharing `agy-bot-bus`
- **`--profile pi`**: adds `agy-pi-worker` (`AGY_AGENT_DRIVER=pi`, named volume `agy-pi-state:/app/.pi/agent`)
- **`--profile federation`**: adds `agy-federation-hub` (`http://127.0.0.1:18799`, healthcheck `GET /hub/v1/health`, `AGY_FEDERATION_HUB_ALLOW_NON_LOOPBACK=1` inside container while host port stays locked to `127.0.0.1:18799`)
- **`--profile channels`**: adds `agy-channels` (`bridge/channel_manager.py` unified 9-channel runner)

Validate and start:

```bash
# Validate Compose schema without requiring local .env* files:
docker compose -f docker-compose.example.yml config --quiet
docker compose -f docker-compose.example.yml \
  --profile team --profile pi --profile federation --profile channels \
  config --quiet

# Prepare runtime env files (chmod 0600) and start default stack:
cp bridge/.env.example .env.coordinator && chmod 0600 .env.coordinator
docker compose -f docker-compose.example.yml up -d

# Start with optional profiles:
docker compose -f docker-compose.example.yml --profile team --profile pi up -d
docker compose -f docker-compose.example.yml ps
```

---

## 6. Unified Multi-IM Channels (9 Supported Channels)

`bridge/channel_manager.py` and `bridge/channel_runners.py` support 9 fail-closed IM channels with `allow_from` RBAC, DM Pairing, bounded LRU dedup, and untrusted taint enforcement:

| # | Channel | Transport | Optional Extra |
|---|---|---|---|
| 1 | `telegram` | Bot API long-polling / Webhook adapter | Core (`requests`) |
| 2 | `webhook` | HMAC-SHA256 Signed Webhook (`channel_gateway.py`) | Core (stdlib) |
| 3 | `discord` | Outbound Discord Gateway WS v10 | `pip install '.[channels]'` (`aiohttp`) |
| 4 | `slack` | Outbound Slack Socket Mode | `pip install '.[channels]'` (`aiohttp`) |
| 5 | `dingtalk` | Outbound DingTalk Stream WS | `pip install '.[channels]'` (`aiohttp`) |
| 6 | `wecom` | Outbound WeCom AI Bot WS | `pip install '.[channels]'` (`aiohttp`) |
| 7 | `weixin` | Personal WeChat `ilinkai` HTTP long-polling | Core (`requests`) |
| 8 | `feishu` | Feishu / Lark WS (`lark-oapi`) + Webhook fallback | `pip install '.[feishu]'` (`lark-oapi`) |
| 9 | `email` | IMAP4_SSL + SMTP_SSL/STARTTLS | Core (stdlib) |

Validate a unified channels JSON config (never prints secrets):

```bash
python3 bridge/channel_manager.py --config "$HOME/.config/agy-tg-bridge/channels.json" --check-config
```

---

## 7. Optional Feature Enablement

### A. Group / User RBAC Isolation

In your `.env*` file:

```dotenv
AGY_TG_ADMIN_USERS=123456789
AGY_TG_READONLY_USERS=987654321
AGY_TG_ALLOW_GROUP_READONLY=0
```

- `admin` users have full command/callback access.
- `readonly` guests can query `/status`, `/usage`, `/cost`, `/context`, `/browser` (view-only), and ask read-only questions in sandboxed sessions, while mutating commands (`/undo`, `/model ...`, `/browser switch ...`, `/delegate`) are blocked.

### B. Model Auto-Failover

Configure globally in `.env*`:

```dotenv
AGY_TG_FALLBACK_MODELS=gemini-4-hydrogen-high,claude-sonnet-5-5
```

Or per chat/topic live inside Telegram:

```text
/model fallback gemini-4-hydrogen-high,claude-sonnet-5-5
/model fallback off
```

### C. Live-Browser & Browser Hub (`/browser`)

1. Start the local Live-Browser daemon (listens on `127.0.0.1:18795` by default and writes `local.token` under `$HOME/.config/agy-live-browser/` with mode `0600`).
2. Keep `BROWSER_HUB_GOOGLE_POLICY=dedicated_only` (default fail-closed policy) unless you explicitly opt into `persistent_open` or `all_open`.
3. Optionally set `AGY_LIVE_BROWSER_URL=http://127.0.0.1:18795` and `AGY_LIVE_BROWSER_CONFIG_DIR=$HOME/.config/agy-live-browser` in the bridge `.env`.

### D. Fail-Closed GitHub Webhook Receiver (`bridge/github_webhook.py`)

Receive HMAC-SHA256 verified GitHub events on `127.0.0.1:18798` and forward filtered alerts to Bot Bus:

```bash
python3 bridge/github_webhook.py --print-systemd
python3 bridge/github_webhook.py --check-config --bao-ref REPLACE_WITH_BAO_SECRET_PATH
```

> **Fail-Closed**: The webhook server refuses to start if `AGY_GH_WEBHOOK_SECRET`, `AGY_GH_WEBHOOK_SECRET_FILE`, and `AGY_GH_WEBHOOK_SECRET_BAO_REF` all resolve empty.

### E. AGY Studio WebUI & Peer-Equal External Federation (`studio/`, `agy-federation-hub`)

- **Consolidated 7-Item Main Navigation (+ Live Browser)**:
  `工作台` (`/workspace`), `审批中心` (`/attention`), `定时任务` (`/schedules`), `Bot 团队` (`/bots`), `外部模型` (`/models`), `OpenBao` (`/openbao`), and `总览` (`/overview`), plus the independent `实时浏览器` drawer/fullscreen panel. Legacy paths (`/federation-workbench`, `/federation`, `/rooms`, `/jobs`, `/files`, `/costs`, `/security-card`) automatically redirect via `replaceState`.
- **Unified `/workspace` Multi-Target Selector**:
  Switch directly from the `/workspace` top bar between **`✦ Team`** (default, main Telegram group mirror), **`✦ 联邦`** (isolated federation chatroom mirror), **`[Team]`** local bots, and **`[联邦]`** external federated nodes.
- **Peer-Equal External Federation Security Notice**:
  The legacy three hard locks have been removed so authenticated external federated agents run as peer-equal collaborators alongside local host bots. **Treat every active external federation `Bearer agy_fed_*` token as equivalent to a host peer-equal bot credential**: issue tokens only to fully trusted self-owned nodes, keep `agy-federation-hub` loopback-bound or behind authenticated TLS, store tokens in OpenBao rather than plaintext files, and rotate or revoke tokens immediately in `/bots` when retiring a node.

---

## 8. Secret Hygiene & Pre-Commit Audit

- **Never** commit `.env`, `.env.*`, `*.token`, `*.pem`, `*.key`, or real IDs/domains.
- Keep all `.env*` and `models.json` files at `0600` (non-symlink regular files).
- Use RFC 2606 domains (`example.com`, `example.org`, `example.net`) in all documentation and examples.
- Run the repository security gate before committing or publishing:

```bash
python3 scripts/security_audit.py --mode public-release --json
```
