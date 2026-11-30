# Browser Hub Cross-Harness MCP Configuration Guide

`browser-hub-mcp` is a pure Python 3.11+ standard library stdio MCP server (JSON-RPC 2.0, supporting both newline-delimited JSON and `Content-Length:` framing). It works out of the box across external agent harnesses without third-party packages.

---

## 1. Base User Configuration (`~/.config/browser-hub/config.json`)

Create `~/.config/browser-hub/config.json` with strict `0600` permissions (non-symlink; **never store plaintext tokens or passwords** inside `config.json`):

```bash
mkdir -p ~/.config/browser-hub && chmod 700 ~/.config/browser-hub
cat > ~/.config/browser-hub/config.json <<'EOF'
{
  "hub_url": "http://127.0.0.1:18795",
  "allow_remote_hub": false,
  "local_token_file": "~/.config/browser-hub/local.token",
  "external_chromium_cli": "~/.local/bin/your-chromium-cli",
  "egress_pool_cli": "~/.local/bin/your-egress-cli",
  "owner_id": "external-harness",
  "notify_channel": "telegram",
  "screenshot_dir": "~/.cache/browser-hub/screenshots",
  "default_engine": "camoufox",
  "default_profile": "work-profile"
}
EOF
chmod 600 ~/.config/browser-hub/config.json
```

> **Security Requirements**:
> - `config.json` and `local.token` must be regular files (no symlinks on file or parent directories) with `0600` permissions (`mode & 0o077 == 0`).
> - `hub_url` defaults to loopback (`127.0.0.1` / `::1` / `localhost`). Remote hub URLs are rejected unless `BROWSER_HUB_ALLOW_REMOTE_HUB=1` (or `"allow_remote_hub": true`).
> - `default_profile` is optional and must never be `"default"` (pinned primary profile).
> - Never pass `--token` or raw credentials on the command line.

---

## 2. Harness Templates

### 2.1 `pi`

Add to `~/.pi/agent/mcp.json` (or your project `.pi/mcp.json`):

```json
{
  "mcpServers": {
    "browser-hub": {
      "command": "browser-hub-mcp",
      "args": [],
      "env": {
        "BROWSER_HUB_OWNER_ID": "pi-agent",
        "BROWSER_HUB_NOTIFY_CHANNEL": "telegram"
      }
    }
  }
}
```

### 2.2 `dsh`

Add to `~/.config/dsh/mcp.json`:

```json
{
  "servers": {
    "browser-hub": {
      "transport": "stdio",
      "command": "browser-hub-mcp",
      "args": [],
      "env": {
        "BROWSER_HUB_OWNER_ID": "dsh-agent",
        "BROWSER_HUB_NOTIFY_CHANNEL": "telegram"
      }
    }
  }
}
```

### 2.3 `Claude Code`

Register via CLI or `.mcp.json`:

```json
{
  "mcpServers": {
    "browser-hub": {
      "type": "stdio",
      "command": "browser-hub-mcp",
      "args": [],
      "env": {
        "BROWSER_HUB_OWNER_ID": "claude-code",
        "BROWSER_HUB_NOTIFY_CHANNEL": "telegram"
      }
    }
  }
}
```

### 2.4 `Hermes`

Add under `mcp_servers` in `~/.hermes/config.yaml`:

```yaml
mcp_servers:
  browser-hub:
    command: browser-hub-mcp
    args: []
    env:
      BROWSER_HUB_OWNER_ID: hermes-agent
      BROWSER_HUB_NOTIFY_CHANNEL: telegram
```

### 2.5 `OpenCode`

Add under `mcp` in `~/.config/opencode/opencode.json`:

```json
{
  "mcp": {
    "browser-hub": {
      "type": "local",
      "command": ["browser-hub-mcp"],
      "enabled": true,
      "environment": {
        "BROWSER_HUB_OWNER_ID": "opencode-agent",
        "BROWSER_HUB_NOTIFY_CHANNEL": "telegram"
      }
    }
  }
}
```

### 2.6 `agy` (Antigravity CLI)

Add to `~/.gemini/antigravity/mcp_config.json`:

```json
{
  "mcpServers": {
    "browser-hub": {
      "command": "browser-hub-mcp",
      "args": [],
      "env": {
        "BROWSER_HUB_OWNER_ID": "agy-agent",
        "BROWSER_HUB_NOTIFY_CHANNEL": "telegram"
      }
    }
  }
}
```

---

## 3. Environment Variable Reference

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `BROWSER_HUB_CONFIG_FILE` | `~/.config/browser-hub/config.json` | Explicit config file path override |
| `BROWSER_HUB_CONFIG_DIR` | `~/.config/browser-hub` | Directory containing `config.json` |
| `BROWSER_HUB_URL` | `http://127.0.0.1:18795` | Live Browser Hub base URL |
| `BROWSER_HUB_ALLOW_REMOTE_HUB` | `0` | Set to `1` only to allow non-loopback Hub URLs |
| `BROWSER_HUB_TOKEN_FILE` | `~/.config/browser-hub/local.token` | Path to `0600` non-symlink Hub token file |
| `BROWSER_HUB_EXTERNAL_CLI` | *(unset)* | Optional executable path for external Chromium CLI |
| `BROWSER_HUB_EGRESS_CLI` | *(unset)* | Optional executable path for egress pool CLI |
| `BROWSER_HUB_OWNER_ID` | `external-harness` | Harness owner identifier forwarded on start/takeover |
| `BROWSER_HUB_NOTIFY_CHANNEL` | `telegram` | Takeover notification channel (`telegram` \| `webui` \| `none`) |
| `BROWSER_HUB_SCREENSHOT_DIR` | `~/.cache/browser-hub/screenshots` | Controlled `0700` non-symlink screenshot output directory |
| `BROWSER_HUB_DEFAULT_ENGINE` | `camoufox` | Default engine (`camoufox` \| `chromium`) |
| `BROWSER_HUB_DEFAULT_PROFILE` | *(unset)* | Optional non-pinned default profile name |
