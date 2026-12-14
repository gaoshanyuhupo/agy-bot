---
name: muse-cli
description: Operate isolated `muse-cli` profiles via the hardened `muse-ctl` wrapper (`bridge/muse_ctl.py`). Enforces strict subcommand & binary whitelists, per-profile `HOME` (`0700`/`0600`) isolation, unlimited multi-profile fingerprint & mixed-egress IP isolation (`direct` / `proxy_bao` / `local_proxy`), anonymous-pipe runtime credential injection, exclusive `flock` serialization, bounded download quotas, readonly fail-closed guards, and controlled CloudMail OTP relogin with zero CAPTCHA bypass.
---

# `muse-cli` Restricted Wrapper Skill (`muse-ctl`)

Use `muse-ctl` (installed at `~/.local/bin/muse-ctl`, backed by `bridge/muse_ctl.py`, `bridge/muse_cli_common.py`, and `bridge/muse_cli_runtime.py`) whenever operating `muse-cli` sessions safely from scripts, operators, or agent workflows.

> [!IMPORTANT]
> Never invoke raw `muse-cli` with unvalidated flags or shared global `~/.config/muse-cli/` state in multi-profile or automated runs. Always pass an explicit `--profile <name>` to `muse-ctl` (except `muse-ctl profile list [--json]`, which is a global read-only matrix view).

## 1. Security Boundaries (Fail-Closed)

1. **Explicit Unlimited Profile Isolation (`--profile <name>`)**:
   - Every profile-scoped invocation requires `--profile <name>` matching `^[a-z0-9][a-z0-9_-]{0,63}$` (validated before any directory is created). There is no hard cap on the number of isolated profiles.
   - Each profile is isolated under `~/.config/agy-muse-cli/profiles/<profile>/` (`0700` dirs, `0600` credential files), with `HOME` and `XDG_CONFIG_HOME` pinned to the profile directory and a minimal whitelisted subprocess environment (parent API/Vault/Bot tokens are never inherited).
2. **Mixed Multi-IP Egress & Multi-Fingerprint Isolation (MI1–MI8)**:
   - **Three egress modes** (legacy profiles default to `direct` for backward compatibility):
     - `direct`: direct egress without proxy injection.
     - `proxy_bao`: static proxy / VPS reference stored as non-secret `proxy_bao_ref` (and optional `proxy_bao_field`) in `profile.json`; resolved in memory via `bao get` at runtime, never written to disk, `argv`, or subprocess `env`.
     - `local_proxy`: controlled local loopback proxy (`127.0.0.1` / `[::1]` / `localhost` only, `socks5h://` / `socks5://` / `http://`, zero embedded credentials; optional `egress_pool_node` metadata for local egress pool alignment).
   - **Independent client fingerprint matrix**: built-in `curl_cffi` presets (`--fingerprint-preset` or `--auto-fingerprint`) plus allowlisted custom combinations (`--impersonate`, `--user-agent`, `--accept-language`, `--sec-ch-ua`, `--sec-ch-ua-platform`, `--timezone`, `--fingerprint-os`), with collision checks across existing profiles.
   - **Audited runtime adapter (`bridge/muse_cli_runtime.py`)**: for profiles using `proxy_bao`, `local_proxy`, or explicit fingerprint settings, `muse-ctl` and `MuseCliDriver` pass runtime config through an anonymous `os.pipe()` FD (`pass_fds`, never `argv`/`env`/disk), enforce proxy routing on both HTTP and WebSocket calls with TLS `verify=True`, fail closed on incompatible upstream dependencies (never silently falling back to direct egress), and never modify upstream `site-packages`.
   - **Anti-collision & anti-drift**: `profile init` / `profile update` reject duplicate `proxy_bao_ref`, `local_proxy_url`, `egress_pool_node`, `expected_exit_ip`, `browser_profile`, or `email` across profiles; mutating egress or fingerprint fields on an existing profile requires explicit `--confirm-egress-change` and/or `--confirm-fingerprint-change` under exclusive `flock` with atomic write.
3. **Strict Subcommand & Binary Whitelist**:
   - Approved `muse-cli` binaries only (`~/.local/bin/muse-cli`, `/usr/local/bin/muse-cli`, `/usr/bin/muse-cli`).
   - Only read/conversation/media/diagnostic subcommands are permitted (`profile list`, `profile show`, `profile init`, `profile update`, `check-egress`, `status`, `threads`, `session-start`, `send`, `files`, `download`, `history`, `wake`, `relogin`).
   - Destructive or privileged subcommands (`raw`, `export-data`, `email*`, `connectors*`, `session-delete`, `delete-*`, `peers*`, `update`) and arbitrary `extra_args` are rejected before `Popen`.
   - Prompt/reference arguments are always passed after `--` with `shell=False`.
4. **Single-Layer Cross-Process Serialization (`flock`)**:
   - Both `muse-ctl` and the native `muse_cli` external driver share `~/.config/agy-muse-cli/profiles/<profile>/profile.lock` (`fcntl.flock`), serializing same-profile calls while allowing distinct profiles to run concurrently.
   - Timeout or cancellation terminates the entire `start_new_session=True` process tree and releases the lock.
5. **Download Containment & Quotas**:
   - `--download <dir>` / `--output <dir>` must resolve strictly inside `--task-root` (default: current working directory or `AGY_MUSE_TASK_ROOT`), contain zero symlinks, start empty (no cross-task leftovers), and respect default limits (`16` files, `200 MiB` total).
   - Any violation or command failure cleans up only staged files inside the download directory, leaves outside files untouched, and emits zero artifacts.
6. **Strict Readonly & Fail-Closed Guard**:
   - When `--readonly`, `AGY_MEMORY_READONLY=1`, or `AGY_RBAC_ROLE=readonly` is active, all mutating commands (`profile init`, `profile update`, `send`, `session-start`, `wake`, `download`, `history --download`, `relogin`) exit with code `4` before acquiring locks or spawning processes.
   - Read-only inspection commands (`profile list`, `profile show`, `check-egress`, `status`, `threads`, `files`, `history` without `--download`) remain allowed and never mutate metadata, create directories, or call `os.chmod`.
7. **Browser Registry Protection & Controlled Relogin Gate**:
   - `profile init`, `profile update`, `profile list`, `profile show`, `check-egress`, and `relogin` perform read-only checks against the browser profile registry and reject binding to protected/default/pinned records (`default`, `pinned`, `pinned=True`, `allow_google=True`, `is_primary=True`, or symlink collisions).
   - `relogin` requires `profile.json` to explicitly declare `"relogin_method": "cloudmail_otp"`, a valid `email`, and an isolated non-protected `browser_profile`.
   - If a CAPTCHA, Turnstile, or human-verification challenge appears, `relogin` aborts immediately with exit code `3` (`status="needs_human_verification"`, `retries=0`), never retries or bypasses, and leaves any existing `cookies.txt` untouched.
   - All outputs, logs, and errors scrub `hatch_sess`, `hatch_token`, `access_token`, proxy credentials, `Cookie:`, and OTP strings.

## 2. Quick Usage Reference

```bash
# 1. Initialize an isolated profile with OpenBao proxy + auto-assigned fingerprint
muse-ctl --profile muse-demo profile init \
  --email muse-demo@example.com \
  --relogin-method cloudmail_otp \
  --browser-profile muse-demo-browser \
  --egress-mode proxy_bao \
  --proxy-bao-ref lv1/egress/example-node \
  --expected-exit-ip 203.0.113.10 \
  --auto-fingerprint

# 2. Initialize a profile backed by a local loopback egress proxy
muse-ctl --profile muse-local profile init \
  --email muse-local@example.com \
  --browser-profile muse-local-browser \
  --egress-mode local_proxy \
  --local-proxy-url socks5h://127.0.0.1:10808 \
  --egress-pool-node pool-node-01 \
  --auto-fingerprint

# 3. Update an existing profile's egress or fingerprint (explicit confirmation required)
muse-ctl --profile muse-demo profile update \
  --egress-mode proxy_bao \
  --proxy-bao-ref lv1/egress/example-node-02 \
  --confirm-egress-change

# 4. Global read-only profile matrix & per-profile egress check (no chmod/writes)
muse-ctl profile list --json
muse-ctl --profile muse-demo --json profile show
muse-ctl --profile muse-demo --json check-egress
muse-ctl --profile muse-demo --json status

# 5. Create an isolated Side Chat thread and send a prompt with bounded download
muse-ctl --profile muse-demo --json session-start --title "Project Asset Batch"
muse-ctl --profile muse-demo --task-root ./out --json \
  send --thread <thread-id> --wait 180 --download ./out/job-001 -- "Generate a 16:9 concept still."

# 6. List or download artifacts from a thread
muse-ctl --profile muse-demo --json files --thread <thread-id> --limit 20
muse-ctl --profile muse-demo --task-root ./out --json \
  download --thread <thread-id> --output ./out/job-002 -- "sandbox://workspace/imagine_media/example.png"

# 7. Controlled CloudMail OTP relogin (aborts on CAPTCHA/human verification)
muse-ctl --profile muse-demo --json relogin
```

## 3. Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Subprocess non-zero exit, timeout, or cancellation |
| `2` | Argument, profile, egress/fingerprint policy, download boundary, or security violation |
| `3` | Human verification / CAPTCHA required (`needs_human_verification`) |
| `4` | Blocked by readonly mode guard |
