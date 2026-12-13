---
name: muse-cli
description: Operate isolated `muse-cli` profiles via the hardened `muse-ctl` wrapper (`bridge/muse_ctl.py`). Enforces strict subcommand & binary whitelists, per-profile `HOME` (`0700`/`0600`) isolation, exclusive `flock` serialization, bounded download quotas, readonly fail-closed guards, and controlled CloudMail OTP relogin with zero CAPTCHA bypass.
---

# `muse-cli` Restricted Wrapper Skill (`muse-ctl`)

Use `muse-ctl` (installed at `~/.local/bin/muse-ctl`, backed by `bridge/muse_ctl.py` and `bridge/muse_cli_common.py`) whenever operating `muse-cli` sessions safely from scripts, operators, or agent workflows.

> [!IMPORTANT]
> Never invoke raw `muse-cli` with unvalidated flags or shared global `~/.config/muse-cli/` state in multi-profile or automated runs. Always pass an explicit `--profile <name>` to `muse-ctl`.

## 1. Security Boundaries (Fail-Closed)

1. **Explicit Profile Isolation (`--profile <name>`)**:
   - Every invocation requires `--profile <name>` matching `^[a-z0-9][a-z0-9_-]{0,63}$` (validated before any directory is created).
   - Each profile is isolated under `~/.config/agy-muse-cli/profiles/<profile>/` (`0700` dirs, `0600` credential files), with `HOME` and `XDG_CONFIG_HOME` pinned to the profile directory and a minimal whitelisted subprocess environment (parent API/Vault/Bot tokens are never inherited).
2. **Strict Subcommand & Binary Whitelist**:
   - Approved `muse-cli` binaries only (`~/.local/bin/muse-cli`, `/usr/local/bin/muse-cli`, `/usr/bin/muse-cli`).
   - Only read/conversation/media subcommands are permitted (`profile show`, `profile init`, `status`, `threads`, `session-start`, `send`, `files`, `download`, `history`, `wake`, `relogin`).
   - Destructive or privileged subcommands (`raw`, `export-data`, `email*`, `connectors*`, `session-delete`, `delete-*`, `peers*`, `update`) and arbitrary `extra_args` are rejected before `Popen`.
   - Prompt/reference arguments are always passed after `--` with `shell=False`.
3. **Single-Layer Cross-Process Serialization (`flock`)**:
   - Both `muse-ctl` and the native `muse_cli` external driver share `~/.config/agy-muse-cli/profiles/<profile>/profile.lock` (`fcntl.flock`), serializing same-profile calls while allowing distinct profiles to run concurrently.
   - Timeout or cancellation terminates the entire `start_new_session=True` process tree and releases the lock.
4. **Download Containment & Quotas**:
   - `--download <dir>` / `--output <dir>` must resolve strictly inside `--task-root` (default: current working directory or `AGY_MUSE_TASK_ROOT`), contain zero symlinks, start empty (no cross-task leftovers), and respect default limits (`16` files, `200 MiB` total).
   - Any violation or command failure cleans up only staged files inside the download directory, leaves outside files untouched, and emits zero artifacts.
5. **Readonly Fail-Closed Guard**:
   - When `--readonly`, `AGY_MEMORY_READONLY=1`, or `AGY_RBAC_ROLE=readonly` is active, all mutating commands (`profile init`, `send`, `session-start`, `wake`, `download`, `history --download`, `relogin`) exit with code `4` before acquiring locks or spawning processes.
   - Read-only inspection commands (`profile show`, `status`, `threads`, `files`, `history` without `--download`) remain allowed.
6. **Controlled Relogin & Human Verification Gate**:
   - `relogin` requires `profile.json` to explicitly declare `"relogin_method": "cloudmail_otp"`, a valid `email`, and an isolated non-protected `browser_profile` (rejects `default`, `pinned`, `pinned=True`, `allow_google=True`, `is_primary=True`, and symlink collisions before launching a browser).
   - If a CAPTCHA, Turnstile, or human-verification challenge appears, `relogin` aborts immediately with exit code `3` (`status="needs_human_verification"`, `retries=0`), never retries or bypasses, and leaves any existing `cookies.txt` untouched.
   - All outputs, logs, and errors scrub `hatch_sess`, `hatch_token`, `access_token`, `Cookie:`, and OTP strings.

## 2. Quick Usage Reference

```bash
# 1. Initialize non-secret profile metadata (never stores passwords/cookies/tokens)
muse-ctl --profile muse-demo profile init \
  --email muse-demo@example.com \
  --relogin-method cloudmail_otp \
  --browser-profile muse-demo-browser

# 2. Inspect profile metadata & runtime status (read-only)
muse-ctl --profile muse-demo --json profile show
muse-ctl --profile muse-demo --json status

# 3. Create an isolated Side Chat thread and send a prompt with bounded download
muse-ctl --profile muse-demo --json session-start --title "Project Asset Batch"
muse-ctl --profile muse-demo --task-root ./out --json \
  send --thread <thread-id> --wait 180 --download ./out/job-001 -- "Generate a 16:9 concept still."

# 4. List or download artifacts from a thread
muse-ctl --profile muse-demo --json files --thread <thread-id> --limit 20
muse-ctl --profile muse-demo --task-root ./out --json \
  download --thread <thread-id> --output ./out/job-002 -- "sandbox://workspace/imagine_media/example.png"

# 5. Controlled CloudMail OTP relogin (aborts on CAPTCHA/human verification)
muse-ctl --profile muse-demo --json relogin
```

## 3. Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Subprocess non-zero exit, timeout, or cancellation |
| `2` | Argument, profile, download boundary, or security policy violation |
| `3` | Human verification / CAPTCHA required (`needs_human_verification`) |
| `4` | Blocked by readonly mode guard |
