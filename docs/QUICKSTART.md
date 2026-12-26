# Quick Start Guide

Use ChatGPT Web or Gemini Web as a local agent with Agent Bridge. Your AI stays in its web chat and uses your provider's applicable subscription allowance; Agent Bridge runs authorized local tools without a separate model API key. Quotas are provider-controlled and may be shared with other products.

Choose the [2.10.0 release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.10.0) for your platform. Each desktop package includes the CLI. Standalone CLI downloads are available on all three systems.

- **Windows x64**. Verify the detached signature and the SHA-256 of the desktop or CLI ZIP using the [Windows steps below](#install-the-windows-release-portable-zip). Install the Microsoft Visual C++ runtime (x64) system-wide, then run `.\agent-bridge.exe --version` from the extracted CLI directory.
- **macOS Apple Silicon and Ubuntu 24.04 x64**. For a standalone CLI tarball, [verify the signed downloads and archive contents](../scripts/rust/package-desktop-unix.md#verify-downloaded-cli-archives). Extract the tarball and run `./agent-bridge --version`. For the desktop ZIP or Debian package alone, verify the signature on `SHA256SUMS` and compare the package digest using `shasum -a 256` on macOS or `sha256sum` on Linux.

---

## 1. Prerequisites & Build

- **Rust toolchain.** Rust and Cargo 1.99.1 were used for Windows x86-64 MSVC qualification. The minimum supported Rust version is undetermined. Use `--locked` for both Cargo workspaces.
- **Native desktop app.** Windows build and test qualification uses the MSVC build tools and WebView2 Runtime. The platform WebViews are WKWebView on macOS and WebKitGTK on Linux. See [native qualification and limits](UNIX-PARITY.md#capability-matrix).
- **Optional browser tools:** the qualified Windows portable app ships a pinned browser bundle. The separate native Chrome CDP CLI mode uses a qualified Chrome installation; see [browser modes](#native-chrome-browser-mode-windows-macos-and-linux).

Build the single standalone CLI executable:

```sh
cargo build --locked --release -p agent-bridge
```

Verify the CLI binary:

```sh
./target/release/agent-bridge --version
./target/release/agent-bridge --help
```

---

## 2. Native Desktop Application (Tauri v2)

The native panel opens in its own window and hides to the system tray. The repository and source ZIP include its independent Cargo workspace.

```sh
cargo test --locked --manifest-path app/src-tauri/Cargo.toml
cargo build --locked --manifest-path app/src-tauri/Cargo.toml
```

An ordinary `cargo test` has no ignored tests. Tests that need resources outside the repository are compiled only behind a Cargo feature and fail if a resource is missing:

- `cargo test --locked -p agent-bridge --features qualification`: Windows-only release qualification tests with the pinned browser and native bundles (`AGENT_BRIDGE_BROWSER_BUNDLE`, `AGENT_BRIDGE_NATIVE_TEST_BUNDLE` and their manifest digests), the reviewed `search_model_context_protocol` descriptor file (`AGENT_BRIDGE_EXTENSION_TEST_DESCRIPTOR`), the WPF fixture and dedicated Virtual Desktops. It shows windows and sends synthetic input on the current session.
- `cargo test --locked -p agent-bridge-lifecycle --features low-il-specimen`: requires the approved local echo fixture, its SHA-256 and project SID, and a private scratch directory (`AB_LOW_IL_SPECIMEN`, `AB_LOW_IL_SHA256`, `AB_LOW_IL_EXPECTED_SID`, `AB_LOW_IL_SCRATCH`). The loader diagnostic checks the suspended token and observes startup. The functional echo test starts the specimen and exchanges one request.

On Windows, the workspace tests build their own static CRT probe with Rust. The probe checks that one-shot and interactive restricted commands cannot open an outside file or HKCU for writing.

Run `app/src-tauri/target/debug/agent-bridge-desktop-app` from the repository or extracted source root (append `.exe` on Windows). If you set `--target-dir` or `CARGO_TARGET_DIR`, use the `debug/` directory below that target instead. A `--release` build uses `release/`.

### Install the Windows release (portable ZIP)

1. Download `agent-bridge-<version>-windows-x64-<commit>.zip`, `SHA256SUMS` and `SHA256SUMS.sig` from the GitHub release.
2. Verify the signature with the public key committed in this repository (`licenses/agent-bridge-release-public.pem`), then the checksum, before extracting:

   ```powershell
   openssl dgst -sha256 -verify licenses/agent-bridge-release-public.pem -signature SHA256SUMS.sig SHA256SUMS
   (Get-FileHash .\agent-bridge-<version>-windows-x64-<commit>.zip -Algorithm SHA256).Hash.ToLower()
   ```

3. Extract the archive into a new, user-writable versioned directory, for example `%LOCALAPPDATA%\Programs\AgentBridge\<version>`. Do not extract over a previous version. `release-manifest.json` lists every member with its SHA-256. To use the [`terminal_admin`](WORKSTATION-MODES.md#opt-in-to-one-uac-consent-per-administrator-command) opt-in for administrator commands, extract it instead from an elevated PowerShell into a directory that only administrators can change, such as `C:\Program Files\AgentBridge\<version>`, and start it without elevation. A per-user directory returns `PROCESS_ADMIN_INSTALL_WRITABLE` for every administrator command.
4. Point the native configuration (below) at the bundled resources under `resources/automation/` and start `agent-bridge-desktop-app.exe --config <absolute-path>`.

**Update.** Extract into a new directory and quit the running application. Back up the settings, database and private `audit-history` with all writers stopped. Keep the selected automation directories in place. Run the new CLI with `manifest check <private-settings-directory> --project <absolute-project-directory>` for an existing unified selection. Add `--release <extracted-directory>` only to check that selection against those exact bundled resources. Changing the selection requires new consent. Follow the [offline migration steps](#3-directory-layout-three-disjoint-roots) if the schema changes, then update the login task and shortcut.

**Rollback.** Quit the new version. Preserve its private history separately and restore the previous history before starting an older writer. Version 2.7 can permanently discard [traced records and entries for new MCP methods](MCP-MODERNIZATION.md#trace-context-sep-414). After a schema change follow the [offline restore instructions](#3-directory-layout-three-disjoint-roots). Restore the previous task, shortcut and authorized selection. See [unified desktop](UNIFIED-DESKTOP.md).

### Managed Windows x64 installation from a signed archive

From authenticated source, use PowerShell 7.2 or later. Close the running
workstation, then pass the archive, signed checksum list and detached signature
as exact local paths. Replace the placeholders below with quoted paths.
Install and Update each require local consent.

```powershell
pwsh -NoProfile -File scripts/windows/install-release.ps1 -Action Install -Archive <desktop.zip> -Checksums <SHA256SUMS> -Signature <SHA256SUMS.sig>
pwsh -NoProfile -File scripts/windows/install-release.ps1 -Action Inspect
pwsh -NoProfile -File scripts/windows/install-release.ps1 -Action Launch
```

Use `-Action Update` with the new signed files to stage a newer release. The
managed release lives under `%LOCALAPPDATA%\Programs\AgentBridge`, so it
cannot run `terminal_admin` administrator commands. Launch uses
`%LOCALAPPDATA%\AgentBridge\workstation-app.json` and holds the installer lock
until shutdown. It checks that SQLite opens the selected physical Core file.

Use `-Action Rollback` to switch to the retained older release. Use
`-Action RollForward` to return to the exact highest accepted version.
Both commands verify signatures, file inventory, matching Core schemas
and a private database copy before requesting local consent. They preserve
the highest accepted version and change only the selected code. Back up
private data first and keep each version’s audit history separately.
The installer never restores a database, audit history or OAuth state.

Quit before `-Action Uninstall`. It removes the verified packages and retains private data and the deactivation record. Manage your login task and shortcut separately. Remove or update them before deleting a portable copy. Never register a second owner.

### Application updates

In stable desktop builds with **Settings → Application updates**, check for a newer signed release, then select **Download update** to stage the exact platform archive and its signed metadata under the owning panel’s verified private operator settings directory. Legacy attached panels cannot stage updates. Nothing is downloaded automatically, installed, restarted or elevated. Older releases without the signed update index still require manual downloads.

Open the staged folder, quit Agent Bridge normally, and verify the detached signature and archive checksum again before installation. On Windows use the authenticated managed Update instructions above, or extract a new portable directory. On macOS extract the verified application and follow local Gatekeeper policy. On Ubuntu install the verified Debian package through the package manager. Keep existing private paths, selected provider directories and compatible OAuth grants. A changed Core schema needs offline migration; a changed authorized capability selection needs fresh consent. Neither rollback nor an update restores revoked OAuth grants or rearms STOP.

#### Check a Windows setup candidate

Keep the staging directory produced by `package-desktop.py` beside the ZIP with the same basename. After signing, check the exact archive, manifest and extracted files from an authenticated checkout.

```powershell
pwsh -NoProfile -File scripts/windows/install-release.ps1 -Action VerifySetup -Archive <desktop.zip> -Checksums <SHA256SUMS> -Signature <SHA256SUMS.sig>
```

This read-only check requires [valid embedded Authenticode signatures](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature) and timestamp certificates on all Windows images. A catalog signature alone fails. Keep staging paths short enough for Windows signature verification. The 2.10.0 portable ZIP uses detached signing and does not pass this additional check.

The source-only NSIS recipe repeats the check at build time. Supply absolute paths for `AB_PWSH`, `AB_ARCHIVE`, `AB_SUMS`, `AB_SIGNATURE` and `AB_SETUP`. Set `AB_ARCHIVE_NAME` to the ZIP filename and `AB_ARCHIVE_SHA256` to its lowercase signed digest. Use the Windows compiler with `/NOCONFIG`. The embedded installer checks that same digest and requires interactive consent. Review and sign the finished installer separately before distribution. No setup executable, automatic login registration or automatic updater ships in 2.10.0.

### Run a unified native Workstation

Prepare the private state directories below, then create a versioned `workstation-app.json` with the existing workstation arguments. Launch the desktop executable with `--config <absolute-path>`. The app owns the embedded Rust runtime and uses native IPC for operator controls. Only Windows manages an optional tunnel. On macOS and Linux, keep `"tunnel": null` and see [Unix service controls](UNIX-PARITY.md#capability-matrix).

On Windows, use one current-user login task with `--background` and a foreground shortcut to the same executable and config. Close hides the window; explicit Quit stops the managed stack. Existing installations need a controlled handoff from the prior owner before this app starts. Follow [the native configuration and migration guide](UNIFIED-DESKTOP.md).

On all three systems, use [`manifest generate --portable`](WORKSTATION-MODES.md#generate-and-check-unified-v1json-locally) for a new unified Workstation. Choose `restricted-code-mode` (43 tools) for `read-only`, `workspace-write` or `full-control`, `code-mode` (43 tools) for `fully-unlocked`, or `web-code` (10 tools) for a dedicated project reader. Run `manifest check` before starting with `--unified-v1`.

On Windows, `--release <extracted-directory>` selects the existing bundled providers instead. Its Code Mode editions have 50 tools. The older 46-tool editions remain available. Keep the current manifest to keep its binding. Switching catalogues requires fresh OAuth state and consent.

### Attach to a Workstation

1. Reuse the existing Workstation or [start one with `--ui-port`](#51-prepare-the-authenticated-workstation-relay). The owner selects the project, startup profile ceiling, database, settings and OAuth roots. Use `--ui-open` only if you want the optional browser console to open automatically.
2. Keep the Workstation's stdout in an owner-private log. Its ready record contains an operator token. Create `operator-connection.json` in the native panel's configuration directory with the exact ports and absolute log path. See [the connection file and directory examples](WORKSTATION-MODES.md#attach-the-native-desktop-application).
3. Launch the native panel. Once authenticated, it shows the current mode, startup ceiling, Tasks and Approvals. Project, storage and initialization settings are disabled when an attachment is configured. Compatible restarts reuse the same SQLite database and OAuth state. Approve new OAuth enrollment or individual requests through the local operator workflow.

**Stop** requests cooperative shutdown and waits for the service ports to close. **Start** and **Restart** require a supported and validated Windows scheduled task. If the task cannot be reached or validated, **Stop** remains available when the Workstation is connected and advertises shutdown. The panel shows the pending phase immediately and reconciles the confirmed state or reports an error. [Attached lifecycle details](WORKSTATION-MODES.md#control-an-attached-workstation).

### Set up a standalone panel

Use the panel without native `workstation-app.json` or `operator-connection.json` to set up its own local gateway. Choose your project and private paths, initialize SQLite and settings, and save a mode preference. Saving **Full** or **Unlock** in standalone mode requires confirmation. The local gateway has its own Start, Restart and Stop controls. Use the attached setup above for live Workstation mode or lifecycle control.

---

## 3. Directory Layout (Three Disjoint Roots)

Agent Bridge enforces a strict separation between **code**, **private database**, and **private operator settings**:

```text
/path/to/your-project/             <- Workspace the agent is allowed to inspect or edit
/path/to/private/database/missions.sqlite   <- SQLite schema 8 database (Missions + Task Rooms)
/path/to/private/settings/         <- Operator-only settings (extensions, skills, commands, browser profiles)
/path/to/private/lifecycle/        <- Cooperative start/stop lock and session receipts
```

Create these directories before starting a Workstation relay; it canonicalizes every protected root during startup. Keep the database in its own `database/` subdirectory: putting `missions.sqlite` directly in the common private parent would make that database boundary overlap the OAuth directories and startup would be refused.

For a **new Windows installation**, create a fresh private root from an ordinary, non-elevated PowerShell console. This example refuses an existing root and applies owner/SYSTEM-only protected ACLs only to the new directories:

```powershell
$privateRoot = Join-Path $env:LOCALAPPDATA 'AgentBridgePrivate'
if (Test-Path -LiteralPath $privateRoot) { throw 'Reuse the existing configuration or choose a fresh private root' }
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$acl = [System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetSecurityDescriptorSddlForm("O:${sid}D:P(A;OICI;FA;;;${sid})(A;OICI;FA;;;SY)")
$paths = @($privateRoot) + @('database', 'settings', 'lifecycle', 'oauth-missions', 'oauth-workstation', 'automation')
foreach ($path in $paths) {
  $directory = if ($path -eq $privateRoot) { $path } else { Join-Path $privateRoot $path }
  New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null
  Set-Acl -LiteralPath $directory -AclObject $acl -ErrorAction Stop
}
```

On macOS and Linux, start in a new owner-only directory. Use a physical path under your home directory. Leave both OAuth stores empty.

```sh
private_root="$(mktemp -d "$HOME/.agent-bridge.XXXXXXXX")" || exit 1
for name in database settings lifecycle oauth-missions oauth-workstation automation; do
  mkdir -m 700 "$private_root/$name" || exit 1
done
printf '%s\n' "$private_root"
```

Substitute the chosen root for `/path/to/private` and the Windows placeholders below. For an existing installation, retain its paths, ownership and grants.

Initialize the database and private settings once. In standalone mode, the panel also offers **Initialize** in **Settings → Storage and web relay**.

```sh
agent-bridge db init /path/to/private/database/missions.sqlite
agent-bridge db inspect /path/to/private/database/missions.sqlite
agent-bridge settings init /path/to/private/settings
```

For the 2.4.0 upgrade, stop the owning gateway and confirm `db inspect` accepts the offline database. Copy the database to a private backup and compare SHA-256 digests. Run `agent-bridge db migrate` with the same database path, then check schema 8 with `db inspect`. Keep the configured path, physical database identity, settings and OAuth store. This preserves the existing catalogue and grants.

Schema 8 requires a 2.4.0-compatible binary. To roll back, stop the gateway and preserve a separate verified copy of the schema-8 file, including any new work. Restore the verified schema-7 bytes to the original file in place to retain its filesystem identity. Check its SHA-256 before restarting the previous binary and confirming its catalogue and a read-only tool call.

---

## 4. Local Coding Harness (`stdio`)

Any MCP client that speaks JSON-RPC over `stdio` (Claude Code, Codex CLI, Cursor, Windsurf, or custom harnesses) can launch `agent-bridge stdio` directly.

### Read-Only Workspace Inspection

```sh
agent-bridge stdio /path/to/private/database/missions.sqlite \
  --workspace /path/to/your-project
```

### Writable Coding Agent + Task Rooms + Skills + Extensions

```sh
agent-bridge stdio /path/to/private/database/missions.sqlite \
  --write-workspace /path/to/your-project \
  --settings /path/to/private/settings
```

### Enabling Pinned Processes or Remote HTTPS Skill Imports

Set the startup profile explicitly in the local launcher environment:

```sh
# Linux / macOS
export AGENT_BRIDGE_DESKTOP_PROFILE=full-control
export AGENT_BRIDGE_SKILL_ALLOWED_HTTPS_ORIGINS="<your-approved-https-origin>"

# PowerShell (Windows)
$env:AGENT_BRIDGE_DESKTOP_PROFILE = "full-control"
$env:AGENT_BRIDGE_SKILL_ALLOWED_HTTPS_ORIGINS = "<your-approved-https-origin>"
```

Pinned commands are defined exclusively by the operator in `<settings>/commands.json` (each entry pinned by executable path and SHA-256). This restricted provider remains in place for `stdio` and full-control workstations. A workstation started explicitly with `--profile fully-unlocked --enable-processes` uses the separate direct process provider described in [WORKSTATION-MODES.md](WORKSTATION-MODES.md).

### Show a harness in the desktop Sessions page

Each `stdio` or `serve` process is its own boot. To see its sessions in the desktop app, add `--ui-port <port> --ui-session-file <private-json-path>`. The session file must be a local absolute path, through real directories with no symbolic links or Windows reparse points, to a new `.json` file whose name has at most 128 ASCII letters, digits, `-`, `_` or `.`. Its directory must already exist, be owner-private, and neither contain nor sit inside any selected `stdio` workspace. The process then writes a loopback, token-protected session record to that owner-private file and accepts only the sessions read. Point the panel at it with an `operator-connection.json` that sets `"version": 1`, `"controlPort": <port>`, `"sessionViewOnly": true` and `"stdoutLog": "<private-json-path>"`. Launch the panel without an embedded Workstation configuration (`workstation-app.json`), which takes precedence, and restart the panel after changing `operator-connection.json`. This attachment cannot change profiles, read other operator routes or stop the process. Because the profile route is refused, the home screen shows the bridge as **Unavailable** even when the attachment works; open **Sessions** to verify it. A clean shutdown removes the session file, so a restart can reuse the same path.

---

## 5. Connecting ChatGPT Web and Gemini Web

These connections use your existing web chat, not a separate model API. Where providers keep web and local-agent allowances separate (for example Gemini Web and Antigravity), the applicable web allowance is used. Agent Bridge neither grants additional quota nor changes provider limits.

**For ChatGPT Web, use the official Secure MCP Tunnel connection.** Gemini Web continues to use the authenticated HTTPS relay. The `gemini workstation` command serves both clients; its name does not restrict it to Gemini.

| Client | Connection | Local boundary |
| --- | --- | --- |
| ChatGPT Web | **Plugins → Add custom MCP server → Connection: Tunnel** | Official `tunnel-client` forwards calls to the OAuth-protected Workstation relay. |
| Gemini Web | Custom MCP connection to `<https-workstation-origin>/mcp` | HTTPS reverse proxy forwards to the same OAuth-protected relay. |
| Local MCP harness | `stdio`, or the local mission HTTP service | No Secure MCP Tunnel account or runtime key is required. |

### 5.1 Prepare the authenticated Workstation relay

For the [first read-only task](../README.md#getting-started), point `--project` at the folder containing only `PLAN.txt`. In the example below, replace `--profile workspace-write` with `--profile read-only` and omit `--enable-task-rooms` and `--enable-settings-tools`. Keep the operator panel on loopback. Only the authenticated Workstation port belongs behind your HTTPS proxy.

Reuse an already running relay with the intended project, startup profile, private state and HTTPS origin. Do not launch a second owner against its OAuth directory. For a new installation, initialize the database and settings as described above, then start this process in its own terminal or operating-system supervisor:

```sh
agent-bridge gemini workstation \
  /path/to/private/database/missions.sqlite \
  /path/to/private/oauth-workstation \
  <https-workstation-origin> \
  18856 \
  --project /path/to/your-project \
  --profile workspace-write \
  --missions-state /path/to/private/oauth-missions \
  --missions-origin <https-missions-origin> \
  --settings-dir /path/to/private/settings \
  --lifecycle-dir /path/to/private/lifecycle \
  --enable-task-rooms \
  --enable-settings-tools \
  --ui-port 18890
```

Use absolute, disjoint private paths and distinct Missions/Workstation OAuth origins and state directories. The Workstation and operator listeners bind to `127.0.0.1` on distinct ports. Direct the owner's stdout to a private log, then attach the native panel through `operator-connection.json`. Add `--ui-open` only to open the optional local browser console.

Agent Bridge currently advertises HTTPS OAuth endpoints from `<https-workstation-origin>`. Keep that origin reachable through your chosen HTTPS reverse proxy (for example Tailscale Funnel, Cloudflare Tunnel, or a proxy you operate). **Secure MCP Tunnel can carry OAuth discovery, but it does not automatically publish the browser-facing authorization endpoint.** Keep required OAuth reachability in place when migrating an existing Gemini installation; switching ChatGPT to Tunnel does not justify removing Gemini's HTTPS route.

The tunnel example below targets this existing HTTPS relay, retaining its resource origin and OAuth grants. ChatGPT selects the tunnel ID rather than registering that URL as a public MCP connection. A different local/private upstream topology needs its own verification of advertised OAuth URLs, discovery trust and forwarding.

### 5.2 Install and configure the official Secure MCP Tunnel client

1. In [OpenAI Platform Tunnels](https://platform.openai.com/settings/organization/tunnels), create or select a tunnel. Associate it with the intended Platform organization **and the ChatGPT workspace** where the plugin will be installed.
2. Create a separate [runtime API key](https://platform.openai.com/settings/organization/api-keys) restricted to **Tunnels: Read + Use**. The person managing tunnel definitions needs Read + Manage; that administrative privilege is not needed by the running client. ChatGPT custom-MCP access is also subject to the workspace's permissions.
3. Install the supported binary from Platform or the [official `openai/tunnel-client` releases](https://github.com/openai/tunnel-client/releases/latest). Check its published provenance and use `tunnel-client --version` and `tunnel-client help quickstart` to confirm the installed CLI.

The following PowerShell example uses a dedicated profile directory and runtime state directory outside the repository. Replace the placeholder paths, tunnel ID and HTTPS origin. The flags were checked against `tunnel-client` 0.0.21; consult the installed binary's help when upgrading.

```powershell
$tunnel = 'C:\Tools\tunnel-client\tunnel-client.exe'
$tunnelRoot = 'C:\AgentBridge\private\secure-mcp-tunnel'
$profileDir = Join-Path $tunnelRoot 'profiles'
$env:TUNNEL_CLIENT_STATE_DIR = Join-Path $tunnelRoot 'state'
$origin = 'https://bridge.example.com'
$tunnelId = '<your-tunnel-id>'

# Exact HTTPS origins only: these are separate discovery/forwarding permissions.
$env:MCP_OAUTH_TRUSTED_ORIGINS = $origin
$env:HARPOON_OAUTH_FORWARD_ORIGINS = $origin
$env:HARPOON_ALLOW_PLAINTEXT_HTTP = 'false'

& $tunnel init --sample sample_mcp_with_dcr `
  --profile agent-bridge-chatgpt --profile-dir $profileDir `
  --tunnel-id $tunnelId --mcp-server-url "$origin/mcp" `
  --control-plane-api-key-ref env:AGENT_BRIDGE_TUNNEL_API_KEY `
  --health-listen-addr 127.0.0.1:0
if ($LASTEXITCODE -ne 0) { throw 'Tunnel profile creation failed' }

# Enter the runtime key locally; never paste it into a command or chat.
$runtimeKey = Read-Host 'Tunnel runtime key' -AsSecureString
try {
  $env:AGENT_BRIDGE_TUNNEL_API_KEY =
    [System.Net.NetworkCredential]::new('', $runtimeKey).Password
  & $tunnel doctor --profile agent-bridge-chatgpt --profile-dir $profileDir --explain
  if ($LASTEXITCODE -ne 0) { throw 'Tunnel validation failed' }
  & $tunnel run --profile agent-bridge-chatgpt --profile-dir $profileDir
  if ($LASTEXITCODE -ne 0) { throw 'Tunnel runtime exited with an error' }
} finally {
  Remove-Item Env:AGENT_BRIDGE_TUNNEL_API_KEY -ErrorAction SilentlyContinue
  $runtimeKey.Dispose()
}
```

`init` is a first-time operation; reuse the existing profile on later starts. Do not use `--force` to overwrite an unrelated installation. The YAML stores the environment-variable reference, not the key. A runtime key grants tunnel access; it is not a model API key or the Agent Bridge OAuth credential.

Keep all profile, state and secret material outside the shared project. Protect persistent credentials with the OS account's secret storage (for example CurrentUser DPAPI on Windows); decrypt only into the supervised child process environment. Do not use a machine-wide environment variable, a literal key in YAML, a committed `.env`, or raw HTTP/payload logging.

`run` stays in the foreground: its terminal must remain alive until an operating-system supervisor owns the process. For unattended startup, launch it through the user's Task Scheduler/service with the same private directories and process environment, and wait for its exit so supervision remains active. A launcher that starts a child and immediately exits can lose that child when an automation job closes. Verify readiness and a real tool call after the setup terminal is closed.

If using the official managed-runtime commands instead, use `runtimes connect --help`, then verify `runtimes status <alias> --json`. Supply the same `TUNNEL_CLIENT_STATE_DIR` on every lifecycle command. A successful launch alone is not proof of readiness.

### 5.3 Enroll, add the ChatGPT plugin and approve OAuth

Keep Agent Bridge and `tunnel-client` running. In a separate **interactive local terminal**, enable the ten-minute enrollment window:

```powershell
$bridge = 'C:\Tools\AgentBridge\agent-bridge.exe'
$oauthState = 'C:\AgentBridge\private\oauth-workstation'
$origin = 'https://bridge.example.com'
& $bridge oauth enroll $oauthState $origin workstation
```

Type `APPROVE` at the local prompt. This permits registration temporarily; it does not approve an individual client request.

In [ChatGPT Plugins](https://chatgpt.com/plugins):

1. Select **+ → Add custom MCP server**.
2. Enter a recognizable name, such as **Agent Bridge**.
3. Under **Connection**, choose **Tunnel** and select your tunnel (or enter its ID). Use the tunnel connection, not the public URL connection.
4. Configure OAuth authentication with the server's discovery flow, review the permission notice and choose **Create as a plugin**.
5. When the authorization flow is pending, inspect and approve the exact request locally:

```powershell
& $bridge oauth requests $oauthState $origin workstation
& $bridge oauth approve $oauthState $origin workstation '<request-id>' '<exact-callback-from-the-ChatGPT-interface>'
```

Compare the callback with the actual ChatGPT connection interface; do not guess it or accept a callback supplied only by a remote tool request. Requests from the same connector share this callback, so also match the request ID with the authorization page. The local prompt shows the client, resource, scope and expiry. Type `APPROVE` for that single request, then finish the browser authorization flow. The native Tauri **Approvals** view can perform the corresponding local operation.

### 5.4 Verify actual tools and retain the authorization

Confirm the Tunnel client's reported loopback health URL shows readiness and active polling. An unauthenticated `/mcp` probe returning **401** is expected for this OAuth-protected server; metadata discovery should still succeed.

Then select the new plugin in a ChatGPT conversation and request:

```text
Use Agent Bridge. Call desktop_policy_status, then desktop_read_file
with path="README.md", offset=0 and length=3.
Report the actual returned text and SHA-256, and whether observation_id is present.
Do not use a terminal or another plugin.
```

Choose an existing text file relative to the selected project. For authenticated ChatGPT Workstation file reads, the business text field is `file_content`; Gemini retains `content`. The outer MCP content envelope is unchanged. A displayed `{}` is a failed native-read check even if a shell fallback can read the file.

If write access is intended, use one dedicated disposable project file: read it, rewrite it with the returned single-use `observation_id`, then reread and compare the bytes/hash. Test direct processes separately only when the server was explicitly started with `--profile fully-unlocked --enable-processes`. This verifies the requested capabilities without treating installation or catalogue discovery as a successful tool call.

Mode changes in the attached Tauri panel stay within the startup ceiling and preserve the listener, OAuth state and existing grants. They do **not** require OAuth approval at every click. Keep the same state on a compatible restart. A different project identity, origin, startup authority, enabled tool catalogue or protected settings can require a **new owner-private OAuth state and fresh authorization**; never delete or alter the scope seal to force reuse. See [WORKSTATION-MODES.md](WORKSTATION-MODES.md).

| Symptom | Check |
| --- | --- |
| Tunnel absent in ChatGPT | Correct ChatGPT workspace association and the operator's Tunnels Read + Use permission. |
| Runtime starts but calls fail | Keep the supervisor alive; inspect readiness, polling and `doctor --explain` with the same profile/state. |
| Registration returns 403 | Open a new local enrollment window and retry registration; do not reset OAuth state. |
| OAuth browser step fails | Verify the advertised authorization endpoint is reachable and approve only the exact pending callback. |
| Native file result is `{}` | Use a current Agent Bridge build and test `desktop_read_file` itself; a process-based fallback does not prove the native path. |

<a id="optional-isolated-chatgpt-cimd-pilot"></a>
<a id="optional-isolated-cimd-pilot"></a>

### Connect a pinned CIMD client

Keep the current DCR listener and tunnel running. Create a separate `gemini workstation` listener with its own HTTPS origin, loopback port, empty owner-private OAuth state, database, settings and lifecycle directories. Start with a disposable project. Check the tunnel routing yourself. Agent Bridge compares the declared DCR origin with the CIMD issuer and cannot detect DNS or tunnel aliases.

**Choose the access before connecting.**

- For the original read-only pilot, use `--profile read-only --cimd-separate-from <https-existing-dcr-origin>`. This defaults to the [ChatGPT document](https://chatgpt.com/oauth/client.json) and its stable callback. Add `--cimd-client <https-document> <exact-callback>` for a different pair.
- For a unified Workstation on Windows, macOS or Linux, [generate and check a new manifest](WORKSTATION-MODES.md#generate-and-check-unified-v1json-locally). Match the edition to the startup profile. Start with `--file-scope workspace`. The listener requires `--unified-v1`, `--cimd-separate-from` and an explicit `--cimd-client` with an HTTPS callback.
- **Fully Unlocked can run programs with your operating system account's permissions.** Selecting `--edition code-mode --file-scope os-user` during generation and `--profile fully-unlocked` at startup also lets file tools reach personal files outside the project. Lowering the live profile restores the workspace boundary for these tools. Use new OAuth state and fresh consent for any change of client, callback, startup profile or manifest.

For [Claude](https://claude.ai/oauth/mcp-oauth-client-metadata), use the following options with the unified listener. Replace the example DCR origin with your existing one.

```text
--unified-v1 --cimd-separate-from https://dcr.example.org --cimd-client https://claude.ai/oauth/mcp-oauth-client-metadata https://claude.ai/api/mcp/auth_callback
```

1. Enable the ten-minute enrollment window on the new issuer. In [Claude Connectors](https://claude.ai/customize/connectors), add its HTTPS `/mcp` URL and select Claude's OAuth client (CIMD).
2. Compare the **full request ID** on the authorization page with the local approval request. Check the client document URL, resource, maximum profile, file scope and tool contract. The client supplies its own display name.
3. Paste the exact callback `https://claude.ai/api/mcp/auth_callback`. Approve only the matching request, then refresh the same authorization page. For a 43- or 50-tool connection, check the profile in `agent_bridge_status` and file scope in `desktop_policy_status`. The ten-tool Web Code reader reports `access: project-read` and its read limits.

Only public clients offering `none` with `S256` PKCE qualify. During enrollment a mismatched callback returns HTTP 400 without a redirect or document fetch. HTTP 503 can indicate an unavailable document for a matching callback. This issuer rejects DCR, client secrets and JWT assertions. The advertised HTTPS OAuth endpoints must be independently reachable even with a Secure MCP Tunnel.

For [local Antigravity clients](https://antigravity.google/docs/mcp/), use `--cimd-client https://antigravity.google/oauth/client-metadata.json https://antigravity.google/oauth-callback`. This pair excludes Remote Agents.

Local tests used public ChatGPT, Claude and Antigravity documents. Hosted sign-in with unified access remains unverified. Keep Gemini Web on DCR until its own document and exact app-specific callback are verified. See [client restrictions](ARCHITECTURE.md#any-client-oauth-trust-boundary).

### 5.5 Gemini Web and optional Missions-only connections

Gemini Web uses the same authenticated Workstation relay at `<https-workstation-origin>/mcp`. Keep its existing connection and grants when migrating ChatGPT to Secure MCP Tunnel. For a new Gemini connection, open enrollment, add that URL in Gemini's custom connection interface, and approve the exact Gemini callback with the same `oauth requests` / `oauth approve` workflow.

For a separate Missions-only relay, keep its audience, origin and state distinct:

```sh
agent-bridge gemini serve \
  /path/to/private/database/missions.sqlite \
  /path/to/private/oauth-missions \
  <https-missions-origin> \
  18855
```

Polling is the default on this listener. Append `--mission-webhooks` to opt into [signed HTTPS delivery](MCP-MODERNIZATION.md#signed-mission-webhooks) on Windows, macOS or Linux. Eligible OAuth clients can also [resume tasks and answer confirmations](MCP-MODERNIZATION.md#mission-tasks-and-confirmations).

Use audience `missions` for its local OAuth commands. Verify `agent_bridge_status` for that service; use `desktop_policy_status` for a Workstation connection.

The unauthenticated `agent-bridge start` / `serve` mission HTTP listener is local-only and is not the upstream for this Web connection guide. Local MCP clients can continue using it without a tunnel.

For coordinating existing Mission subtasks with already-filed ChatGPT Web or Gemini Web worker threads from a trusted local Codex session (without changing the selected catalogue, OAuth, or SQLite schema), see [Web Worker Dispatch (Codex Coordination)](WEB-DISPATCH.md) and [`skills/agent-bridge-web-dispatch/SKILL.md`](../skills/agent-bridge-web-dispatch/SKILL.md).

### Connect a local MCP client (Claude Code, Codex)

1. Open the 10-minute enrollment window. In the desktop app under **Approvals** → **Web connections**, click **Allow new (10 min)**, or run `agent-bridge oauth enroll <private-oauth-state> <https-workstation-origin> workstation`.
2. Add the server and start authentication in your client:
   - Claude Code: run `claude mcp add --transport http agent-bridge <https-workstation-origin>/mcp`, then run `/mcp` in a session to authenticate.
   - Codex: run `codex mcp add agent-bridge --url <https-workstation-origin>/mcp`, then run `codex mcp login agent-bridge`.
3. The client registers as a public client and opens the authorization page in your browser, which states that local approval is required.
4. In **Approvals** → **Web connections** (or via `agent-bridge oauth requests` and `agent-bridge oauth approve`), verify the client name (`Codex`, `Claude` or `Antigravity`, otherwise `Client`), the `client_id` (`client_...`), the request ID shown on the authorization page, and the callback. Paste the exact callback (the decoded `redirect_uri` parameter from the authorization URL, for example `http://localhost:PORT/callback`), then click **Approve connection**. The client declares this name itself at registration, so it does not prove which app is asking: the pasted callback is what binds the approval.
5. Refresh the browser page, which returns to the client's loopback callback.
6. If the client loses its registration, reopen the enrollment window.

A public client refresh token changes on each use, and reusing an old token revokes access and requires a new approval.

### 5.6 Other local and read-only modes

The strict four-tool project reader remains available with its own origin and state:

```sh
agent-bridge gemini project-read \
  /path/to/private/database/missions.sqlite \
  /path/to/private/oauth-project-read \
  <https-readonly-origin> \
  18857 \
  --read-project /path/to/your-project \
  --missions-state /path/to/private/oauth-missions \
  --missions-origin <https-missions-origin> \
  --settings-dir /path/to/private/settings \
  --lifecycle-dir /path/to/private/lifecycle
```

Local-only mission HTTP clients can use the separate lifecycle service:

```sh
agent-bridge start \
  --state-dir /path/to/private/lifecycle \
  --database /path/to/private/database/missions.sqlite \
  --port 18855

agent-bridge stop --state-dir /path/to/private/lifecycle
```

Scripts can capture the JSON receipt from `start` on Windows, macOS and Linux. The service keeps running after the command exits. Use `stop` with the same state directory to shut down the local Missions service. The OAuth Missions relay needs a separate port and `gemini workstation` has its own shutdown controls.

### Official references

- [OpenAI Secure MCP Tunnel: setup, workspace association, ChatGPT UI and OAuth boundary](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels)
- [Official tunnel-client onboarding](https://github.com/openai/tunnel-client/blob/master/docs/onboarding.md)
- [Official tunnel-client configuration](https://github.com/openai/tunnel-client/blob/master/docs/configuration.md)
- [Official tunnel-client permission model](https://github.com/openai/tunnel-client/blob/master/docs/permissions.md)

---

## 6. Optional Local Opt-In Modes

### Native Chrome Browser Mode (Windows, macOS and Linux)

Attach the Rust-only Chrome provider over private inherited stdio CDP pipes (mutually exclusive with `--local-doc-page` and `--local-learn-url`):

```sh
agent-bridge stdio /path/to/private/database/missions.sqlite \
  --write-workspace /path/to/your-project \
  --settings /path/to/private/settings \
  --local-chrome-page path/to/page.html
```

- `--local-learn-url` and the optional `--local-chrome-origin https://learn.microsoft.com` for Chrome page mode are deprecated in 2.x and reserved for removal in 3.0.0.
- Ephemeral private profiles are created and cleaned up automatically when `profile_id` is omitted.
- When `--settings` is provided, agents can also manage isolated persistent profiles under `<settings>/mcp-browser-profiles` via `profile_id`, `list_profiles`, and `delete_profile`.

### Read-Only Documentary Chrome Reader

```sh
agent-bridge stdio /path/to/private/database/missions.sqlite \
  --workspace /path/to/your-project \
  --local-doc-page README.md
```

Interactive Chrome uses private inherited handles on Windows and descriptors 3/4 on Unix. The separate documentary reader uses a bounded native document-rendering path. Ordinary browsing grants no file transfers. Only the [locally approved walkthrough](TOOLS.md#native-chrome-cli) permits the selected witness and a new download. See [Unix requirements](UNIX-PARITY.md#native-chrome) for browser and project checks.

### Dedicated Work-Window Inspection (Windows)

Requires an existing dedicated Windows desktop and an interactive local Yes/No dialog (defaulting to **No**):

```sh
agent-bridge stdio /path/to/private/database/missions.sqlite \
  --workspace /path/to/your-project \
  --local-window-read <desktop-name> <absolute-exe-path> <window-class> <exact-window-title>
```

---

### Scoped Work-Window Inspection (macOS and Linux X11)

Use the same four local selection arguments, with `macos` or `x11:<display>` as the backend. The selected application must already be in the foreground, and an interactive local consent dialog must be accepted. macOS requires Accessibility permission granted through system settings; Linux requires a local X11 session with XRes 1.2. Wayland, remote X11 and headless sessions are refused.

```sh
agent-bridge stdio /path/to/private/database/missions.sqlite \
  --workspace /path/to/your-project \
  --local-window-read macos \
  /System/Applications/TextEdit.app/Contents/MacOS/TextEdit \
  com.apple.TextEdit "Notes.txt"

agent-bridge stdio /path/to/private/database/missions.sqlite \
  --workspace /path/to/your-project \
  --local-window-read x11:0 /physical/path/to/app WMClassExact "Exact title"
```

Replace every criterion with the exact identity of the window you selected. Linux snapshots describe X11 child windows; they do not claim a complete accessibility tree. macOS screenshots are unavailable. Detailed actions, capture prerequisites and revocation behavior are in [UNIX-PARITY.md](UNIX-PARITY.md).

---

## 7. Operator Extension Administration & Outbound OAuth 2.1

Remote/Web agents calling `desktop_mcp_manage` with mutating actions (`add`, `remove`, `enable`, `disable`, `set_oauth`, `auth_start`, `auth_status`, `auth_disconnect`, `refresh`) **only queue a typed proposal** in `<settings>/.extensions-admin.json`. Review and decide locally:

```sh
agent-bridge extensions import   /path/to/private/settings <mcp-json-path> [--inherit-path <stdio-server>]...
agent-bridge extensions requests /path/to/private/settings
agent-bridge extensions request  /path/to/private/settings <request-id>
agent-bridge extensions approve  /path/to/private/settings <request-id>
agent-bridge extensions approve  /path/to/private/settings <request-id> <request-id>...
agent-bridge extensions refuse   /path/to/private/settings <request-id>
agent-bridge extensions refresh-check /path/to/private/settings <mcp_docs|microsoft_learn|stdio-server>
agent-bridge extensions describe /path/to/private/settings <server> <tool>
agent-bridge extensions compact  /path/to/private/settings
agent-bridge extensions forget-absent /path/to/private/settings <server-name>
```

Several ids approve the pending `add` and `add_stdio` proposals of one `extensions import` together (its `approve_together` list): one terminal confirmation, one journal change.

When `auth_start` is approved locally, Agent Bridge runs a standard **OAuth 2.1 PKCE S256** flow over a temporary `127.0.0.1` callback listener and protects the token using **Windows DPAPI**, **macOS Keychain**, or **Linux Secret Service**. Authorization fails closed if the required OS secret storage is unavailable.

---

## 8. Importing Historical Task Room Snapshots

```sh
agent-bridge import /path/to/private/database/missions.sqlite /path/to/snapshot.json
```

Imported missions stay `blocked` with `actor_context_handle="legacy-import"` and read-only historical steps/events; they never auto-execute or replay side effects.

---

## 9. Local Operator Console (`agent-bridge ui`)

Agent Bridge includes an embedded, zero-dependency local web console compiled directly into the Rust binary (no Node.js, no Electron, no external CDNs). It binds exclusively to `127.0.0.1` and enforces a per-session 256-bit token plus strict `Host`, `Origin`, `Sec-Fetch-Site`, and `Content-Security-Policy` headers.

```sh
agent-bridge ui \
  --port 18890 \
  --database /path/to/private/database/missions.sqlite \
  --settings-dir /path/to/private/settings \
  --oauth-state /path/to/private/oauth-workstation \
  --oauth-origin <https-workstation-origin> \
  --oauth-audience workstation \
  --project /path/to/your-project \
  --open
```

All flags are optional. Run `agent-bridge ui --open` for a quick diagnostics & quickstart view, or attach any combination of `--database`, `--settings-dir`, `--oauth-*`, and `--project` to manage:

- **Overview & Quickstart:** live counts and copy-ready CLI commands pre-filled with your local paths.
- **Missions & Task Rooms:** read-only SQLite schema 8 inspection (secret context handles are strictly redacted).
- **OAuth 2.1 Approvals:** open a 10-minute enrollment window or approve individual pending OAuth requests (ChatGPT, Gemini, or generic AI clients) after pasting the exact callback URI from the client UI.
- **Extensions & Skills:** review and approve/refuse queued `desktop_mcp_manage` proposals, inspect outbound OAuth metadata (never secret values), and inspect or roll back documentary skills.
- **Profiles & Diagnostics:** OS capability matrix, security guard verification, isolated Chrome profiles, and workspace access boundaries.

### Keep the console attached to the workstation

Add `--ui-port 18890` to the Workstation command to enable the operator listener for either panel. Add `--ui-open` to open the browser console automatically. Both attached surfaces show the same live profile and stay connected while modes change. Start at the maximum authority you intend to allow. The panel cannot exceed it. Direct shells require `--profile fully-unlocked` at startup. Legacy connections also require `--enable-processes`. Unified connections apply the selected catalogue and local policy. A successful downgrade below fully-unlocked stops its owned direct processes before the new mode is reported.

Use a new OAuth state directory when widening the startup authority; retain the old one for rollback and re-enroll the exact client against the new state. Mode changes made inside the startup ceiling do not require re-pairing. The complete command, mode matrix and shell examples are in [WORKSTATION-MODES.md](WORKSTATION-MODES.md).

### See connected AI sessions

In the desktop app, open **Sessions**. The client list is filled by an embedded or attached Workstation, or by a `stdio` or `serve` process attached as described in [Show a harness in the desktop Sessions page](#show-a-harness-in-the-desktop-sessions-page); the standalone panel alone shows only stored mission contexts. Bridge lists AI clients that are live (a request in progress or one in the last 120 seconds), clients seen earlier in this boot, and stored mission contexts that still hold an active or blocked mission. Select a session to see its missions, subtasks, commands and recent tool calls. Commands list process sessions with a fixed process label such as `git-version` or `project-program`, or `Process`; a one-shot `agent_bridge_project_command` appears only under recent tool calls, which show the tool name. The Rust snapshot also carries display-only command IDs. Tool arguments, output and tokens are not shown, but mission goals and subtask titles are displayed as written, truncated to 200 characters and not redacted. Only successful replies count as activity: unverified, refused or failed requests do not create or refresh sessions.

Two OAuth grants for one app can share a client label and catalogue. Use the
boot and session IDs in audit records to distinguish their activity. Token
refresh preserves the current session. Revocation blocks further calls.
Earlier sessions stay in memory until eviction or restart.

### Diagnose Gemini Web approvals and tool quota

In the desktop app, open **Settings > Diagnostics and skills** to see the MCP request
log summary and the 20 most recent records, newest first. An embedded desktop
workstation shows the audit without an operator listener.

Read `mcp_request_audit` from `GET /api/diagnostics` on the workstation's
authenticated local operator listener. Use the port from `--ui-port` and the
token from the current private `ui_url` startup record. For example, in
PowerShell 7 with `--ui-port 18890`:

```powershell
$operatorToken = Read-Host 'Local operator token' -MaskInput
try {
    $headers = @{ 'X-Agent-Bridge-Token' = $operatorToken }
    $audit = (Invoke-RestMethod 'http://127.0.0.1:18890/api/diagnostics' -Headers $headers).mcp_request_audit
    $audit | ConvertTo-Json -Depth 6
} finally {
    Remove-Variable operatorToken, headers -ErrorAction SilentlyContinue
}
```

Each Workstation snapshot covers its own `/mcp` route in unified or legacy OAuth mode.
For `stdio`, `serve`, `start`, `gemini serve` or `gemini project-read`, append
`--ui-port <unused-port> --ui-audit-file <private-directory>/audit-view.json`.
Choose a port distinct from MCP. Choose a new file in an existing owner-only
directory outside both the shared project and the lifecycle state directory.
Use the token from its private `ui_url` with the same header and port as above.
This separate loopback port exposes only authenticated `GET /api/diagnostics`.
It reports the live ring and history availability and loss counters. It cannot read
another listener's archive. The descriptor disappears on clean shutdown. On Windows,
read it with delete sharing enabled. Keep its contents out of reports and chat.

`--ui-session-file` still exposes only sessions. Choose one view per listener.
A standalone `agent-bridge ui` has no request audit. Local HTTP groups callers in
one anonymous session. Its requests cannot identify a provider or an individual agent.

1. Read a baseline snapshot. Note `boot_id`, the latest `sequence`, and the
   counters `evicted`, `evicted_verified`, and `evicted_unverified`. Ask Gemini
   once to call only `agent_bridge_status` with `{}`. This tool reads status
   without changing workstation or mission state.
2. If Gemini displays an **Allow once** card, note the time and approve only
   if you intend that call. The card belongs to the client. After approval,
   look for a new `tools/call` record for `agent_bridge_status`.
3. If Gemini reports **0 remaining**, stop the attempt and read diagnostics
   again. With the same `boot_id`, no intervening eviction, and `in_flight`
   at zero, an unchanged sequence in an isolated probe means no MCP request
   reached Agent Bridge. The client message identifies the quota. A missing
   record alone can also mean an approval is waiting or the transport failed.
   Check new rows even when `provider` is null or `method` is `other`, since
   early refusals can precede authentication or body inspection. A nonzero
   `in_flight` count means the snapshot still has unfinished requests.
4. A matching record proves the request reached Agent Bridge. `http_refusal`
   with `429` and `request_limit` identifies the server's own rate limit.
   `jsonrpc_error` reports a protocol or dispatch error. `tool_error` reports
   `result.isError: true`, which can arrive with HTTP `200`. `success` with
   HTTP `200` on `agent_bridge_status` confirms the status call completed.
   `request_interrupted` with HTTP `500` records a worker failure. A null
   status records cancellation before the handler returned a response.

Use `provider`, `client_id_sha256`, and `catalogue_sha256` to match discovery
(`initialize` or `server/discover`), `tools/list`, and `tools/call` for the
same verified client and tool view. When comparing repeated approval cards,
those fields show whether the completed requests used the same registration
and catalogue. An unverified request has null identity fields. The in-memory
snapshot retains up to 2,048 completed requests from the past 24 hours, with
separate quotas of 1,792 verified and 256 unverified records. When a group is
full, a new record replaces its oldest entry. Expired entries are removed on the
next read or insertion. `evicted_verified` and `evicted_unverified` count both
capacity and age evictions since startup. `evicted` is their sum. A restart
starts a new boot ID, sequence and counters. The audit stores allowlisted method
and tool names, completion time, elapsed milliseconds and error codes. A request
with a valid W3C `traceparent` in `params._meta` also records its `trace_id`.
It omits credentials, request arguments, results, `baggage`, and mission handles.

Use `boot_id/sequence` to correlate a live request with a retained record. The
desktop also shows public session, context and mission IDs when available. For
retained records, use `agent-bridge audit recent <private-settings-directory>`
or `agent-bridge audit usage <private-settings-directory>`. Filter with
`--boot-id`, `--session-id`, `--client-hash` or `--mission-id`. Use the Missions
OAuth state directory for `gemini serve`. Local HTTP has no disk archive.

Requests queue audit records without waiting for the disk. The background writer
retries a busy file lock for about three seconds per pending batch. At shutdown
it keeps the shorter retry limit per batch. Queue overflow, prolonged contention
and disk errors can still cause losses. Check the live loss count. Persisting
that count requires a successful write.

Usage groups separate boots, sessions, clients, catalogues and methods. Bytes
measure MCP traffic. Provider tokens and billed cost are unknown for that traffic.
The Windows Missions panel can show the last provider token counter for a completed
local review when the ephemeral thread and turn match. It stays in memory, outside
the mission summary. The separate [Code Mode dashboard](WORKSTATION-MODES.md#check-code-mode-usage)
estimates tool context locally. It does not report provider charges.

If the quota prevents the assigned agent from continuing, the attached
mission owner can release the subtask through an already authorized client.
Read the latest subtask revision, then call `agent_bridge_mission_subtask_update`
with that `if_revision`, `status: "blocked"`, a nonblank `summary` giving the
reason (up to 4,096 UTF-16 code units), and a fresh `idempotency_key`. When the
owner releases another context's `in_progress` subtask, the status becomes
`blocked` and the assignment is cleared. The previous `summary` is preserved
and the reason is stored separately as `release_reason`. Reassignment preserves
both fields, and later assignee updates can replace `summary` while keeping the
last `release_reason`. Use the returned revision for a separate
`agent_bridge_mission_subtask_assign` to an attached context.
Have that context read the mission and its last checkpoint before continuing.
Existing OAuth grants and local approvals still apply to the handoff.
