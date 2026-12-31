# Live Workstation Modes and Direct Processes

The native Tauri v2 application can own an embedded Rust workstation and control it through native IPC, using the same live state as MCP without a second operator HTTP port. An attached-panel configuration remains available for an externally owned workstation through its private IPv4 loopback API. In both live paths the four mode buttons change active permissions within the startup ceiling without resetting OAuth. The browser operator console and standalone local gateway remain optional operating paths.

## Run a unified native workstation

Configure `workstation-app.json` and launch the desktop executable with its absolute `--config` path. The app owns the backend and optional tunnel, provides serialized Start/Stop/Restart, hides on window close and stops the managed stack on explicit Quit. One login task can launch the same executable with `--background`.

The permanent MCP/OAuth listener remains on the configured port. The native interface does not use `--ui-port` or an operator token. A present invalid native configuration reports an error and never selects another database or a legacy fallback. See [the complete native configuration and migration guide](UNIFIED-DESKTOP.md).

## Attach the native desktop application

Build the desktop application's independent Cargo workspace:

```sh
cargo test --locked --offline --manifest-path app/src-tauri/Cargo.toml
cargo build --locked --offline --release --manifest-path app/src-tauri/Cargo.toml
```

Start the workstation with `--ui-port` to enable its private control API. `--ui-open` opens the browser console and is not required by the desktop application. Keep the service's stdout in an owner-controlled local log. In the desktop app's configuration directory, create `operator-connection.json`:

```json
{
  "version": 1,
  "controlPort": 18890,
  "gatewayPort": 18856,
  "stdoutLog": "/absolute/private/path/workstation.stdout.log"
}
```

Use an absolute path on the host, with JSON escaping or forward slashes for Windows paths. The configuration directory is `%LOCALAPPDATA%/AgentBridge` on Windows, `~/Library/Application Support/AgentBridge` on macOS, or `$XDG_DATA_HOME/agent-bridge` on Linux (`~/.agent-bridge` when XDG_DATA_HOME is unset).

Launch `agent-bridge-desktop-app` from the independent workspace's `app/src-tauri/target/release/` by default, or from `release/` under your custom target directory. Add `.exe` on Windows. Its native Rust backend reads only the bounded tail of the explicitly configured log, validates the workstation's operator ready record and contacts `127.0.0.1` on the configured port. The connection file contains no token. The per-process control token remains in the Rust backend; it is not sent through Tauri IPC to JavaScript or stored in panel preferences.

The panel displays the confirmed active mode and the session's startup ceiling. A mode change within that ceiling takes one click. Modes above the ceiling, disconnected controls and duplicate in-flight changes are disabled. A failed change does not display a new mode as applied.

The attached panel uses the running service for missions, approvals, skills and diagnostics. Its lifecycle buttons and tray actions follow the authenticated service capabilities and the configured startup supervisor. Initialization and runtime path settings remain unavailable while attached. Quitting the desktop app leaves the external service running; hiding the window leaves its tray icon available. Stop leaves the desktop application open. If the connection file is invalid or the service is unavailable, the panel reports that state and does not fall back to an unrelated local gateway.

Keep the log private because the original operator ready record contains a bearer token. Only configure logs and connection files controlled by the local operator. A workstation restart rotates that token; the native backend reads the latest matching record from the configured log. Update the explicit log path when deployment switches to a different log file.

### Control an attached workstation

The version 1 connection file above remains valid without a supervisor. It can stop a connected Workstation that advertises cooperative shutdown. Use the external launcher to start the Workstation again. Older Workstation builds without that capability have no attached lifecycle controls.

On Windows, an existing scheduled task can provide explicit start and restart ownership. Add its exact local task path to the same connection file:

```json
{
  "version": 1,
  "controlPort": 18890,
  "gatewayPort": 18856,
  "stdoutLog": "/absolute/private/path/workstation.stdout.log",
  "supervisor": {
    "kind": "windows-task",
    "taskName": "\\AgentBridge-Workstation"
  }
}
```

Replace the example task name with the existing task that launches this workstation and writes the configured log. The task must be enabled, belong to the current Windows user, use least privilege, allow on-demand starts and ignore duplicate instances. The desktop application validates these conditions through Task Scheduler before enabling the corresponding action. It does not create or rewrite the task.

On Linux or macOS, replace the example `supervisor` object with one of these values. The service must already launch this workstation in the foreground and write the configured private log.

| Platform | Value of `supervisor` | Required setup |
| --- | --- | --- |
| Linux | `{"kind":"systemd-user","unit":"agent-bridge.service"}` | An existing `systemctl --user` service with the exact unit ID, manual starts allowed, the default user, `Restart=no` and `RemainAfterExit=no`. Forced restart statuses, activation triggers, success or failure handlers, upholding units and pending reloads disable panel starts. |
| macOS | `{"kind":"launchd-gui","label":"org.example.agent-bridge"}` | A loaded GUI LaunchAgent with an owner-controlled `~/Library/LaunchAgents/<label>.plist`. Set `Label` and `ProgramArguments` with an absolute executable. Omit `KeepAlive`, `RunAtLoad` and `Disabled` or set them to false. Other supported keys are `WorkingDirectory`, `EnvironmentVariables`, `StandardOutPath`, `StandardErrorPath` and `ProcessType`. |

Use a literal name up to 255 ASCII bytes. Each dot-separated part starts with a letter or digit and may also contain hyphens or underscores. The panel derives the user from the process credentials and rejects root or mismatched credentials. It never installs, enables, reloads or edits services. On macOS it cross-checks the plist against the live agent in `gui/<uid>`. An unrecognized `launchctl print` format disables Start and Restart. Each manager call has a two-second timeout and a 64 KiB output limit.

| Connection and runtime state | Available lifecycle actions |
| --- | --- |
| Authenticated session with cooperative shutdown and a validated supervisor in the Running state | Stop and Restart |
| Authenticated session with cooperative shutdown and an absent, unsupported, inaccessible or unvalidated supervisor | Stop |
| Authenticated session with cooperative shutdown and a validated supervisor outside the Running state | Stop |
| Disconnected service, validated supervisor in the Ready state and both service ports free | Start |
| Authenticated session without cooperative shutdown | Use the external owner |
| A lifecycle action is pending | Wait for confirmation or an error. Other lifecycle, mode and settings changes are disabled. |

Stop uses the authenticated operator API and waits for both configured ports to close after the service acknowledges the request. Restart also waits for the supervisor to become Ready before requesting a start. Unix starts use `systemctl --user start` or `launchctl kickstart` without a forced restart. The panel never signals the service. Start and Restart confirm success only if the supervisor reports Running both before and after the panel authenticates the new session and checks the MCP endpoint. A late or failed check cannot trigger another launch.

The panel displays **Starting**, **Stopping** or **Restarting** as soon as an action begins. It reconciles the result against the current backend state, refreshes on failure and suppresses stale responses. A timeout reports the unresolved operation so the operator can check the service or startup owner.

**Starting or restarting uses the supervisor's configured startup profile.** A lower active mode chosen for the previous process is not preserved automatically. Reusing the same OAuth state and startup authority keeps the existing grants; the local operator token rotates with the process. A live mode change within the startup ceiling does not restart the service.

### Windows OAuth ownership after process exit

The Windows OAuth store keeps its newly created `running.lock` marker open with `FILE_FLAG_DELETE_ON_CLOSE`. Windows removes that exact file object when its last handle closes, including process termination that skips Rust destructors. The writer lock remains held until the gate closes during normal cleanup. Cooperative Stop remains the preferred way to drain admitted work before exiting.

This applies only when creating a new marker. A pre-existing marker still blocks startup; the service does not guess its owner or delete it automatically. Markers retained by an older build or an uncertain failure require targeted local recovery after proving the prior owner has exited and obtaining exclusive access to the writer lock. Keep OAuth data, grants and authority seals intact.

Readers inspecting the live marker must share delete access. Kernel failure or power loss is outside this process-exit guarantee. Unix marker lifetime is unchanged.

### Unix OAuth ownership during restart

On Linux and macOS, a clean stop explicitly releases the writer lock on `oauth-rust.lock`. A child between `fork` and `exec` can still hold a copy of the file descriptor without delaying a restart. Only the acquiring process releases the lock and removes its matching `running.lock` marker. A crash or unexpected marker still blocks startup. Verify the previous owner's exit and exclusive access before recovery.

### Review connection and extension requests

The native Approvals screen supports local enrollment and approval of incoming ChatGPT or Gemini OAuth requests. Review the client, match the request ID with the authorization page and paste its exact callback before approving. Callback drafts remain in memory across automatic refreshes and are cleared after approval or when their request disappears.

For an attached workstation, the same screen shows each extension request's HTTP endpoint and complete JSON proposal. For an `add_stdio` proposal without an HTTP endpoint, the native Endpoint field reads `Not configured`. The executable and pin appear in the proposal JSON. The embedded console also shows the executable in the Endpoint field. Approve requires acknowledging that exact proposal; Refuse is a separate explicit action. Both interfaces decide one request at a time. Grouped import approval is available through the local CLI only. Duplicate decisions are disabled while a decision is being processed.

An extension OAuth authorization can remain pending after the local decision is accepted. Its status is refreshed without resubmitting the decision, and durable approval is shown only after the provider flow completes. An authorization page opens only when the operator clicks its button. The URL must use HTTPS or literal loopback HTTP; only the default browser is allowed by the Tauri URL permission. The application does not automatically open that page or log its authorization URL.

## Start with a deliberate authority ceiling

```sh
agent-bridge gemini workstation \
  /path/to/private/database/missions.sqlite \
  /path/to/private/oauth-workstation-unlocked \
  <https-workstation-origin> \
  18856 \
  --project /path/to/your-project \
  --profile fully-unlocked \
  --missions-state /path/to/private/oauth-missions \
  --missions-origin <https-missions-origin> \
  --settings-dir /path/to/private/settings \
  --lifecycle-dir /path/to/private/lifecycle \
  --enable-processes \
  --enable-task-rooms \
  --enable-settings-tools \
  --ui-port 18890
```

The UI binds only to `127.0.0.1`. The process prints its local token URL. Add `--ui-open` to open the optional console in the operator's default browser. Keep this URL private and keep the UI port out of public tunnel configuration. The public relay continues to expose the authenticated MCP endpoint on its separate port.

The startup profile is the maximum available mode. `--ui-open` requires `--ui-port`; the UI and MCP ports must differ. Port `0` requests an ephemeral UI port for local tooling.

| Active mode | Files and local capabilities | Processes |
| --- | --- | --- |
| `read-only` | Restricted web project reads; mutations rejected. Explicitly approved inspection capabilities keep their own target restrictions. | Rejected |
| `workspace-write` | Workspace file mutations and explicitly enabled local capability families | Rejected |
| `full-control` | Full-control capability admission, including separately approved extensions and allowed remote skill sources | Restricted provider for a full-control startup; pinned project diagnostic remains available for an unlocked startup |
| `fully-unlocked` | Full-control capability admission; workspace file tools retain their confinement and observation rules | Direct provider for a `fully-unlocked` startup. Legacy Workstation also requires `--enable-processes`. |

The legacy workstation only publishes process tools with `--enable-processes`. The 43-, 46- and 50-tool unified catalogues list them. Omitting that flag leaves the unified provider subject to the startup profile, live profile and local policy. A downgrade keeps the direct schema and blocks all four direct tools until `fully-unlocked` is active again.

When adapting the startup example for `read-only` or `workspace-write`, omit `--enable-processes`. For `read-only` also omit `--enable-task-rooms` and `--enable-settings-tools`.

Direct programs can access resources outside the project wherever the current OS account has permission. They do not request elevation or obtain a different user token unless the operator selects the Windows-only [`terminal_admin`](#opt-in-to-one-uac-consent-per-administrator-command) opt-in, and then only after UAC consent for each command. No mode changes UAC settings. This authority is an explicit local startup choice.

### Unified capability: explicit OS-user file scope

The legacy workstation file provider remains workspace-scoped. The unified catalogue is selected by an operator-private manifest, `<settings-dir>/unified-v1.json`, and enabled by adding `--unified-v1` to the `gemini workstation` arguments. The file is at most 128 KiB, unknown fields are rejected, and MCP clients can neither read nor change it. This Windows example uses a 46-tool edition with placeholder paths.

```json
{
  "version": 1,
  "policy_version": 1,
  "catalogue_sha256": "<64 lowercase hex: edition digest from the table below>",
  "private_root": "C:/path/to/AgentBridge/private/automation",
  "file_scope": {"kind": "workspace"},
  "allow_import": false,
  "browser": {
    "bundle_root": "C:/path/to/AgentBridge/<version>/resources/automation/browser",
    "manifest_sha256": "<64 lowercase hex: components.browser.manifest_sha256>",
    "state_root": "C:/path/to/AgentBridge/private/automation/browser"
  },
  "windows": {
    "bundle_root": "C:/path/to/AgentBridge/<version>/resources/automation/native",
    "manifest_sha256": "<64 lowercase hex: components.native.manifest_sha256>",
    "state_root": "C:/path/to/AgentBridge/private/automation/windows"
  },
  "agent_desktop": {
    "bundle_root": "C:/path/to/AgentBridge/<version>/resources/automation/native",
    "manifest_sha256": "<64 lowercase hex: components.native.manifest_sha256>",
    "state_root": "C:/path/to/AgentBridge/private/automation/desktops",
    "desktops": []
  }
}
```

Field rules:

- `version` and `policy_version` must be `1`. Every digest is exactly 64 lowercase hexadecimal characters.
- For the 46-tool example, pick an edition digest from the [edition table below](#generate-and-check-unified-v1json-locally) for your startup profile. To switch between 46-tool editions, save the previous manifest, update `catalogue_sha256` and restart its owner with fresh private OAuth state. Reconnect each client through the normal OAuth flow. Verify the returned `catalogue_sha256` and `total_tools` with `agent_bridge_status`. Other selections require their own exact seal.
- Starting from the 46-tool catalogue, `mission_handoff: true` adds `agent_bridge_mission_handoff` (47 tools). Selecting `attempt_maintenance` as well adds `agent_bridge_mission_attempt` (48 tools). Both options are disabled by default. The operator binds a mission ID, subtask ID and base commit in the local manifest. Authorized members can claim the check, report progress and request independent review. Verification reads the Git revision of that approved worktree. Alternatively, `remote_attempts` (requires `mission_handoff`, exclusive with `attempt_maintenance`) binds a mission ID and 1 to 8 approved worker conversations to the same tool (48 tools) under the closed `worker_conversation_v1` mandate: only a fresh `commit` authorizes one send, a committed attempt holds its conversation, and keeps its subtask and mission open, until the owner reconciles or reviews it, and account and conversation references never leave the local manifest. Each changed selection requires its own catalogue fingerprint and fresh OAuth consent. The [local supervised handoff](WEB-DISPATCH.md#supervised-remote-attempts) also checks the live worker membership and host session. The built-in Web adapters still refuse supervised sends.
- `read_batches: true` optionally enables `desktop_read_batch` on `unified` or `code` and is required on `web-code`. When enabled, it adds one bounded documentary batch tool (`1..8` fixed project-relative read steps checked and charged individually) and requires its own catalogue seal and fresh OAuth consent.
- `code_mode: true` enables compact output options and three Code Mode tools. Omitting either flag in a handwritten manifest leaves that option off. The generator sets both flags for all three Code Mode editions.
- `terminal_admin: true` is a Windows-only opt-in that is off by default and never generated. It lets the unified terminal relay `"elevation": "admin"` commands, each behind its own [UAC consent prompt](#opt-in-to-one-uac-consent-per-administrator-command). It requires a catalogue with `desktop_start_process` and an Agent Bridge installation that only administrators can change, changes the authority seal and needs fresh OAuth consent. macOS and Linux reject it.
- `file_scope` is one of `{"kind": "workspace"}`, `{"kind": "allowed-roots", "roots": ["<absolute directory>", ...]}` (1 to 32 distinct directories, none inside `private_root`, a protected root or a bundle) or `{"kind": "os-user"}`.
- `allow_import` enables the historical `agent_bridge_task_import` tool; keep it `false` unless you need it. Import still requires an active write-capable mode.
- Each `manifest_sha256` comes from the `release-manifest.json` at the root of the extracted desktop ZIP: `components.browser.manifest_sha256` for `browser`, and `components.native.manifest_sha256` for `windows` and `agent_desktop`.
- `private_root` must already exist and be disjoint from the workspace and from the existing private roots (database, settings, OAuth and lifecycle directories). A sibling such as `private/automation` satisfies this.
- The three `state_root` directories must already exist and be separate physical children of `private_root`. They must not overlap each other or any bundle root.
- Bundle roots must not overlap the workspace or any protected root. Point them at the extracted, read-only release directory.
- Leave `agent_desktop.desktops` empty to disable the experimental Windows pool. The local operator can select up to 16 existing desktops. Each entry pairs a unique nonzero Windows GUID with its current number from 2 through 128, for example `{"desktop_id":"<desktop GUID>","desktop_number":2}`. Desktop 1 is reserved.

#### Opt in to Windows application control

Locally set `cua_interactive_app` in the Workstation manifest to the absolute
path of one explicitly selected application. Omission grants no Cua application
control. The new native resources use manifest schema 2; both `windows` and
`agent_desktop` must point to that same sealed resource directory. Preserve the
prior settings and finish active leases before activation. Run `manifest check`
and reauthorize each client against the changed authority. This does not extend a
dedicated desktop lease or local exact-window grant to an entire application.

For visible foreground input only, separately set `cua_interactive_foreground`
to `true` locally for that application, check the manifest and reauthorize.
Fully Unlocked, a fresh exact-window observation advertising `foreground_actions`,
and explicit `delivery_mode: "foreground"` are required. The owner must already
have activated the target; focus is never switched automatically. Keys require
a visibly focused ordinary field; click the field first and observe again.
Pointer destinations use observed selectors or screen pixels, not screenshot
pixels. No secure desktop, owned dialog, sibling window, system key or
automatic foreground fallback is admitted. Windows queues SendInput globally
and cannot bind it atomically to an HWND; focus/target geometry and STOP are
checked throughout, but the receipt is **unverifiable**, not proof that the
application applied an action. Inspect the new state before proceeding.

Virtual Desktop (Task View) leases temporarily offer only window observation
and `wait`. Mutating requests are refused before dispatch, even if the owner
manually activates the leased desktop. The separately approved named Win32
desktop mode and explicit application foreground grant remain distinct.

Use the new reviewed catalogue seal and reauthorize clients after this
description change. A foreground grant adds
`delivery_mode` to its distinct tool definition: use the exact reviewed
foreground edition's catalogue SHA-256 and re-authorize only that
selection. Do not reuse a passive catalogue seal for foreground.
The custom foreground seal reports `partial` (`unverified-offline`) in
`manifest check`; startup must verify the exact catalogue before opening the listener.

#### Change the Windows desktop pool

End active leases first. Save the prior settings and private state for rollback. Edit the pool locally in `unified-v1.json`, run `manifest check` below and qualify the new selection. A pool change alters the authority seal even when the tool catalogue stays identical. Obtain fresh OAuth authorization for that selection. A client cannot edit the pool through MCP.

At Full Control or higher, call `desktop_agent_desktop` with `action: "status"`. Start a free `desktop_number` and retain the returned `control.lease_id` for status and stop. A ready HUD is visible only on its own desktop. If a desktop disappears or changes number, stop using the old lease. Check the GUID and number again locally. Loss of the heartbeat, connection or required profile also invalidates control. A stop request retires its lease ID locally before contacting the helper. If stop is unconfirmed, check status and the HUD. Reusing the retired ID cannot stop a remaining HUD. Choose **Exit Agent Control** on the HUD.

#### Generate and check `unified-v1.json` locally

**Windows, macOS and Linux.** Start with [fresh private directories](QUICKSTART.md#3-directory-layout-three-disjoint-roots) and a disposable project. Replace the placeholders with absolute physical paths. Supply the same project, settings and protected directories at startup. The example uses shell line continuations. In PowerShell, place each command on one line without the trailing backslashes.

```sh
agent-bridge manifest generate /path/to/private/settings --portable \
  --private-root /path/to/private/automation --file-scope workspace \
  --project /path/to/your-project \
  --protected-root /path/to/private/database \
  --protected-root /path/to/private/oauth-workstation \
  --protected-root /path/to/private/oauth-missions \
  --protected-root /path/to/private/lifecycle
agent-bridge manifest check /path/to/private/settings \
  --project /path/to/your-project \
  --protected-root /path/to/private/database \
  --protected-root /path/to/private/oauth-workstation \
  --protected-root /path/to/private/oauth-missions \
  --protected-root /path/to/private/lifecycle
```

`check` verifies the selection without starting a listener. The portable editions are `web-code`, `restricted-code-mode` and `code-mode`. The Windows bundle also supports `original`, `documented`, `invitations`, `restricted-original`, `restricted-documented` and `restricted-invitations`. The same edition name can have a different tool set and digest in each catalogue.

A matching named selection reports `"status": "ok"` and `"catalogue_verification": "verified"`. Incompatible named seals fail. Custom bundled selections with an unknown digest report `"status": "partial"` and `"catalogue_verification": "unverified-offline"`. The check covers the schema, digest syntax, directories supplied on the command line and any resource seals. Startup checks the assembled tools and process schemas again.

Choose the edition before generating. The portable catalogue binds the same tool definitions on all three operating systems. It excludes the bundled browser, Windows UI and Agent Desktop adapters. The private automation directory must exist and be owner-private. No provider subdirectories are required. A portable manifest cannot attest `--release` resources.

| Startup profile | Portable edition | Tools | File scope |
| --- | --- | ---: | --- |
| `read-only`, `workspace-write`, `full-control` | `restricted-code-mode` (default) | 43 | `workspace` or explicit `allowed-roots` |
| `fully-unlocked` | `code-mode` | 43 | `workspace`, `allowed-roots` or explicit `os-user` |
| Dedicated project reader | `web-code` | 10 | `workspace` only |

Check that `catalogue` reports `portable` or `portable-web-code`, the edition matches and verification reports `verified`. Then start the [Workstation](QUICKSTART.md#run-a-unified-native-workstation) with `--unified-v1` and the matching profile. CIMD and DCR use the same access checks. Switching the catalogue, client or startup authority requires a fresh grant. Lowering the active profile revokes direct process access and restores the workspace limit for `os-user` file tools. **A Fully Unlocked process runs with your account's permissions even with workspace-only file tools.**

**Windows with bundled automation.** Choose `--release` instead of `--portable`. Use an extracted desktop release and an existing private automation root containing `browser`, `windows` and `desktops` subdirectories. Select `workspace`, `allowed-roots` with one or more `--allowed-root <dir>` options, or `os-user` for Fully Unlocked.

```sh
agent-bridge manifest generate /path/to/private/settings \
  --release /path/to/extracted/AgentBridge/<version> \
  --private-root /path/to/AgentBridge/private/automation \
  --file-scope workspace \
  --project /path/to/your-project \
  --protected-root /path/to/private/oauth-workstation-unlocked \
  --protected-root /path/to/private/oauth-missions \
  --protected-root /path/to/private/lifecycle \
  --protected-root /path/to/private/database
```

`generate` reads `release-manifest.json` from `--release`, verifies the bundle resource seals and directory disjointness, and creates `<settings-dir>/unified-v1.json` only if absent. It refuses to overwrite an existing manifest. It does not deploy a selection, restart a listener or change OAuth grants.

Check `agent-bridge manifest --help` on the installed build. With version 2.10.0, the Windows bundle example generates `restricted-code-mode` (50 tools) for Windows. The generator does not detect the startup profile. Pin the edition in scripts that need consistent behavior across versions.

- For `read-only`, `workspace-write` or `full-control`, omit `--edition` or specify `--edition restricted-code-mode`. To keep 46 tools, choose `restricted-original`, `restricted-documented` or `restricted-invitations`.
- For `fully-unlocked`, pass `--edition code-mode` for 50 tools. Pass `--edition original` for the 46-tool edition without the documentation overlay; use the seal matching the installed release. The `documented` edition adds parameter descriptions and MCP annotations from 2.3.0 onward.
- For a dedicated read-only Web connection, [select `web-code`](#enable-code-mode) explicitly.

On builds that list `invitations` in the manifest command's usage, `--edition invitations` selects the documented 46 tools plus the [invitation view](WEB-DISPATCH.md#find-an-invitation) on the existing mission-list tool using the `invitations` digest from the edition table below. Switching an existing workstation to this edition changes its OAuth catalogue binding and requires fresh consent. Keeping the edition preserves its binding only while its exact seal remains unchanged.

Restricted editions keep the restricted diagnostic schemas. Only `fully-unlocked` uses direct process schemas. Read Only and Workspace Write still disable process execution. Full Control still requires each local qualification check.

Changing the live mode within the same startup ceiling keeps the selected schemas. A wrong edition fails at startup. Keep the intended permissions and choose the matching edition. Changing the seal requires fresh OAuth consent. Existing profiles and manifests are never rewritten. The temporary Virtual Desktop observation/wait-only contract changes the bundled Windows seals below (including Code Mode); keep the previous manifest with its matching release for rollback. Portable and web-code seals remain unchanged.

| Edition | Catalogue SHA-256 | Summary |
| --- | --- | --- |
| `original` | `b4199b102aec12f613a341e527db321e4f432996ebaa0d97fea3a7dc4a2ba379` | Initial 46-tool definitions without documented overlay parameters or annotations |
| `documented` | `c86f311d95ea2f99eb1f1cf265cbbbae7b3c26ff49c85f84c6d38c72703002a0` | Adds documented parameters and MCP annotations |
| `invitations` | `8e9b03956d9eb0475bf51761413e7ee9ce88cdb24c32dc5aade4fcfba085ac94` | Documented 46 tools plus `view: "invitations"` and `cursor` on `agent_bridge_mission_list` |
| `restricted-original` | `8038479bda745b21962c0fbc348969b45a31aab1d646a9b6541f9f7ec8bce815` | Restricted process schemas without the documentation overlay |
| `restricted-documented` | `5c6a5eb3da3d428e39875a428d34eb1d834c99d6199c542ee9012411c43728d9` | Restricted schemas with parameter descriptions and MCP annotations |
| `restricted-invitations` | `c78929b05e64f82531edb7af9710764c43a8fc079d0a2d12d605866aa325cd1b` | Restricted documented schemas with the mission invitation view |
| `web-code` | `6ad2e8436abbabc56cd4c6558e4f42920f0332cd0aea60abd93c7907bab7d7fe` | 10 project-read and discovery tools, workspace only |
| `restricted-code-mode` | `9aa555e59f539d83031447b4559e728e71ee6fd77d3af9d35829625b17f60c79` | 50 tools, restricted invitations plus batches and Code Mode |
| `code-mode` | `f7cb010733c8dd582bc33371318ba95be4e5fce00cb200a6637686fdcb16d391` | 50 tools, fully unlocked invitations plus batches and Code Mode |

Validate an existing `<settings-dir>/unified-v1.json` without starting a workstation:

```sh
agent-bridge manifest check /path/to/private/settings \
  --project /path/to/your-project \
  --protected-root /path/to/private/oauth-workstation-unlocked \
  --release /path/to/extracted/AgentBridge/<version>
```

The optional `--release` check also compares all three bundle digests with the extracted Windows release. A portable manifest rejects this option.

### Enable Code Mode

Use a build listing the new editions in `agent-bridge manifest --help`. Keep the current settings and grants intact while evaluating a new selection. Use separate private directories and a separate OAuth issuer for a parallel instance. Use the matching portable or bundled preparation above.

- For a dedicated ChatGPT Web or Gemini Web connection, use the same `manifest generate` command with `--edition web-code --file-scope workspace` and start Workstation with `--profile read-only --unified-v1`. The ten-tool catalogue only reads the selected project. It excludes mission actions, processes, writes, browser control, extensions and remote tool calls. Only the Windows `--release` selection requires sealed provider resources.
- On a unified workstation that also needs the original tools, use `--edition restricted-code-mode` for `read-only`, `workspace-write` or `full-control`. Only an existing `fully-unlocked` startup uses `--edition code-mode`. The 43-tool portable editions and the 50-tool Windows bundle editions include the invitation view. The additional SDK has the same restricted project reads even when other tools have broader permissions.
- Run `manifest check` with the same paths and verify the edition and digest. Start the Workstation with the checked settings, matching profile, `--unified-v1` and fresh private OAuth state. Authorize the new selection through the existing OAuth flow. Keep the HTTPS endpoint and client configuration separate from production during testing. Adding a new seal requires fresh consent only for that selection.
- Refresh the client tool list. Confirm `agent_bridge_status` and `bridge_describe` before using `bridge_execute` with `{"code":"return 6 * 7"}`. Expect `42`. Try a short read of a known, non-sensitive project document, then compare its result to a direct read. See the [tool reference](TOOLS.md#code-mode) for limits and examples.
- For rollback, disconnect the test connector, revoke its grant and stop the test instance. When changing a single existing instance, stop it first, restore its previous matching binary, manifest and startup profile, check it, restart it and authorize that selection as needed. An older binary cannot use a new seal.

For a Web smoke test, follow the [ChatGPT and Gemini connection steps](QUICKSTART.md#5-connecting-chatgpt-web-and-gemini-web) with the separate test instance. Select only that connection in a new chat. Try this prompt in each client.

> Use only the selected Agent Bridge connection. Check that `agent_bridge_status` reports the selected `web-code` or `portable-web-code` catalogue and ten tools. Stop if it differs. Call `bridge_describe`, then call `bridge_execute` with the code `return 6 * 7`. Report the tool result or the exact refusal.

Check the request history for an actual successful `bridge_execute` call. The answer `42` alone proves nothing about tool use. If the client shows an older tool list, refresh the test connection and retry in a fresh chat. A chat needs no local JavaScript interpreter.

The selection is bound into new OAuth grants. When you first enable `--unified-v1`, or change any field later, use a fresh private OAuth state directory and authorize the client again. Grants are bound to the exact capability and are never transplanted.

The same edition and profile rules apply to a [pinned CIMD client](QUICKSTART.md#connect-a-pinned-cimd-client). Use a dedicated HTTPS issuer, an explicit client document and an exact HTTPS callback. A read-only pilot grant cannot become a unified grant. Verify the maximum profile and file scope in the local approval panel before approving the individual request.

For a deliberately unlocked workstation, select the startup profile `fully-unlocked` and set `"file_scope": {"kind": "os-user"}`. OS-user scope applies only while Fully Unlocked is active; lower modes revert to the workspace policy. File tools continue to enforce protected authority roots, fresh write observations and filesystem identity checks. Direct programs operate under normal OS-user permissions rather than a restricted Low-IL token.

The fixed Windows `git-revision` diagnostic in active Fully Unlocked uses the pinned executable and fixed argument vector with an owned, hidden current-user process, bounded output and verified Job cleanup. Lower profiles retain the restricted diagnostic provider; a secure Low-IL refusal is not a successful functional run. No automatic fallback widens a restricted profile. Neither path bypasses UAC or runs as SYSTEM. The unified terminal refuses administrator requests unless the operator selected `terminal_admin`, and then each request waits for its own UAC consent.

Changing a workspace-scoped capability to OS-user scope changes the unified authority seal. Qualify the new manifest and enroll the client with a new private OAuth state when required; do not transplant old grants or change the running legacy service in place. Keep the previous selection and state for rollback.

### List fewer tools

By default a client receives every definition in the selected catalogue. The on-demand list shows status, directory listing, file reading, search and `bridge_execute` where available, plus a search tool and a call wrapper. The catalogue and permissions stay the same. The Workstation binds the presentation to a separate seal, so switching views requires fresh consent.

- `agent_bridge_tool_call` lists the remaining names in its schema. Choose one of those names and supply an argument object when needed. Call tools already on the short list directly.
- `agent_bridge_tool_search` returns full schemas for up to ten exact names or the three best keyword matches. Its `query` accepts 1–512 characters and must contain more than whitespace.

To try it, add `--on-demand` to the `manifest generate` command for any edition except `web-code`. For an existing 43- to 50-tool selection, back up `unified-v1.json` and add `"on_demand": true`. Run `manifest check`, then start with fresh private OAuth state and authorize the client again. `agent_bridge_status` reports `"on_demand": true` and the same `total_tools`. For a foreground connection, pass `--on-demand` to `agent-bridge stdio`. To go back, restore the previous manifest and its OAuth state, or drop the flag.

- **Server checks are unchanged.** The server replaces the wrapper with the ordinary call before the profile, actor proof, quota, confirmation and history steps. The request history names the real tool. A signed actor proof covers the named tool and its arguments. Calling a known tool directly still works.
- **Client controls see one tool.** `agent_bridge_tool_call` is annotated as destructive and open-world. A client that asks before such tools also asks before a read made through it. Always allowing it covers every tool it names. Switches for individual tools in the client no longer apply. If you rely on them, keep the default list or start with a lower profile.
- **The gain depends on the client.** The first list is 80% to 89% smaller in bytes, and unlisted tools need at least one more request. A client that already defers tool definitions gains little. See the [measurements](../experiments/context-eval/RESULTS.md#5-on-demand-list). The [missions view](MCP-MODERNIZATION.md#mcp-apps-missions-view-132) is unavailable with this list.

### Check Code Mode usage

Open **Settings → Code Mode** in the attached desktop app. Filter by provider. **Live sessions** shows usage by client and session since startup, within the [24-hour request log](QUICKSTART.md). A `Code Mode` badge identifies a `bridge_execute` request in history. Check its outcome to confirm success. Discovery and grouped reads do not run JavaScript.

Use a direct call for one read. For up to eight independent reads whose results you need, use `desktop_read_batch` to save round trips. Use `bridge_execute` when a later read depends on an earlier result or you only need a summary. For example, return the count of matches across several files after checking each `truncated` flag. A smaller response can still take longer because each program starts a fresh worker.

- **Usage** divides Code Mode requests, including failures, by verified client tool calls. Internal reads do not inflate this count. Traffic measures available JSON-RPC request and response bodies for these programs, including failures.
- **Reads / run**, duration and time outside reads average measured successes. Time outside reads subtracts the checked reads from the total server time. It includes worker and routing time. It cannot predict end-to-end latency or the cost of an alternative run.
- **Est. tokens used** counts one token per four UTF-8 bytes of compact tool name and argument JSON plus result text. **Est. tokens saved** and **Est. reduction** compare only eligible programs against the same reads made individually, with explicit defaults and the original JSON results. Bridge never repeats the reads. Negative values mean more context. Runs without reads, directory listings, projections and truncated reads have no comparable baseline. A dash means unavailable. Client formatting, tool lists, model reasoning, caches and billing are outside the estimate.

**Today**, **Last 7 days** and **Last 30 days** include the current partial UTC day. Each compares the selected period with the immediately preceding period of equal length. The private audit writer retains up to 60 UTC dates of provider totals in `audit-history/code-usage-v1.json`. The file contains no client or session IDs, code, paths or results. Detailed history keeps its existing seven-day limit. Daily totals may lag while writes are queued. Before recording a measured batch, the writer saves a private `code-usage-incomplete-v1.json` marker containing only its last UTC date. Interrupted aggregate updates keep the incomplete warning visible across processes and restarts. Later successful batches preserve earlier gaps without replaying reads or counters; the marker expires once the affected date leaves the 60-day window. If the marker cannot be established, the batch follows the existing audit unavailable/loss handling. Live sessions still work without the daily files.

## Switch modes without interrupting clients

Click one of the four buttons in the attached console. Choices above the startup ceiling are disabled and rejected by the server. The interface reports the server's actual mode after each request.

A successful downgrade revokes removed process authority and closes idle pooled MCP extension sessions before reporting the lower mode. Owned processes are stopped and old session identifiers become invalid; returning to a higher allowed mode permits new sessions. If cleanup cannot be confirmed, the console reports an error and keeps the prior mode visible. Mutating requests already admitted complete before a mode change takes effect. Process output waits do not hold the profile lock.

The process, TCP listener, tool catalog, OAuth resource, scope marker and grants remain unchanged. An existing bearer can continue to make calls permitted by the newly active mode.

## Widening startup authority requires new OAuth state

The startup capability seal deliberately differs when authority is widened. Keep the previous state intact for rollback and choose a new owner-private OAuth directory. Enroll and approve the exact client against the new directory:

```sh
agent-bridge oauth enroll /path/to/private/oauth-workstation-unlocked <https-workstation-origin> workstation
agent-bridge oauth requests /path/to/private/oauth-workstation-unlocked <https-workstation-origin> workstation
agent-bridge oauth approve /path/to/private/oauth-workstation-unlocked <https-workstation-origin> workstation <request-id> <exact-callback-url>
```

The console's OAuth page provides the same local enrollment and approval workflow. Review the pending client, its request ID and its exact callback. A live mode change inside an existing startup ceiling does not require these steps again.

## Direct process requests

### Windows consent and terminal ownership

A unified terminal uses the current account. By default, hidden and visible requests with `"elevation": "admin"` return `PROCESS_ADMIN_UNAVAILABLE` before a command or UAC prompt can start. With a desktop lease they return `PROCESS_ADMIN_AGENT_DESKTOP_UNSUPPORTED`. macOS and Linux always refuse. The private helper role refuses any request that a waiting workstation did not prepare. No MCP click, terminal input or profile change can grant consent.

#### Opt in to one UAC consent per administrator command

Only the local operator can enable administrator commands, by adding `"terminal_admin": true` to `unified-v1.json` on Windows. The selection needs a catalogue with `desktop_start_process` and applies only while Fully Unlocked is active. It changes the authority seal: run `manifest check`, restart the workstation and authorize the client again with fresh private OAuth state. MCP clients can neither read nor change it. Agent Bridge and the target programs must be installed in directories that only administrators can change, such as under `C:\Program Files`, because the consented helper runs them with the administrator token. A per-user installation, such as the managed one under `%LOCALAPPDATA%\Programs\AgentBridge`, cannot run administrator commands (step 2).

Each administrator request then goes through three steps.

1. **Preflight.** Under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, `EnableLUA` and `PromptOnSecureDesktop` must be 1, `ConsentPromptBehaviorAdmin` must prompt (1 to 5) and `EnableUIADesktopToggle` must be 0 or absent. The workstation must run with the filtered token of an administrator in Admin Approval Mode. Any other value, an unreadable value, an elevated workstation or a standard user returns `PROCESS_ADMIN_UAC_POLICY_REFUSED` before a prompt appears. `temp_mode: "short"` returns `PROCESS_ADMIN_TEMP_UNSUPPORTED`, because the command receives the machine environment (step 3). A program that is not an absolute path never comes from the working directory or the account's own `PATH`: `cmd` and `powershell` resolve in System32, and any other name, such as `pwsh`, `sh` or `bash`, only in the machine `PATH`. Otherwise the request returns `PROCESS_ADMIN_PROGRAM_UNRESOLVED`.
2. **Consent.** The workstation pins the target program, its directory and its own image. UAC shows the digests of the request and the target image, not the libraries that Windows loads from an image's directory. So before any prompt, the request returns `PROCESS_ADMIN_INSTALL_WRITABLE` if the non-elevated account could write, delete or change the permissions or owner of either image, add or remove files in its directory, or delete, rename or change the permissions or owner of that directory or of any directory above it. The workstation then asks Windows to elevate its private helper role, which starts in System32 and loads further libraries only from there. Only one prompt can wait per workstation process (`PROCESS_ADMIN_CONSENT_BUSY`). If the prompt only flashes on the taskbar, select it there. On the secure desktop, choose **Show more details** before approving. The helper's parameters show the role, a one-time nonce, the workstation's process ID and start time, the SHA-256 of the prepared request and of the target program, the display mode, the quoted directory and, after `--`, the exact command line. They must match `elevation_relay.uac_parameters` in the start receipt. Both paths are shown in their canonical spelling, so `C:/dir` appears as `C:\dir`. A path through a junction or symbolic link is refused, and the parameters must be printable ASCII of at most 2048 characters.
3. **Verified start.** The elevated helper and the workstation authenticate each other over an owner-only local pipe. Before it sends the request, the workstation reads the token that Windows captured when the helper opened the pipe. It must be the elevated token of the same account in the same Windows session, otherwise the request ends with stage `HELPER_TOKEN_MISMATCH`, or `HELPER_TOKEN_UNAVAILABLE` if the token cannot be read. A credential prompt that names another administrator account is therefore refused. The helper recomputes the digest, checks the program image and rebuilds the displayed parameters from the request. Any difference ends the request before a command starts. The helper then starts the exact command in its own kill-on-close Job and relays stdout, stderr and the exit code. The command receives the machine environment only: the variables that Windows defines for the computer, including the machine `PATH`, without the account's own variables or `PATH` entries and without `TEMP`, `APPDATA` or `USERPROFILE` values for the account. Agent Bridge adds `NoDefaultCurrentDirectoryInExePath=1`, so `cmd` does not search the working directory for programs, and sets `TEMP` and `TMP` to the `Temp` folder of the Windows directory, such as `C:\Windows\Temp`.

Start and read receipts report `"elevation": "admin"`, `"stdin_available": false` and `elevation_relay`, whose `state` is one of the following. Input requests return `PROCESS_STDIN_UNAVAILABLE`.

| `state` | Meaning |
| --- | --- |
| `consent_pending` | No command started. The prompt may still be open. |
| `consent_approved` | Windows started the helper. The request is not verified yet. |
| `started` | The helper verified the request and started the command. |
| `completed` | The command exited and the relay delivered its output and exit code. |
| `completed_with_relay_error` | The command exited, but its output or cleanup is incomplete (`PROCESS_ADMIN_OUTPUT_INCOMPLETE`). |
| `consent_declined` | UAC returned [error 1223](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--1000-1299-). No command ran (`PROCESS_ADMIN_CONSENT_DECLINED`). |
| `not_started` | A check failed, or the helper refused the request or could not start the command. No command ran (`PROCESS_ADMIN_NOT_STARTED`). |
| `incomplete` | The relay ended after the request reached the helper. The command may have run and its result is unknown (`PROCESS_ADMIN_RELAY_INCOMPLETE`). |

`command_may_have_run` becomes `true` once the request reaches the helper, unless the helper then reports that no command started. Agent Bridge never retries an administrator request. Stopping the session, lowering the active mode or losing the relay ends the helper's Job, with the command and its descendants. Nothing is stopped by PID. A visible console keeps both streams and never reports complete capture.

These checks narrow what one consent can run. They do not make UAC a security boundary against other code that runs as the same account. Some risks remain:

- An administrator command can change the system beyond its Job, for example by starting a service or a scheduled task.
- After the system directories, Windows can still load a library that the target program requests from its working directory. Choose a working directory that only administrators can change, or one that holds no libraries.
- Only the two images and the directories above them are checked. A program that the command starts by name through the machine `PATH` is trusted as far as the directories in that `PATH` are.
- An elevated program can still read the account's own profile, for example the module folders of Windows PowerShell under `Documents`.
- The desktop application image does not restrict its startup libraries to System32 as the CLI does, so its directory must stay administrator-only.

To disable administrator commands, stop the workstation, remove `terminal_admin` or restore the saved manifest, run `manifest check`, restart and authorize the client again.

#### Qualify the UAC relay manually

On 16 December 2026, steps 1 to 3 and stopping a running command passed on Windows 11 Home with UAC at its default level. The remaining parts of step 5, and steps 4 and 6, are still pending. In that run, the elevated command saw `USERNAME=SYSTEM` from the machine environment and no `USERPROFILE` or `APPDATA`.

Use a disposable Windows desktop, a non-elevated administrator account in Admin Approval Mode and the opt-in above. Keep UAC enabled throughout. Only the operator may answer the [consent prompt](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works).

1. **Installation.** Start the workstation from a per-user directory and request `cmd`. Check `PROCESS_ADMIN_INSTALL_WRITABLE` and that no prompt appears. Then extract the release from an elevated PowerShell into a new directory such as `C:\Program Files\AgentBridge\<version>`, and start the workstation from there without elevation for the remaining trials. A program given by an absolute path in a user-writable directory must also return `PROCESS_ADMIN_INSTALL_WRITABLE`.
2. **Accept.** In hidden mode, run a command that writes one line to stdout and one to stderr, then exits with code 7. Compare the prompt details with `uac_parameters` before approving. Check `completed`, both streams kept apart, exit code 7 and complete output. Approve one `cmd` request for `set`. Its output must list `NoDefaultCurrentDirectoryInExePath=1` and `TEMP` under the Windows directory, and no variable from `HKCU\Environment` other than `SystemRoot`, which Windows sets for every process.
3. **Decline.** Repeat with a command that would create a marker file, and choose **No**. Check `consent_declined`, error 1223 and the missing marker file.
4. **Visible.** Approve a `"window_mode": "visible"` request. Check that its console stays with the operator and that `output_complete` stays `false`.
5. **Cancel, revoke and disconnect.** In separate trials, start a long-running command that starts a child process, then stop the session, lower the active mode or end the workstation process. Check that the command and its child exit and that an unrelated elevated process with the same image survives. A receipt that remains readable must never report `completed`. Also stop a request while its prompt is open, then approve the prompt. No command may run.
6. **Credentials.** Set `ConsentPromptBehaviorAdmin` to 1 and repeat the accept trial with the account's own password. Record whether it completes or ends before delivery with `HELPER_TOKEN_UNAVAILABLE`. With another administrator's credentials, check that it ends before delivery with `HELPER_TOKEN_MISMATCH` or `HELPER_TOKEN_UNAVAILABLE` and that no command ran.

### Run a shell command

```json
{
  "command": "Get-Date",
  "shell": "powershell",
  "cwd": "C:/my-project",
  "timeout_ms": 1000
}
```

Accepted shell names are `pwsh`, `powershell`, `cmd`, `sh` and `bash`. The selected executable must exist on the host. The default is `powershell` on Windows and `sh` on Unix.

### Run a program with literal arguments

```json
{
  "program": "my-program.exe",
  "args": ["argument with spaces", "--option"],
  "cwd": "C:/my-project",
  "timeout_ms": 1000
}
```

Use exactly one form. Arguments are passed without implicit shell interpretation. Windows uses the standard MSCRT argument encoding; a target program may apply its own parser. Use the explicit command/shell form for composed CMD command lines. On Windows, direct programs must be `.exe` or `.com`; use an explicit shell for scripts such as `.cmd` and `.bat`. Relative working directories resolve against the configured project; omitted working directories use that project. Windows canonical directory paths are converted to an ordinary spelling only after verifying that both identify the same directory. CMD requires a compatible ordinary DOS working directory; UNC or verbatim-only paths are rejected before launch because CMD would otherwise fall back to a different directory.

`timeout_ms` is between 0 and 30,000, with a default of 1,000. It limits the response wait, not the running program's lifetime.

### Read output

```json
{
  "session_id": "opaque-session-capability",
  "timeout_ms": 1000
}
```

`desktop_read_process` consumes incremental stdout and stderr. Its receipt includes status, exit code, EOF indicators, truncation/lost-byte information and `has_more`. A caller may read again to drain buffered output. Session identifiers belong only to the gateway that created them; arbitrary PID lookup or targeting is unavailable.

### Send input and close stdin

```json
{
  "session_id": "opaque-session-capability",
  "input": "text\n",
  "eof": true,
  "timeout_ms": 1000
}
```

`desktop_interact_process` does not append a newline. A frame may contain both final text and EOF. `input_queued: true` confirms queue admission, not completed delivery; check `input_id`, `input_completed_through` and `input_error`. Do not resend an accepted frame automatically. `PROCESS_INPUT_BUSY` means the bounded queue rejected the frame before acceptance.

`desktop_terminate_process` takes the same opaque `session_id` and stops the owned session. It never targets an unrelated process.

## Ownership, cleanup and limits

A session belongs to its root program. When that root exits, the supervisor stops descendants in its Windows Job or Unix process group and drains remaining output. Keep the root alive for a long-running service. Gateway shutdown and successful live revocation also clean up owned sessions.

Windows associates the Job during process creation and limits inherited handles to the child's three standard streams. Unix retains the leader's identity until it signals the owned process group; it does not signal a potentially reused process-group ID after reaping. Unix supervision covers that group and does not claim to contain a program that deliberately moves itself into a different group or session.

| Resource | Limit |
| --- | ---: |
| Retained sessions | 32 |
| Buffered output per stream | 256 KiB |
| Output returned per stream and call | 64 KiB |
| UTF-8 input per frame | 64 KiB |
| Pending stdin frames | 4 |
| Direct arguments | 128 |
| Combined direct arguments | 256 KiB, also subject to native launch limits |

Output consumption frees buffer capacity. Incomplete UTF-8 sequences are retained until more bytes or EOF arrive. Session cleanup is bounded; an unconfirmed cleanup is reported as an error rather than a successful downgrade.
