# Rust Platform Coverage

This guide covers the CLI's Unix browser transport, workspace handles and scoped window adapters, plus the separate native operator panel. Availability depends on startup choices, installed software, graphical session and OS permissions. Interactive permission flows have their own qualification gates.

## Capability matrix

| Capability | Windows | macOS | Linux |
| --- | --- | --- | --- |
| [Unified Workstation](WORKSTATION-MODES.md#generate-and-check-unified-v1json-locally) with CIMD or DCR | 43 portable tools or 10 portable Web Code tools. Optional Windows bundle editions. | Same portable catalogues | Same portable catalogues |
| Database identity | SQLite VFS handle, retained no-delete pin | Bundled Unix VFS, retained file descriptor and device/inode checks | Same as macOS |
| Workspace file metadata | Handle-based implementation | Verified directory-handle implementation | Verified directory-handle implementation |
| Fixed project metadata child | Restricted-token child with qualified handles | Private Unix socket and SCM_RIGHTS directory descriptor | Private Unix socket and SCM_RIGHTS directory descriptor |
| Direct shell/program sessions | Explicit fully-unlocked workstation; owned Job | Explicit fully-unlocked workstation; owned process group | Explicit fully-unlocked workstation; owned process group |
| Chrome interactive DOM | Private inherited handles | Private CDP descriptors 3/4 | Private CDP descriptors 3/4 |
| Chrome document reader | Bounded document renderer | Native --dump-dom with bounded stdout | Native --dump-dom with bounded stdout |
| Chrome project upload/download | Locally approved fixture only | Same fixture, pinned Unix directories | Same fixture, pinned Unix directories |
| Scoped desktop inspection (Cua 0.85.0 candidate) | Locally approved application or named desktop | Exact-window AX, interactive TCC unqualified | Exact local X11 window |
| Window-only screenshot | Cua exact-window capture; final package effects unqualified | Separate capture consent and OS permission; unqualified | Pinned Cua, existing XComposite pixmap and supported TrueColor |
| Dedicated Agent Desktop for scoped automation | Virtual Desktop leases: observation/wait only | Unavailable | Unavailable |
| [App-managed tunnel](UNIFIED-DESKTOP.md#optional-managed-tunnel) | Pinned executable and current-user DPAPI credential | Unavailable. Manage the tunnel separately. | Same as macOS |
| Authenticated Workstation operator API | IPv4 loopback with cooperative Stop | Same API when enabled | Same API when enabled |
| Mission attempts (opt-in) | Local Git HEAD check (`attempt_maintenance`) and worker conversations (`remote_attempts`) | [Local stdio HEAD checks](TOOLS.md#restricted-git-revision-on-macos-and-linux) for detached HEAD or a loose branch. Remote coordination is available in the Rust API. The portable Web catalogue excludes attempt maintenance and remote attempts. | Same as macOS, requires `openat2` for local checks |
| Signed mission actors | Foreground stdio and selected OAuth catalogues | [Opt-in foreground stdio](#signed-actors-over-stdio) | Same as macOS |
| Local Codex source reviews | Native supervision for approved reviews | Native status only (`AGENT_PLATFORM_UNQUALIFIED`) | Same as macOS |
| Tauri operator panel | Native build and test evidence on Windows | WKWebView on Apple Silicon, native tests and panel controls exercised in CI. | WebKitGTK on Ubuntu 24.04 x64, native tests and panel controls exercised under private Xvfb and D-Bus. |
| Attached panel Start / Restart | Requires an existing validated current-user Windows task. Authenticated Stop remains available if the supervisor is unavailable. | Explicit, validated GUI LaunchAgent with manual startup. Authenticated Stop remains independent. | Explicit, validated `systemd --user` service with manual startup. Authenticated Stop remains independent. |
| [MCP extensions](MCP-MODERNIZATION.md) | Tasks and MRTR, Events, Skills, Apps and trace context on eligible routes. Webhooks require a reusable member handle. | Same routes and requirements | Same routes and requirements |
| [2.10.0 packages](https://github.com/ironlegends/AgentBridge/releases/tag/v2.10.0) | Desktop and standalone CLI ZIPs | Apple Silicon desktop ZIP and standalone CLI tarball | Ubuntu 24.04 x64 desktop `.deb` and standalone CLI tarball |

The Unix panel check generates a portable manifest with the packaged CLI and exercises an isolated CIMD issuer without a hosted sign-in. It switches an owned workstation to read-only, quits, then relaunches against the same state. It also checks that an attached workstation stays running after Quit. Operators manage any external `launchd` agent or `systemd --user` unit. On Linux, the desktop workflow runs the panel's `systemd --user` adapter against a real disposable unit: it starts the unit once, refuses a second start and an expired deadline, returns to ready after an external stop or a clean exit, refuses a failed unit until the operator resets it, and refuses a unit configured to restart itself (`Restart=`). See the [panel lifecycle contract](WORKSTATION-MODES.md).

The restricted process provider does not acquire arbitrary Unix shell or program execution. The fixed metadata diagnostic receives a clone of the actual workspace root handle and reconstructs only its read-only facade. Its former blanket Unix project-handle refusal is removed. Direct processes are a separate startup opt-in described in [WORKSTATION-MODES.md](WORKSTATION-MODES.md).

## Signed actors over stdio

A local launcher can enable actor proofs on Linux and macOS. Use a catalogue that includes `agent_bridge_context_create`. Keep the regular launch command for private handles. HTTP listeners and existing OAuth grants stay unchanged.

1. Keep a dedicated random 32-byte wrapping key per database in the operator's secret store. Preserve it across restarts. The actor signing and recovery keys serve different purposes. Neither can restore a lost wrapping key.
2. Create an unnamed Unix stream socket pair. Write exactly those 32 bytes to one end and shut down its write half **before** launching the CLI. Keep the socket open until the first response so both endpoint identities remain available. Inherit only the reader as an extra descriptor numbered 3 or higher, separate from all three standard streams. Pass its number in `agent-bridge stdio <database> --actor-key-fd <fd>`. Close the parent's reader after launch. Keep secret bytes out of arguments, environment variables, files and MCP frames.
3. Enroll with distinct hex Ed25519 public keys in `verification_key` and `recovery_key`. Retain the returned context ID. Request the next sequence with `challenge_context_id`. Use the [proof format](../rust/cli/src/actor_proof.rs) for each supported operation. A valid proof consumes a sequence before dispatch. Check the current state before retrying.
4. To replace the active verification key, sign the registration call and its replacement key with the recovery key. Changing the wrapping key instead leaves previously enrolled actors inaccessible. Restart with the original key to restore access.

## Native Chrome

The Unix interactive transport launches Chrome with `posix_spawn`, passes CDP requests on descriptor 3 and reads responses on descriptor 4. It uses NUL-delimited protocol messages and does not expose a TCP debugging port. The separate documentary reader uses native `--dump-dom` with bounded stdout instead of the CDP descriptors. Descriptor remapping handles overlapping source descriptors, closes unrelated inherited descriptors and keeps process-group ownership until cleanup is verified.

Chrome must be available at a supported installation path:

- macOS: `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome` or `/Applications/Chromium.app/Contents/MacOS/Chromium`.
- Linux: `/opt/google/chrome/chrome`, `/usr/lib/chromium/chromium` or `/usr/lib/chromium-browser/chromium-browser`.

The executable and its ancestors must pass ownership, type and permission checks. Any non-sticky ancestor writable by its group or by everyone is refused; the implementation does not change installation permissions. A macOS `/Applications` directory in mode `0775` is refused even when its group is `admin`; there is no privileged-group allowlist. Required platform spawn extensions are resolved before launching a browser. If an extension is absent, the browser capability fails closed while the rest of the CLI remains usable.

Profiles are Bridge-owned directories, separate from personal profiles. Temporary profiles are private; persistent profile IDs stay under the private settings directory. Cleanup uses retained directory identities and relative operations, never follows Chrome singleton symlinks, and refuses a replaced root or exceeded traversal/time budget.

Interactive DOM operations, page scope, observation consumption, dialogs and capture use the common browser implementation. A browser test's local skip because Chrome is absent is not a successful native-browser qualification.

Only the local [transfer walkthrough](TOOLS.md#native-chrome-cli) grants project transfers. Ordinary `--local-chrome-page` sessions retain no file rights. On Linux (glibc) and macOS, use an absolute physical project path. The project, selected file and destination must belong to the current user and disallow group and other writes. Directory ancestors must pass the same trust checks as the browser installation. Symlinks, multiply linked files, special files, replaced directories and changed inputs are refused. A project that cannot be pinned returns `UNIX_PROJECT_BROWSER_TRANSFERS_UNAVAILABLE`. There is no pathname fallback.

Chrome receives a private copy of the selected input. Downloads first land in the private browser tree. A verified temporary file in the selected output directory is published with an exclusive rename, then checked again by identity and SHA-256. A filesystem without exclusive rename support cannot receive an artifact. Staging files are removed on success and discarded on failure. Browser cleanup still requires verified process termination.

## Local window selection

Scoped window selection uses the operating-system adapter and its local approval flow. The Tauri operator panel, the Workstation's local operator listener and the Win32 Dedicated Agent Desktop are distinct capabilities. See [the panel attachment and lifecycle contract](WORKSTATION-MODES.md).

Pass `--local-window-read <backend> <absolute-executable> <class-or-bundle> <exact-title>` at local startup. The target must already exist in the foreground. Its executable, process incarnation, class or bundle and exact title are verified before native consent. The agent cannot choose a different PID, window identifier or script through MCP.

Both Unix backends expose:

- `desktop_ui_windows`: only the selected window, represented by an opaque identifier.
- `desktop_ui_snapshot`: a bounded tree of at most 200 nodes and a single-use observation valid for 30 seconds.
- `desktop_ui_action`: only the operations advertised by that backend, after fresh identity validation.

A changed target, foreign child, expired observation or revoked connection is refused. There is no fallback to enumerating unrelated windows, taking a full-desktop screenshot or injecting global keyboard/pointer input.

### macOS Accessibility and TCC

Example for a locally selected TextEdit window:

```sh
agent-bridge stdio /path/to/private/missions.sqlite \
  --workspace /path/to/your-project \
  --local-window-read macos \
  /System/Applications/TextEdit.app/Contents/MacOS/TextEdit \
  com.apple.TextEdit "Notes.txt"
```

Use the actual physical executable path, exact `CFBundleIdentifier` from the application bundle and exact foreground title. Accessibility permission must already be granted to the local agent through macOS settings. Missing permission returns `WINDOW_TCC_ACCESSIBILITY_REQUIRED`; the adapter does not bypass TCC or automatically prompt for that OS grant.

After target verification, a fixed AppleScript asks for local consent with Deny as the default. Selection values are literal arguments, never interpolated script source. The adapter retains the AX element, validates Core Foundation types before calling AX APIs, and verifies process/bundle identity again at use. Bundle metadata is read once from a bounded regular file without following a final symlink or blocking on a FIFO.

The candidate uses the pinned private Cua worker for `wait`, scoped semantic invoke/click/value/scroll and optional exact-window capture with separate local consent and required OS permissions. The helper must be installed in a verified protected location. A distinct `--local-window-foreground` approval allows only offered bounded drag/navigation-key dispatch; no automatic activation or fallback. See the [qualification boundary](CUA-DRIVER-QUALIFICATION.md#macos-installation-boundary-source-candidate).

Hosted macOS CI has built and packaged the pinned driver and verified its version and panel startup. Operator-consented TCC and interactive AX effects are not qualified.

### Linux X11

Example for a selected application on the local display:

```sh
agent-bridge stdio /path/to/private/missions.sqlite \
  --workspace /path/to/your-project \
  --local-window-read x11:0 /physical/path/to/app WMClassExact "Exact title"
```

The backend display must match `DISPLAY`; `x11:0.1` selects screen 1 of display 0. Only a local Unix-domain X11 connection is accepted. Wayland display/socket or session markers, remote servers and mismatched displays are refused before consent. The adapter also checks for the `XWAYLAND` extension before focus. Use a known native X11 session; there is no portal or screen fallback. The adapter requires XRes 1.2 to obtain server-verified client PID ownership, then checks the process incarnation and executable through `/proc`. It does not trust a client-written `_NET_WM_PID` property.

The snapshot is an X11 child-window hierarchy, not a general accessibility tree. A child belonging to another process is refused. Capture requires an already composited, window-owned XComposite pixmap with a supported TrueColor pixel format. Agent Bridge does not redirect the window or read root-window pixels; absent capture support is reported as absent.

The pinned x64 Cua runtime sits beside the CLI. Without it, only wait is
available. With it, click, bounded special keys and one up/down wheel step
target the exact window via XSendEvent; drag and plain-text edit are offered
only by apps that opt in to their respective contracts. Dispatch is not effect
verification. No XTest or global input.

Critical X operations use a bounded server grab. An independent deadline watchdog closes the owned connection if the operation cannot finish, releasing the grab and permanently revoking that connection. CPU-heavy image conversion happens after the grab is released.

For a local Xwayland test display such as `:0`, run `AGENT_BRIDGE_TEST_XWAYLAND=0 cargo test -p agent-bridge --lib refuse_real_xwayland`. This opt-in check queries the server extension without inspecting windows or sending input.

Common refusals include `WINDOW_WAYLAND_UNSUPPORTED`, `WINDOW_GRAPHICAL_SESSION_REQUIRED`, `WINDOW_LOCAL_X11_REQUIRED`, `WINDOW_DISPLAY_MISMATCH`, `WINDOW_FOREGROUND_REQUIRED`, `WINDOW_IDENTITY_CHANGED` and `WINDOW_FOREIGN_CHILD_REFUSED`.

## Native validation

Linux tests use a disposable Xvfb server, not the operator's display. The window fixture checks include overlap, targeted input, XID replacement, foreign-PID children, missing composite capture, connection timeouts and independent server-grab expiration. Exact Cua capture tests require the pinned runtime and explicit qualification; ignored tests do not count. Xvfb, XKB utilities and base fonts are required for the full Linux suite.

On WSL, the user-session X11 socket mount may be unsuitable for a disposable Xvfb server. Development validation used a separate mount namespace with a private socket directory, then dropped back to the ordinary user for Cargo and Xvfb. It did not alter WSLg, the user's display or its sockets.

The hosted images used during qualification contain deliberately writable system browser paths: the Ubuntu image exposes `/opt`, Chrome's directory and its executable as `0777`, while the macOS image exposes `/Applications` as `0775`. Production qualification correctly refuses those installations. On macOS, CI makes one private browser copy per native launch test. Chrome can keep a hard link to its own executable after exit. Independent copies preserve the single-link requirement. CI checks copy bounds and internal symlinks and restricts permissions only on the copies. Linux prepares the entire browser and sandbox helper from one Google Chrome package authenticated by APT against the pinned Google signing primary. It downloads and extracts that package without installing it or executing its maintenance scripts. Neither path repairs the global installation or changes Chrome's sandbox arguments.

The Linux preparation uses fresh root-private staging and APT configuration; it does not load global APT hooks, add a trust key to the host or update global package state. Acquisition runs as root inside that private configuration so the stage and signing material remain inaccessible to other users; this deliberately forgoes APT's `_apt` separation only for the ephemeral fixture preparation. The browser tests themselves still run as the ordinary test user. Only the authenticated package's sandbox helper receives root ownership and mode `4755`, through its newly created and verified file descriptor. Publication refuses replacement of an existing name, revalidates the parent identities and revokes the helper's setuid mode if final publication checks fail. Package version and SHA-256, signing primary and helper SHA-256 are recorded in the CI log.

The private executable is selected only by a scoped, thread-local guard compiled with `cfg(test)` on Unix. The production CLI and release binary contain no environment override. A requested invalid fixture fails instead of falling back, and separate tests keep checking the original system qualification and guard isolation. This qualifies the native transport against a real private Chrome installation; it does not claim the hosted image's unsafe system path is acceptable.

CI sets `AGENT_BRIDGE_REQUIRE_NATIVE_CHROME=1` for Unix workspace tests. Missing or refused Chrome is then a failure, ensuring that an apparently green matrix cannot hide two locally skipped browser tests. See the current evidence and remaining release gates in [RELEASE-v2.2.0.md](RELEASE-v2.2.0.md).
