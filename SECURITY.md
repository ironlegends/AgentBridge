# Security Policy

## Supported Versions

Security fixes are applied to the latest commit on `main` and to the [latest stable release](https://github.com/ironlegends/AgentBridge/releases/latest). Pre-release tags (`-alpha.N`, `-beta.N`, `-rc.N`) are not supported once a later release exists.

| Version | Platform | Supported |
| --- | --- | --- |
| Latest stable | Windows 10/11 x64 (portable desktop and standalone CLI ZIPs, each covered by its release’s signed checksums) | Yes |
| `main` (source) | Windows 10/11 x64 | Yes, on the latest commit |
| Earlier 2.x releases | Windows 10/11 x64 | No. Upgrade to the latest stable release. |
| Latest stable and `main` | Linux x64 and macOS ARM64 | Experimental. Graphical release packages are available and reports are welcome. The separate Unix CLI archives in development CI lack signed release checksums. |
| < 2.0 | Any | No |

## Security Model & Scope

Agent Bridge is designed as a **fail-closed** local MCP gateway connecting untrusted web prompts (ChatGPT Web, Gemini Web) or local MCP clients to an operator's machine.

The following invariants are treated as security boundaries; any bypass is considered a security vulnerability:

1. **Local-only capability escalation:** An MCP client must never widen its own workspace root, desktop profile (`read-only`, `workspace-write`, `full-control`, `fully-unlocked`), pinned command catalog, browser origin allowlist, or target window selection.
2. **Workspace confinement:** File operations must stay strictly within the operator-selected workspace root and reject path traversal (`..`), absolute paths, symlinks, NTFS junctions/reparse points, and hard links.
   - **Explicit operator opt-in, unified catalogue:** the owner may select a wider file scope (`allowed-roots` or `os-user`) only in the operator-private `unified-v1.json` manifest. An MCP client can never select or widen that scope. `os-user` scope applies only while the active mode is Fully Unlocked; lower modes revert to the workspace policy. File tools still refuse protected authority roots and private state, and still require fresh write observations and filesystem identity checks. Changing the scope changes the authority seal and requires a new OAuth authorization; existing grants are not transplanted.
3. **Single-use observations:** Mutating file, browser, and desktop UI actions must consume a fresh single-use observation token and re-verify target identity before acting.
4. **Secret protection:**
   - Outbound extension OAuth 2.1 tokens must never be written in plaintext to `extensions.json`, `.extensions-admin.json`, logs, or tool responses.
   - Tokens must be protected by OS-native storage (Windows DPAPI, macOS Keychain, or Linux Secret Service) and fail closed if OS secret storage is unavailable.
   - Pre-registered client secrets and optional bearer tokens are referenced only by `AGENT_BRIDGE_EXTENSION_*` environment variable names.
5. **No arbitrary remote shell:** Process tools must execute only operator-pinned SHA-256 entries from private `commands.json`, and must refuse rather than fall back to current-user execution when restricted (Low-IL) launching is unavailable.
   - **Explicit operator opt-in, Fully Unlocked:** direct shell or program sessions exist only when the operator starts the workstation with both `--profile fully-unlocked` and `--enable-processes`. They run with the current user's existing OS permissions, without elevation or a different token. The only exception is the Windows-only `terminal_admin` selection in the private `unified-v1.json`: each `"elevation": "admin"` command then waits for its own UAC consent on the secure desktop. It is refused unless the non-elevated account cannot change the Agent Bridge image, the target program or any directory above them, so Agent Bridge must be installed in an administrator-only directory. The command receives the machine environment only, and its program is never looked up in the working directory or the account's own `PATH`. The workstation delivers the request only to a helper that holds the elevated token of the same account in the same session. An MCP client can never enable them, and lowering the active mode revokes every owned session before the lower mode is confirmed.
6. **Documentary-only Agent Skills:** Bundled scripts inside skill packages must never be auto-executed.
7. **Isolated browser & desktop scope:** Native Chrome sessions must never access personal Chrome profiles, expose a TCP CDP port, or allow arbitrary agent-supplied JavaScript; desktop UI actions must never inject global foreground mouse/keyboard input.
8. **Contained outbound stdio extensions:** Local approval pins the native executable by SHA-256. The child receives an exact environment from the OS safe set, fixed path, and approved variable references. A per-server `inherit_path` opt-in appends the bridge's `PATH`. Import drops literal environment values and rejects arguments that match its secret checks. Extension calls require individual tool grants and the active runtime's profile floor. Downgrades close idle sessions, and subsequent calls close sessions whose registry entry no longer matches or whose configuration or OAuth authority fails the handler's checks.

## Reporting a Vulnerability

**Please do not report security vulnerabilities in public GitHub issues.**

Instead, please use GitHub's **Private Vulnerability Reporting** ("Security" tab -> "Report a vulnerability") on this repository.

Include in your report:
- Affected crate, tool name, or CLI subcommand
- Platform and OS version (Windows / macOS / Linux)
- Minimal reproduction steps or proof-of-concept
- Expected vs. actual security boundary behavior

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
