# Agent Bridge 2.9.0

[Downloads and qualification](https://github.com/ironlegends/AgentBridge/releases/tag/v2.9.0) · [Changes since 2.8.0](https://github.com/ironlegends/AgentBridge/compare/v2.8.0...v2.9.0) · [Changelog](../CHANGELOG.md)

## Connect a pinned OAuth client

On Windows, a client such as Claude can use the same unified Workstation profiles as a dynamically registered client. [Set up a dedicated CIMD issuer](QUICKSTART.md#connect-a-pinned-cimd-client) with a new HTTPS origin, an empty private OAuth state directory, an explicit client metadata URL and an exact HTTPS callback. Existing DCR connections and read-only pilots keep their permissions.

Compare the request ID, client, resource, callback and tool contract on the local approval screen. Check the maximum profile and file scope before approving. **Fully Unlocked can run programs with your account's permissions.** With `os-user`, file tools can also reach personal files outside the project while Fully Unlocked is active. Use a workspace-scoped manifest for a first check. Hosted sign-in with unified access still needs verification in each client.

## Other changes

- [Code Mode](WORKSTATION-MODES.md#enable-code-mode) lets a Web client combine bounded project reads and filter the results locally. New Windows manifests default to `restricted-code-mode` with 50 tools. For Fully Unlocked choose `--edition code-mode`, or use `--edition original` for the previous 46-tool catalogue. Existing manifests stay unchanged.
- [Settings → Code Mode](WORKSTATION-MODES.md#check-code-mode-usage) shows usage by client and session. It marks incomplete history and distinguishes estimated context savings from measured traffic.
- Unix stdio supports [signed mission actors](UNIX-PARITY.md#signed-actors-over-stdio). On macOS and Linux the attached panel can start or restart an existing, verified user service. Windows adds native controls for approved local reviews.

## Upgrade and rollback

1. Verify the detached P-256 signature on `SHA256SUMS` using a trusted copy of the [release public key](../licenses/agent-bridge-release-public.pem). Compare the chosen archive's SHA-256 with the signed list.
2. Stop all writers. Save private copies of the database, settings, OAuth state and `audit-history`. Install side by side. Keep the selected automation directories in place and [check the existing manifest](QUICKSTART.md#install-the-windows-release-portable-zip) before restarting.
3. Create a fresh selection and grant for a different catalogue, CIMD client or authority. Keep the previous installation and its matching state for rollback.
4. **Before returning to 2.8.0**, revoke grants for the new selection, stop all writers and preserve the new history separately. Restore the original settings and pre-upgrade history. Version 2.8.0 can discard [audit records for newer MCP methods](MCP-MODERNIZATION.md#trace-context-sep-414).

## Packages and limits

Windows x64 has portable desktop and standalone CLI ZIPs. The desktop requires WebView2. Windows binaries have no Authenticode signature. macOS Apple Silicon has an ad-hoc signed desktop ZIP without notarization. Ubuntu 24.04 x64 has a desktop `.deb`. Each desktop includes a companion CLI. The release also includes a Rust source ZIP and an MPL source companion.

The stable Windows bundle retains the [native helper and browser versions from 2.8.0](RELEASE-v2.8.0.md#packages-and-limits). Exact window capture still requires a separate experimental build. Restricted process execution remains unavailable. See the [platform matrix](UNIX-PARITY.md#capability-matrix) and [Windows notices](RELEASE-NOTICES.md#290-inventory).
