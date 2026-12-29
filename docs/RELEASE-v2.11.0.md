# Agent Bridge 2.11.0 candidate

This is an unpublished source candidate. [2.10.0](https://github.com/ironlegends/AgentBridge/releases/tag/v2.10.0) remains the published stable release.

## Highlights

- Mission members can request a clean handoff or select specific checkpoint reports. Existing handoffs keep their default format.
- A local supervisor can run independent Swarm attempts under one mission budget and serialize shared measurements.
- Windows x64, macOS arm64 and Linux x64 users can check for updates and verify downloads in the desktop app. Installation remains a local operator action.

## What's New

- A trusted local supervisor can retain a verified measurement across handoffs and export a bounded, redacted record.
- The optional [on-demand list](WORKSTATION-MODES.md#list-fewer-tools) announces at most seven tools. Other permitted tools remain searchable and callable. Default lists, manifests and grants stay unchanged.
- Supported desktop routes now use a pinned Cua Driver 0.88.0 worker in place of WinApp. The native lease/HUD and VDA still govern authorization. The browser API is unchanged.

## Improvements

- Dashboard counters refresh without loading mission details. Mission and session panels reuse a prepared query while checking current handoff state and time.
- The separate [Windows browser bundle](../workers/browser-playwright/README.md#frozen-dependencies) pairs Playwright Core 1.66.1 with Chromium 161.0.8219.4 (revision 1260). The final package still needs qualification.
- The CLI and native desktop use the same outbound MCP SDK, rmcp 3.17.0.

## Bug Fixes

- Background refreshes preserve the active Git draft and selection.
- Schedules keep saving when the state file exceeds 8 KiB, up to the 128 KiB settings limit.
- Recurring mission handoffs exclude cancelled subtasks from open work.
- Windows Codex reviews clean up generated files after saving the receipt so the next review can reuse the dedicated login.

## Breaking Changes

- New builds require Cua Driver 0.88.0, API 0.12.0 and private protocol 1. They reject 0.85.x and other unreviewed combinations. Keep each desktop runtime with its matching package.
- The observation-only Windows contract changes the [bundled catalogue seals](WORKSTATION-MODES.md#generate-and-check-unified-v1json-locally). Check the exact edition and obtain fresh consent for that selection. Existing manifests are not rewritten. Never reuse a passive seal for a foreground grant. Portable and web-code seals stay unchanged.

## Installation & Update

**Before upgrading** — Wait for a published package that meets the [release gates](PUBLIC-RELEASE-SCOPE.md#promotion-gates). Keep an independent recovery channel.

1. Verify the detached signature on `SHA256SUMS` with the trusted [release public key](../licenses/agent-bridge-release-public.pem), then compare the archive digest. Check package signing and notarization separately.
2. Stop writers. Preserve the previous binary, matching settings, database, OAuth state, audit history and resource tree. Schema 8 is unchanged. Install side by side.
3. To roll back, revoke new grants, stop all writers, keep the new state separately and restore the matching 2.10.0 binaries and original private state.

**Desktop qualification** — [Build and package checks](https://github.com/ironlegends/AgentBridge/pull/258) cover the adapted worker. [Native qualification](CUA-DRIVER-QUALIFICATION.md) remains open. See the [platform matrix](UNIX-PARITY.md#capability-matrix) for supported and refused operations.

- Windows Virtual Desktop (Task View) leases allow observation and wait only. Named-desktop effects and capture still require exact package qualification. A separate locally approved application foreground grant requires explicit action delivery and a fresh observation. Delivery alone cannot confirm an effect.
- Linux supports X11 only. Native Wayland and XWayland fail closed. The X11 action fixtures still need to run against the exact rebuilt worker.
- macOS requires Apple Silicon, protected helper installation and explicit local consent. Hosted packaging does not qualify interactive TCC, semantic or foreground effects. No physical Mac session was tested.

The [0.85.0 development evidence](CUA-DRIVER-QUALIFICATION.md#0850-development-evidence-december-23-2026) covers earlier builds. It distinguishes Windows packaged CLI and Workstation smoke checks from current-desktop semantic and STOP tests and Virtual Desktop observation. Hosted Linux and macOS development packages passed native panel startup and CLI/driver checks. These results do not qualify a final 2.11.0 package, signature, installation or application effect.

[Changelog](../CHANGELOG.md)

**Full Changelog:** [v2.10.0 to main](https://github.com/ironlegends/AgentBridge/compare/v2.10.0...main)
