# Agent Bridge 2.11.0 candidate

[Changelog](../CHANGELOG.md) · [Cua qualification](CUA-DRIVER-QUALIFICATION.md) · [Release gates](PUBLIC-RELEASE-SCOPE.md#promotion-gates)

This source candidate is not yet a published stable release. The current published 2.10.0 packages remain available; they are not replaced by the candidate.

## Desktop operations

- A single pinned Cua Driver 0.88.0 worker replaces WinApp in the affected desktop routes. The native lease/HUD and VDA remain authorization dependencies. The migration leaves the browser API unchanged.
- The separate [Windows browser bundle](../workers/browser-playwright/README.md#frozen-dependencies) on `main` pairs Playwright Core 1.66.1 with Chromium 161.0.8219.4 (revision 1260). The final package still needs qualification.
- Windows Virtual Desktop (Task View) leases allow observation and wait only. Named-desktop effects and capture still require exact package qualification. A separate locally approved application foreground grant requires explicit action delivery and a fresh observation; delivery alone is not proof of an effect.
- Linux desktop scope is X11. Native Wayland and XWayland fail closed. The rebuilt 0.88.0 worker still needs the X11 action fixtures on its exact bytes.
- macOS targets Apple Silicon, with protected helper installation and explicit local consent. Hosted native packaging does not qualify interactive TCC, semantic or foreground effects. No physical Mac session was tested.

## Qualification status

The historical 0.85.0 [development evidence](CUA-DRIVER-QUALIFICATION.md#0850-development-evidence-december-23-2026) separates the previous Windows packaged CLI/Workstation smoke and the actual current-desktop semantic/STOP and Virtual Desktop observation fixtures. The hosted Linux/macOS development packages passed native panel startup and CLI/driver checks. Those receipts bind earlier source and artifact identities, not this 2.11.0 candidate. No final stable package, signature, installation or application effect is claimed here.

## Upgrade and rollback

1. Before installing any future published package, verify the detached signature on `SHA256SUMS` with the trusted [release public key](../licenses/agent-bridge-release-public.pem), then compare the archive digest. Verify signing and notarization status for the package separately.
2. Stop writers and preserve the previous binary, matching settings, database, OAuth state, audit history and resource tree. Schema 8 is unchanged. Install side by side; do not mix the old and new desktop runtimes.
3. The Windows observation-only contract changes the [bundled catalogue seals](WORKSTATION-MODES.md#generate-and-check-unified-v1json-locally). Check the exact edition and obtain fresh consent for that selection. Existing manifests are not rewritten. A foreground grant is distinct; never reuse a passive seal for it. Portable and web-code seals remain unchanged.
4. To roll back, revoke new grants, stop all writers, keep the new state separately and restore the matching 2.10.0 binaries and original private state. Keep an independent recovery channel before migrating an existing installation.

See the [platform matrix](UNIX-PARITY.md#capability-matrix) for supported and refused operations. Publication and installation remain separately gated.
