# Cua Driver qualification

The 0.88.0 candidate uses the same pinned Cua private worker for the
Windows Workstation, X11 and new macOS exact-window paths. The verified
lease/HUD helper and VDA remain authority dependencies, not alternate
input engines. WinApp is removed from these candidate routes. The
[Windows browser worker](../workers/browser-playwright/README.md) has separate dependency pins.
This candidate still awaits qualification and publication.

## API compatibility and artifact admission

The following inclusive ranges apply to Windows x64, Linux x64 and macOS
arm64. Only the listed combination is supported.

| Field | Minimum | Supported range |
| --- | --- | --- |
| Private worker protocol (`protocol_version`) | 1 | [1, 1] |
| Driver (`metadata.driver_version`) | 0.88.0 | [0.88.0, 0.88.0] |
| API contract (`metadata.contract_version`) | 0.12.0 | [0.12.0, 0.12.0] |

Even a patch release needs explicit review of the worker contract, native
patches and locked dependencies before inclusion. Missing, unknown and
suffixed versions fail the handshake.

The [0.88.0 release](https://github.com/trycua/cua/releases/tag/cua-driver-rs-v0.88.0)
moves desktop tools into the shared wire registry. Each scoped adapter uses
that registry and the host still controls the lease, consent and revocation.
The macOS foreground receipt now describes HID delivery as `global_input`.
It still needs the foreground grant and does not confirm an application effect.

New builds reject 0.85.x and 0.86.0. They also reject 0.87.0 even though it
reports API 0.12.0. A future version needs an explicit contract review,
passive fixtures and separate artifact qualification for every target.
Earlier results below refer only to the exact historical builds.

Run `cargo test --locked -p agent-bridge --lib cua_driver::tests::private_worker_contract -- --exact`
to check synthetic replies, request correlation and worker identity without
launching a driver. This test covers the client parser only.

Each platform binary separately needs verified provenance and its own
approved SHA-256. An upstream signature, a matching API or two identical
builds cannot authorize a new digest. The patched binaries still require
native package qualification before release.

### 0.85.0 development evidence (December 23, 2026)

The driver artifacts tested on December 23 were produced from Agent Bridge
`dda053421940c5253ed1badf4824a75ce78297b2` (Windows local build; native
Linux/macOS producer run `51465452172`).

- Windows: driver `5e22ca15c1878f89610a1e59026a8b5c1dc37209f6468bda15bc251992386c8a`
  and preserved host test binary
  (`3fcf58a628a594edd53b4e4e35931a28782459509ce88225f8b5e2ba57e27a79`)
  passed current-desktop fixture semantic actions and STOP
  (private receipt SHA-256
  `12f88f14b42dd826c2b35c802fe7ca347f300f67e37b410871b9ef4dd8c8aa11`).
  Passive Virtual Desktop observation, wait and cleanup passed separately
  (private receipt SHA-256 `d09bb9f9dd0d33433bfa2fe1685617b41c97b92839b624c8ac40d70d027513a4`).
  Neither proves virtual-desktop mutation, foreground physical input or screenshots.
- The Windows development ZIP from
  `2f05f91409f6f938a30c364cffbbd3af9eff4b08`
  (SHA-256 `0491c2d72cf315c86cec529a8723f4733b40f4c5bed907b09e4ea66827455540`)
  passed isolated CLI/stdio and read-only Workstation startup, catalogue seals,
  native helper handshake, authenticated shutdown and cleanup
  (private receipt SHA-256
  `874eb682c8fdad2d3cd884642ee9232bd898b9c46c52dc4010f3e9d2e2832307`).
  No GUI/WebView, Cua window observation/action, physical input or external OAuth
  was exercised in that package.
- Hosted native Linux x64 and macOS arm64 development packaging from that
  same commit passed (consumer run `51469508902`): desktop panel startup,
  standalone CLI archives and extracted Cua version/hash checks. The macOS
  package is not notarized. These checks do not qualify Cua window effects
  or native operator-consented TCC. No physical Mac session was exercised.

A later exact 2.11.0 frozen-source Windows fixture passed current-desktop
semantic/STOP and opt-in drag, but named-desktop capture returned unsupported.
The active named fixture diagnostic established successful `WDA_NONE`, visible
nonlayered 500×350 bounds and two 0×0 WGC items (private receipt SHA-256
`ab42929ff5c8ef5ef9fd7947a7f8a3f416b1e68d71e8cf500ed3c9dad060d15e`).
The replacement exact-HWND PrintWindow Windows producer built and verified
(private producer receipt SHA-256 `4fe3f55a92c5cc6fc6fe6d38e97dff6fdb7373e8a82f83f7653859882f5d666f`).
That producer used the [previous Windows pin](https://github.com/ironlegends/AgentBridge/blob/75fd0464e16ce3134366b62088060a0d894cc6c0/native/cua-patches/cua-driver-windows-x64.sha256).
The December 23 results apply to the earlier driver.

### Windows 0.85.0 build identity (December 29, 2026)

The [historical Windows pin](https://github.com/ironlegends/AgentBridge/blob/0c754fa6dff0d30d0737324e6c1b1ea1968cd303/native/cua-patches/cua-driver-windows-x64.sha256)
identified the reproducible MSVC build from `aa9c2d6`. The [hosted measurement](https://github.com/ironlegends/AgentBridge/actions/runs/52470925098)
and the independent local build agree on the executable and receipt digests.
The two earlier [Windows attempts](https://github.com/ironlegends/AgentBridge/actions/runs/52456954285)
produced the same bytes and failed admission against the previous pin.
The hosted report contains build metadata only. The derivative has no
Authenticode signature and the upstream signature covers only the upstream archive.
No desktop interaction was tested on these bytes. Native promotion still
requires the exact host and driver to pass the [named desktop fixture](../native/cua-patches/qa/windows-named-desktop.md).

These are separate exact-candidate receipts, not promotion evidence for a
later commit. Windows and X11 results in the following table remain
historical **0.81.1** proofs where not explicitly repeated above.

| Route | Historical fixture evidence | Not claimed |
| --- | --- | --- |
| Windows x64 Workstation | Approved app/owned dialog: bounded UIA click, ordinary text replacement with readback, verified ScrollPattern/RangeValue, exact window WGC PNG, app-opted same-window drag; invalid scope/replay and STOP refused. An isolated RSCode 1.151.0.5 opened Manage → Settings; that editor's SetValue did not change the file. | Global input, arbitrary drag, remote OAuth or generic text support. Observe an app effect even when a click/drag was accepted. |
| Linux x64 **X11**, pinned private runtime | Exact Composite capture, scoped synthetic click/key/wheel and app-opted drag through MCP on isolated Xvfb. Capture, scroll and drag also passed using the runtime extracted beside the test CLI from a private staging archive. | Native Wayland, XWayland, ARM64, semantic text, generalized drag, Workstation STOP or an installed Desktop package. |

The same one-use observation, approved process/window identity and supported
action checks remain in force. Windows app-scoped UIA reads may include an
owned dialog; no per-row HWND is exposed by Cua. Native actions independently
verify their actual root. Linux's scoped click/wheel/key receipts acknowledge
delivery, not an application effect. Cancel cannot retract a Drop already
admitted, and uncertain dispatch is never retried automatically.

### Linux 0.88.0 candidate (not release evidence)

The scoped X11 field edit was exercised in the **0.81.1** Xvfb fixture;
0.88.0 still requires the rebuilt private worker and that fixture on its
exact bytes. The application explicitly offers a field. An ordinary GTK
or Qt field does not gain this contract from a driver update.

Distinct Wayland routes exist upstream: GNOME WinRects API 9 or later can
capture one actor (ID and PID); KWin can capture a window UUID; niri can
capture a toplevel on compositors advertising an exact source. The generic
niri route also falls back to a display crop, and generic input may use a
compositor seat. Neither is an Agent Bridge exact-window operation. No
Wayland route is advertised by this candidate. A native consent/selection
bound to a particular compositor and surface is required first.

### Native Wayland boundary

The X11 adapter refuses named or inherited Wayland sockets before X11
selection, and checks the XWayland extension separately. The local WSLg
Wayland registry exposed no selected-toplevel image source; Xvfb and
XWayland are not native Wayland proofs.

**GNOME preflight (not shipped).** [Cua 0.81.1 WinRects](https://github.com/trycua/cua/tree/cua-driver-rs-v0.81.1/libs/cua-driver/wayland-helper/winrects%40cua)
API 13 includes exact actor capture (API 9; bounded preview since API 10).
Its rows have a Shell sequence and PID but no native client type; its
full capture permits PID 0. The Cua bus-owner check attests the Shell,
not the extension code. Do not enable the stock helper for this route.

- Reuse Cua's actor capture and verified unique Shell bus owner. Require
  the exact reviewed helper in the approved local session with no
  broader exposed access; version alone is not a pin. Report unavailable
  without it. Use bounded preview only. This grant does not allow input.
- Bind a fresh, one-use local approval to one live actor in that Shell
  instance, native Wayland type and a positive client PID with the same
  local process incarnation. In [Mutter 49.0](https://github.com/GNOME/mutter/blob/49.0/src/wayland/meta-window-wayland.c#L714-L719),
  public Wayland clients get their [PID from connection credentials](https://github.com/GNOME/mutter/blob/49.0/src/wayland/meta-wayland-client.c#L133-L145).
  Require that provenance and same PID namespace; no title, app ID,
  geometry or XWayland matches. Recheck the same live target and grant
  before painting the actor and again before returning its frame.
- Qualify one isolated native GNOME session through Agent Bridge MCP:
  approve one solid-color toplevel; another toplevel of the same process
  covers part of it with a different color. Only approved pixels may
  appear. Refuse the sibling, XWayland and expired/revoked approval
  before capture; never crop a monitor or send global input. Record the
  exact Mutter/helper build. No public capability until this passes.

A portal's window-only stream is a separate local selection grant; it
cannot inherit an Agent Bridge X11 authorization.

### macOS installation boundary (source candidate)

`--local-window-foreground` is a separate local selection mode on the
Unix CLI and locally configured Web workstation. It requires the exact
active window and a separate native owner prompt. Each optional drag or
bounded navigation-key request must specify `delivery_mode:"foreground"`,
use a current one-use observation and stay inside that window. A drag
also needs the exact authorized screenshot. No automatic activation,
fallback or profile-based grant is permitted. A focus/scope change
interrupts input; closing the local session revokes the lease. The
candidate uses Cua's guarded input path and separate dispatch receipts,
not a claim of application effect. A blocked OS call may delay cleanup.
Both semantic and foreground effects recheck the private lease immediately
before native mutation. Web Workstation admission closure or STOP/generation
change invalidates the observation and interrupts the worker; the local
stdio route remains bound to the selected session. An effect already submitted
to the OS cannot be cancelled retroactively; never retry an uncertain receipt.

Native Wayland remains unavailable for this scope until its compositor
can attest an exact active surface and cancel/clean up a gesture without
retargeting. No XWayland or desktop-pixel fallback is provided.

Hosted macOS arm64 packaging uses the exact pinned, signed helper; local
interactive TCC and semantic/foreground effects remain unqualified. The
installation must place the executable and its parent chain on a local,
ownership-enforcing volume, protected against replacement by untrusted
principals (root ownership and no group/other write or permissive Darwin
ACLs). Install only into a dedicated protected location; do not alter
system-wide ACLs. A user-writable extracted archive is not evidence of
safe Cua execution. Report refusal without the qualified installation.
The ordinary local AX prompt does not authorize pixels. Generic drag
and arbitrary shortcuts are not qualified by the source projection.

### Windows local named desktop (source candidate)

The historical Win32 control and WM_PRINT engine has been removed from
this route. The Cua worker is launched into the approved named desktop;
the native host retains its identity, authorization, lease and status
duties. A Workstation archive reuses its single Cua runtime under its
verified resource tree; a standalone CLI archive has that runtime beside
the CLI. Both layouts are checked against the same pins, and an ambiguous
dual installation is refused. The exact named-desktop fixture must
confirm capture and effects (including scrolling, keys and rejection of
a sibling or revoked observation) before promotion.

See [pinned inputs and app opt-ins](../native/cua-patches/README.md).
