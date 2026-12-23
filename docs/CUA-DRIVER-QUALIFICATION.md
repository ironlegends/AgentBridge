# Cua Driver qualification

Cua is the only UI execution engine in the **candidate Windows Workstation
bundle** and on its private Linux X11 route. The verified lease/HUD helper
and VDA remain authority dependencies, not alternate input engines. Browser
automation is unchanged. This does not describe an already installed version.

| Route | Verified locally | Not claimed |
| --- | --- | --- |
| Windows x64 Workstation | Approved app/owned dialog: bounded UIA click, ordinary text replacement with readback, verified ScrollPattern/RangeValue, exact window WGC PNG, app-opted same-window drag; invalid scope/replay and STOP refused. An isolated RSCode 1.151.0.5 opened Manage → Settings; that editor's SetValue did not change the file. | Global input, arbitrary drag, remote OAuth or generic text support. Observe an app effect even when a click/drag was accepted. |
| Linux x64 **X11**, pinned private runtime | Exact Composite capture, scoped synthetic click/key/wheel and app-opted drag through MCP on isolated Xvfb. Capture, scroll and drag also passed using the runtime extracted beside the test CLI from a private staging archive. | Native Wayland, XWayland, ARM64, semantic text, generalized drag, Workstation STOP or an installed Desktop package. |
| macOS | Existing direct local focused AX route remains. The Cua exact-window native work is a separate source draft, not an active binary. | Any Cua macOS action or screenshot shipped/verified here. Existing local AX consent explicitly excludes screenshots. |

The same one-use observation, approved process/window identity and supported
action checks remain in force. Windows app-scoped UIA reads may include an
owned dialog; no per-row HWND is exposed by Cua. Native actions independently
verify their actual root. Linux's scoped click/wheel/key receipts acknowledge
delivery, not an application effect. Cancel cannot retract a Drop already
admitted, and uncertain dispatch is never retried automatically.

### Linux 0.85.0 candidate (not release evidence)

The scoped X11 field edit was exercised in the **0.81.1** Xvfb fixture;
0.85.0 still requires the rebuilt private worker and that fixture on its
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

See [pinned inputs and app opt-ins](../native/cua-patches/README.md). The
separate Windows local-window inspection route is unchanged, as is macOS
local accessibility. Neither is a fallback within a Cua request.
