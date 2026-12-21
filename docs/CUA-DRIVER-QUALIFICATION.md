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

### Native Wayland boundary

The X11 adapter refuses named or inherited Wayland sockets before X11
selection, and checks the XWayland extension separately. The local WSLg
Wayland registry exposed no selected-toplevel image source; Xvfb and
XWayland are not native Wayland proofs.

A new route needs a compositor-owned window handle tied to fresh local
consent and a frame from that window alone. A verified GNOME Shell actor
or a compositor's exact toplevel source is a candidate, not a capability
advertised here. Title/app ID matching does not establish process ownership.
Do not fall back to a monitor, cropped output, or global input. A portal's
window-only stream would need its own local selection grant; it does not
inherit an Agent Bridge X11 authorization.

See [pinned inputs and app opt-ins](../native/cua-patches/README.md). The
separate Windows local-window inspection route is unchanged, as is macOS
local accessibility. Neither is a fallback within a Cua request.
