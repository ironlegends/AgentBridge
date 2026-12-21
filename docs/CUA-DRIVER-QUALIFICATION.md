# Cua Driver qualification

Cua is the only UI execution engine in the **candidate Windows Workstation
bundle** and on its private Linux X11 route. The verified lease/HUD helper
and VDA remain authority dependencies, not alternate input engines. Browser
automation is unchanged. This does not describe an already installed version.

| Route | Verified locally | Not claimed |
| --- | --- | --- |
| Windows x64 Workstation | Approved app/owned dialog: bounded UIA click, ordinary text replacement with readback, verified ScrollPattern/RangeValue, exact window WGC PNG, app-opted same-window drag; invalid scope/replay and STOP refused. An isolated RSCode 1.151.0.5 opened Manage → Settings; that editor's SetValue did not change the file. | Global input, arbitrary drag, remote OAuth or generic text support. Observe an app effect even when a click/drag was accepted. |
| Linux x64 **X11**, pinned private runtime | Actual Agent Bridge MCP against isolated Xvfb: exact 220×140 Composite capture under an overlapping sibling, selected click/Enter/up/down wheel events, one app-opted window drag with observed drop, and private mid-movement cancellation before Drop. Prior runtime only offered wait. | Wayland/XWayland, ARM64, semantic text on this route, generalized drag, a Linux Workstation STOP surface or a release package. |
| macOS | Existing direct local focused AX route remains. The Cua exact-window native work is a separate source draft, not an active binary. | Any Cua macOS action or screenshot shipped/verified here. Existing local AX consent explicitly excludes screenshots. |

The same one-use observation, approved process/window identity and supported
action checks remain in force. Windows app-scoped UIA reads may include an
owned dialog; no per-row HWND is exposed by Cua. Native actions independently
verify their actual root. Linux's scoped click/wheel/key receipts acknowledge
delivery, not an application effect. Cancel cannot retract a Drop already
admitted, and uncertain dispatch is never retried automatically.

See [pinned inputs and app opt-ins](../native/cua-patches/README.md). The
separate Windows local-window inspection route is unchanged, as is macOS
local accessibility. Neither is a fallback within a Cua request.
