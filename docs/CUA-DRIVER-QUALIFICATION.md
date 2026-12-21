# Cua Driver cutover qualification

Windows Workstation uses a private [Cua 0.81.1 derivative](../native/cua-patches/README.md).
The sealed schema-2 Windows resource bundle contains only Cua and the existing
lease/HUD authority helper and VDA dependency. No second UI execution engine
is available on that Workstation route. Browser automation is unchanged.

The owner selects one exact executable in the local `cua_interactive_app` manifest
field. No existing grant is expanded. Calls bind the window, process incarnation,
desktop, current authorization and an opaque one-use observation. A direct
owned dialog may be selected separately. Driver-side UIA verifies the live
element's process and its native root or directly owned dialog before invoking
a control. No cursor, keyboard, focus, desktop capture or temporary window-state
fallback is used by these actions. Success for text requires matching value
readback; clicks may execute without an effect receipt and are never replayed.

| Case | Local qualification |
| --- | --- |
| Windows Workstation MCP | File bundle pins, scope without approval, approved semantic click and text replacement, observable app effects, verified UIA ScrollPattern with application-side offset, invalid input/replay, STOP, and dedicated-desktop lease boundary. |
| Windows private Cua driver | Both approved main and owned dialog edits changed, and the dialog checkbox toggled. A sibling-window token with the same PID was refused for the main window, sibling text unchanged. The fixture foreground witness did not change. |
| Windows RSCode 1.151.0.5 | An isolated instance opened Manage then Settings through Workstation MCP using genuine UIA Name and semantic Invoke. MCP returned exact-window PNGs from Cua Windows Graphics Capture: they show the real menu and Settings panel. Foreground HWND unchanged, consumed observation and capture after STOP or profile downgrade refused. RSCode Settings reported no actionable Edit. The file editor reported an Edit but ignored semantic SetValue: the actual editor text and scratch file remained unchanged. No remote OAuth claim. |
| Linux | Agent Bridge Linux build and earlier direct Xvfb Cua window selection, not Cua effects through the Linux gateway. |
| macOS | Upstream archive and target pins only. No native validation claimed. |

The Windows screenshot is captured only from the approved application
window; no desktop capture or composited fallback is offered. Names come
from UIA Name for supported controls, never a value, help text or MSAA
fallback. Screenshot availability can vary by window/minimization.

Scroll requires a fresh selector and direction. It uses UIA ScrollPattern or a
matching native ScrollBar's writable RangeValue step, checks movement through the
same provider, and never simulates a wheel. The Windows ScrollPattern fixture
measured 0 to 180 in its own offset. A separate native RangeValue ScrollBar moved
from 20 to 27; the wrong axis did not move it and replay was refused.

An explicitly opted-in Windows app can expose a same-window drag: no pointer,
system input, native drag-and-drop fallback or cross-window transfer. Coordinates
are client pixels. The gateway advertises drag only for the opted-in window at
Fully Unlocked. An app-side observer must confirm the actual drop.

**Remaining scope:** Physical clicks, wheel input, arbitrary/cross-window drag,
global keys and passive leased desktop effects are not qualified. Cua does not return an HWND per
observed UIA row, so tree reads are app-scoped, not proof against a transient owned
dialog; the action itself verifies its selected UIA element's native root.
In the local Linux X11 provider, only selected-window screenshots have moved to
Cua: exact X server/PID/XID/foreground verification, same-client drawable subtree
and XComposite backing pixmap only. No desktop or uncomposited-window fallback.
Local approval, native identity checks and single-use observations still apply.
The local Windows/macOS path and Unix input routes are not yet consolidated.
