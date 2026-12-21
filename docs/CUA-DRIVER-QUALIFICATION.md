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
| Windows Workstation MCP | File bundle pins, scope without approval, approved semantic click and text replacement, observable app effects, invalid input/replay, STOP, and dedicated-desktop lease boundary. |
| Windows private Cua driver | Both approved main and owned dialog edits changed, and the dialog checkbox toggled. A sibling-window token with the same PID was refused for the main window, sibling text unchanged. The fixture foreground witness did not change. |
| Windows RSCode 1.151.0.4 | An isolated profile opened Manage then Settings through Workstation MCP semantic Invoke. A separate target-window-only visual witness showed the real Settings panel; the measured foreground HWND was unchanged. Menu names are redacted unless their classification is known, so the test used an exact-app, read-only witness to identify them. Neither search field provided an actionable UIA Edit. No remote OAuth claim. |
| Linux | Agent Bridge Linux build and earlier direct Xvfb Cua window selection, not Cua effects through the Linux gateway. |
| macOS | Upstream archive and target pins only. No native validation claimed. |

**Remaining scope:** Workstation screenshots, scrolling/dragging, batch/global
keys and passive leased desktop effects are not yet qualified. The derivative
has a WGC-only Windows capture path, but the gateway does not expose an
unqualified image path. Cua does not return an HWND per observed UIA row, so
Tree reads are app-scoped, not a proof of isolation from a transient owned
dialog; the action itself verifies its selected UIA element's native root.
The separately approved Windows, Linux and macOS local-window backend remains
unchanged; portable Cua input is not yet connected there.
