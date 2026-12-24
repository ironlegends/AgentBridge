# Agent Bridge native resources

The native helper is an owned, private IPC child of Agent Bridge. It does not run
the DeskMCP application, gateway, control panel or file-based coordinator.

`Hud.cs` adapts the window mover and safety overlay from DeskMCP's
`control-panel/wpf/AgentDesktopControl.cs`. `NativeApi.cs` adapts desktop API
bindings from `agent-desktop-host/Program.cs`. Baseline: DeskMCP 0.9.17,
commit `e614f938db7f592566384c87a86af2f4ec74cca7`, Apache-2.0. The Apache license is
included in `notices/DESKMCP-APACHE-2.0.txt`. Agent Bridge supplies the private
bounded protocol, owner heartbeat, identity validation and lease authority.

The Cua Driver executable is derived from the MIT-licensed tag `cua-driver-rs-v0.85.0`.
The source patch in `native/cua-patches/` documents its app-scoping changes.
Its companion UIA executable is unchanged from the pinned upstream release.
The two executable hashes are enforced by the packager and the Rust resource loader.
The bundle preserves the upstream Cua license and third-party notices.

VirtualDesktopAccessor, Ciantic and contributors, is MIT-licensed. Source commit:
`8172097993b1194e3d5e2ff38421ebb06f867b6c`. The package includes the upstream MIT
license, source commit and fixed DLL pin. Desktop 1 is never leased or removed.

The helper is a self-contained .NET 10.0.15 WPF WinExe. Its package includes the
.NET license and third-party notices from the selected SDK. It exposes no network
listener and requests the ordinary caller token (`asInvoker`, `uiAccess=false`).
