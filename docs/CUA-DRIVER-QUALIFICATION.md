# Cua Driver cutover qualification (local candidate, not for release)

Driver: [Cua 0.81.1](https://github.com/trycua/cua/releases/tag/cua-driver-rs-v0.81.1). No deployment, change of grants or change to browser automation. Do not release this branch: it intentionally refuses operations whose scope Cua cannot enforce.

Cua is staged offline with `scripts/rust/stage-cua-driver.py`: the archive must match the target's pinned SHA-256; only the worker (and its UIA companion on Windows) is extracted. No daemon, public listener or install script. The test-only host sends one bounded, image-free `get_window_state` to a contained, generation-bound private worker. The host owns the window identity, process incarnation, lease, cancellation, redaction and one-use observation. No caller-supplied PID, HWND, tool name, executable or raw worker response.

| Case | Result |
| --- | --- |
| Windows, Agent Bridge `tools/call` against an owned GUI fixture | Window selection and semantic read reach Cua; observed the fixture editor. Write denied with no change; replay and screenshot refused. |
| Windows, driver-only classic Edit and checkbox | Edit's actual value changed. Checkbox toggled despite unverified effect receipt. An unconfirmed effect must never be replayed. |
| Linux, isolated Xvfb, two windows in one process | Direct Cua worker returned selected window metadata, not qualified AT-SPI controls. |
| macOS | Archive and target pin present. No OS execution claimed or required as a validation criterion. |

**Blockers before default use.** [Windows observation](https://github.com/trycua/cua/blob/cua-driver-rs-v0.81.1/libs/cua-driver/rust/crates/platform-windows/src/tools/get_window_state.rs) documents that owned dialogs can be folded into the parent tree. The bridge must prevent out-of-scope acquisition, not merely omit their metadata afterward. [Windows clicks](https://github.com/trycua/cua/blob/cua-driver-rs-v0.81.1/libs/cua-driver/rust/crates/platform-windows/src/tools/click.rs) may fall back to targeted pointer input. [Windows value writes](https://github.com/trycua/cua/blob/cua-driver-rs-v0.81.1/libs/cua-driver/rust/crates/platform-windows/src/tools/set_value.rs) arm temporary window-state guards; force-kill cannot guarantee upstream destructors run. [Linux value writes](https://github.com/trycua/cua/blob/cua-driver-rs-v0.81.1/libs/cua-driver/rust/crates/platform-linux/src/tools/set_value.rs) can use keyboard input. X11 AT-SPI routing, Wayland exact-source capture and a macOS AX-window-to-window-ID binding are not established. Default builds do not send these operations to the driver.

**Next:** obtain a strict, pre-dispatch window-only/no-fallback worker mode, then qualify it through the public MCP tools with a controlled dialog, independent effect readback, foreground preservation, revocation mid-call and two client grants. Only then replace the separate local-selection backends and remove obsolete release resources and qualification fixtures. Existing HUD, owner selection, STOP and client authorization are policy, not competing UI motors.
