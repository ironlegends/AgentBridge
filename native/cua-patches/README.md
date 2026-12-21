# Cua Driver 0.81.1, scoped Windows derivative

The upstream source is the [Cua Driver v0.81.1 tag](https://github.com/trycua/cua/tree/cua-driver-rs-v0.81.1).
Use the GitHub source ZIP for that tag (SHA-256 `f7d9c88f97650e4b5409bf70c8a95fde02b95eb931201e530034d45aa14d09f3`).
From `libs/cua-driver/rust`, apply `0001-app-scoped-effects.patch` with `git apply`;
it preserves the ordinary Cua behavior outside the private Agent Bridge worker.
With the original lockfile, Rust 1.99.1 MSVC, MSVC 14.52.37025 with official x64
Spectre CRT and Windows SDK 10.0.26100.0, the qualification build used:

```text
cargo build --offline --locked -p cua-driver --bin cua-driver --config profile.dev.debug=0
```

The Windows packager and both verifiers use the checked-in
[`cua-driver`](cua-driver-windows-x64.sha256) and [`UIA companion`](cua-driver-uia-windows-x64.sha256) pins.
Different bytes require a new coordinated pin and qualification, not a fallback to
the stock driver. Retain upstream MIT and third-party notices. The qualification
binary has no Authenticode signature; its compiled pin and sealed manifest are
not an Authenticode or public release signature.

## Opt-in Windows window gestures

Only a trusted app implementing this contract should set the Win32 property
AgentBridge.Cua.WindowDrag.V1 on its exact top-level window. Set a fresh
nonzero per-window cookie (at most 0x3fffffff); remove it and cancel local
state on teardown or opt-out. This is capability discovery, not identity or
consent. Agent Bridge still requires its local approval, Fully Unlocked,
that same observed window and a fresh observation.

Register an application message with the same name. Ignore it unless
wParam >> 2 is this window's current cookie; wParam & 3 is begin (0),
move (1), drop (2) or cancel (3). lParam contains signed client x/y (low/high
word); cancel ignores coordinates. Validate points and gesture state in the
receiver, never change message filters or treat the cookie as a secret.
Never forward the message, set global pointer capture, emit simulated input
or implement privileged actions. Apply effects only on a valid drop in this
window. Clear pending state on cancel, resize, opt-out or an app-side timeout.
The driver sends eight timed moves and cancels on interruption. A drop already
queued before STOP cannot be recalled; independently observe the app afterward.

## Linux local X11 capture and controls

The Linux derivative applies 0002-linux-agent-bridge-x11-capture.patch and then 0003-linux-agent-bridge-x11-controls.patch to the
same Cua source. The selected display and window come only from existing
local foreground approval. The private worker reads the approved window's
Composite backing pixmap, verifies the server-attested PID of its drawable
subtree under a bounded grab, and never reads root or screen pixels. No
Wayland, XWayland, AT-SPI tree or mutation is provided by this capture tool.
The local caller independently revalidates the window after capture.

Ubuntu 24.04 x86_64 qualification builds from the pinned source and original
lockfile using Rust 1.99.1 and a zero-debuginfo dev profile:

    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p cua-driver --bin cua-driver

The CLI and Linux development packager share
[cua-driver-linux-x64.sha256](cua-driver-linux-x64.sha256). Stage only that
exact ELF. Build with path remapping for the source, Cargo cache, target
and home roots (and the corresponding C compiler file-prefix maps), then
strip symbols at link time; never add an unremapped debug image to an archive.
Stage only that binary, named cua-driver, next to the CLI in cua-runtime/.
The runtime location override is for isolated unit fixtures only.
Without it the route refuses capture; the former X11 pixel/PNG implementation is gone.
macOS, Wayland and full Unix semantic parity need separate qualification before cutover.

The 0003 Linux patch also replaces the local X11 tree and existing bounded
click/special-key delivery and permits one exact-window up/down wheel step. One private worker retains the exact approved
X11 connection and selected controls from observation to action. It consumes
them before dispatch, refuses replacement, geometry changes or foreign
drawables, and sends only a single press/release pair to the exact client
window. These are X11 synthetic events: acknowledged dispatch is not
application effect verification. No XTest, global pointer, focus escalation,
typing or key-combination fallback is enabled. Local desktop consent and
OS identity checks still run before and after the worker call. An independent deadline shuts down the same X11 socket if a server grab stalls; an effect with an unknown outcome must not be retried. The worker verifies the approved UID, process birth, exact executable and on-disk identity in that scope.


## Opt-in X11 window gestures

A trusted application may set the X11 property
`_AGENT_BRIDGE_CUA_WINDOW_DRAG_V1` on its exact locally approved window to
one fresh nonzero 32-bit CARDINAL. Remove or rotate it on opt-out, restart
or resize. It is discovery only, not authentication: an X11 client can
send ClientMessage events. Use it only for local, nonprivileged behavior.

Accept only 32-bit ClientMessage events of that same atom on that XID.
Its five words are cookie, phase (0 Begin, 1 Move, 2 Drop, 3 Cancel),
client x, client y, and nonzero gesture ID. Validate geometry, state and
matching cookie+gesture ID, accept a single active ID, and apply the effect
only on a valid Drop. Cancel on focus loss, resize or inactivity, even
if no Cancel message can arrive. Never forward events, capture the global
pointer, or synthesize actual input. Cancel cannot retract an already
admitted Drop. Observe the application afterwards: the Cua receipt
confirms dispatch, not a completed drop.

Agent Bridge offers this operation only in a fresh snapshot containing
`drag_client_bounds`. Coordinates are client pixels, not resized PNG
pixels. Cua rechecks the same XID, ownership, image, foreground and cookie
under a short scoped grab on each phase. Private input closure interrupts
it between phases; this does not qualify a Unix Workstation STOP surface.
