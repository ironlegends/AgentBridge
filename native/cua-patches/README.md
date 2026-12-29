# Cua Driver 0.85.0, scoped derivative (candidate)

Upstream: [Cua Driver v0.85.0](https://github.com/trycua/cua/tree/cua-driver-rs-v0.85.0),
commit `202c54051f97dd5f1533a4377aa9bb3860662232`. The source archive from
[`zipball/<commit>`](https://api.github.com/repos/trycua/cua/zipball/202c54051f97dd5f1533a4377aa9bb3860662232)
has SHA-256 `c8f9a679260d078ffa719c7cff5d6452e16294344280383fb86848e7397a81c8`.
Keep the original lockfile and local monorepo dependencies in `libs/cua`.
From `libs/cua-driver/rust`, apply the platform patches with `git apply`.
The Windows strict capture uses the upstream WGC raw-frame path without desktop
fallback. For the active approved named desktop only, two typed zero-size WGC
items permit one exact-HWND PrintWindow into a private initialized DIB; other
errors, unknown protection, changed scope and unusable pixels still refuse. Apply `0001-app-scoped-effects.patch`, `0001b-windows-named-desktop.patch`,
`0001c-windows-workstation-semantic.patch`, and `0001d-windows-approved-foreground.patch`
in order for Windows.
The Unix 0.85.0 driver pins identify the reviewed native producer artifacts.
The Windows candidate pin identifies the reproducible build under the hosted
runner's absolute temporary parent. Use the same parent for Windows reproduction.
The driver remains unqualified for native promotion until the replacement
artifact and exact named-desktop fixture pass.
The historical 0.81.1 results and newer scoped evidence are distinguished in
[qualification](../../docs/CUA-DRIVER-QUALIFICATION.md). Do not reuse old
0.81.1 binaries or promote development evidence as a stable release.

For a reproducibility check, build twice in succession into different artifact
directories under the same absolute parent. Cargo hashes paths to dependencies
outside the workspace before compiler remapping. Each build creates a fresh
private directory under that parent and refuses an existing one. The Unix
recipe preserves the source directory names from [producer 51465452172](https://github.com/ironlegends/AgentBridge/actions/runs/51465452172)
and their original compiler-visible paths under `/build/home/work/_temp/`.
To reproduce those inputs use the same hosted runner layouts. The more
specific build path takes precedence over the home directory in compiler
remaps. Windows retains `.ab-cua-build-<target>` and uses `/Brepro` to keep
the link time out of the PE timestamp field. Matching builds still need the
approved driver pins.

Build the Windows driver with Rust 1.100.0 MSVC x64, MSVC 14.52.37025,
the reviewed official x64 Spectre CRT and Windows SDK 10.0.26100.0. The
previous Windows qualification used the original lockfile, the earlier
four-patch revision, and the following recipe. Repeat it for the revised
Windows patch:

```powershell
$env:CARGO_PROFILE_RELEASE_LTO = "thin"
$env:CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "4"
$env:CARGO_INCREMENTAL = "0"
# Include -C target-feature=+crt-static, -C link-arg=/Brepro and path remapping in the encoded Rust flags.
cargo build --release --locked --offline -p cua-driver --bin cua-driver --target x86_64-pc-windows-msvc -j1
```

Thin-LTO and four units were chosen to limit link cost. The resource
difference from the upstream fat-LTO/one-unit recipe is not measured. This
is a derivative build, not an identical upstream binary. The
checked-in builder now accepts a **local** Windows preparation from the pinned
archive and records the selected compiler identities, target, release recipe
and binary hash. Run only after preparing and verifying the native toolchain,
Spectre libraries and offline Cargo cache; select the exact Cargo and rustc
executables with `CARGO` and `RUSTC`. For example, from the reviewed checkout:

```powershell
python scripts/rust/prepare-cua.py prepare --target x86_64-pc-windows-msvc --run-id local --builder-commit (git rev-parse HEAD) --artifact-dir $artifact --source-archive $sourceZip
```

Both paths must be absolute; put the artifact directory outside any Git checkout.
The local receipt must be reviewed alongside the
compiler/SDK provenance and qualification of the exact output; it is not an
independent attestation, and a new build must not inherit old test results.
Pass the prepared artifact directory to `package-native-tools.py` using
`--cua-build-dir` and retain its JSON output with the release evidence.
The existing native manifest format does not change.

The packager and both verifiers share the checked-in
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

The Linux derivative applies 0002, 0003 and 0003b in order to the
same Cua source. The selected display and window come only from existing
local foreground approval. The private worker reads the approved window's
Composite backing pixmap, verifies the server-attested PID of its drawable
subtree under a bounded grab, and never reads root or screen pixels. No
Wayland, XWayland, AT-SPI tree or mutation is provided by this capture tool.
The local caller independently revalidates the window after capture.

Unix production candidates use the upstream release recipe (fat-LTO, one
codegen unit, symbol stripping, incremental disabled), with locked offline
builds using one Cargo job. The upstream archive declares Rust 1.97.1; the
producer records the actual Cargo and rustc identities rather than assuming
that declaration establishes the selected compiler. The earlier zero-debug-info
development qualification is historical, not release evidence. GitHub retrieves
the reviewed producer's artifact and verifies its receipt, including the recipe
and locked source digest, before packaging.

The CLI and Linux development packager share
[cua-driver-linux-x64.sha256](cua-driver-linux-x64.sha256). Stage only that
exact ELF. Build with path remapping for the source, Cargo cache, target
and home roots (and the corresponding C compiler file-prefix maps), then
strip symbols at link time; never add an unremapped debug image to an archive.
Stage only that binary, named cua-driver, next to the CLI in cua-runtime/.
The runtime location override is for isolated unit fixtures only.
Without it the route refuses capture; the former X11 pixel/PNG implementation is gone.
Native Wayland, interactive macOS TCC and full Unix semantic parity remain unqualified.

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

## Opt-in X11 plain-text field

For the 0.85.0 candidate, apply 0003b-linux-agent-bridge-x11-edit.patch after 0002/0003. The
host and private driver must be built and qualified together. Do not reuse
the older edit qualification digest or substitute a stock binary.

A trusted app may offer a single non-password plain-text field in an exact
locally authorized window. Publish a fresh nonzero 32-bit CARDINAL in
`_AGENT_BRIDGE_CUA_WINDOW_EDIT_V1` only while the app owns the matching
abstract Unix stream listener `agent-bridge.cua.x11.edit.1.<x-server-pid>.<xid>.<cookie>`.
All three suffix fields are decimal. This is an app opt-in, not a background
Agent Bridge service and not authorization. Remove or rotate the property and
close the listener on opt-out, window destruction, or field replacement.

Use only trusted local clients under the same user; check peer credentials,
the owning window, cookie and the nominated live non-password field. Do not
forward input, grant privilege, run actions outside that field, or interpret
the text as commands. Each connection carries one frame: little-endian XID
u32, cookie u32, length u16, then exactly that many UTF-8 bytes and EOF. Reject
incomplete/extra frames, controls and values longer than 1024 bytes. Reply
with one byte 1 only after the chosen field reads back exactly; otherwise
close without confirming. Do not return field content or echo the request.

Agent Bridge verifies the socket peer PID/UID and the exact live X11 consent
before sending the frame; text is not passed through X11 or typed by a
pointer/keyboard fallback. Only a fresh snapshot offering `window:edit`
allows the existing `set_value` action. The receipt is app-attested, not a
generic accessibility guarantee. Revocation closes the route for new sends,
not an app operation already accepted. Do not retry an uncertain outcome.


## macOS exact approved window

Apply `0004-macos-exact-window.patch` and then `0004b-macos-voluntary-foreground.patch` to the same Cua 0.85.0 upstream source. The local host retains the exact consent and selection. The
private driver projects the retained window's non-sensitive AX tree,
limited semantic effects and optionally the exact window's capture.
No broad menu, foreground or desktop fallback is admitted as an
exact-window effect.

The arm64 helper must already carry a verified signature and a real
reviewed artifact pin. Its installed executable and parent chain must
be protected against replacement, including Darwin ACLs and the volume's
ownership policy. Do not modify global filesystem ACLs. A protected
dedicated installation or equivalently verified launch mechanism is
required. Hosted packaging and version checks do not prove interactive runtime support.
