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

The Windows packager accepts only the locally qualified CLI
`d951e841c009e4cde0b720afa45af8e595a6216f9ec4a1a00387bb1180748f46` and the unchanged Windows UIA companion
`d0b1812ef18b8216fc840f5c387eb450add40758a5c09884b5737be221e1746b`.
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
