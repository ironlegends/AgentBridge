# Code Mode engine qualification ([#191](https://github.com/ironlegends/AgentBridge/issues/191))

This experiment does not change the shipped CLI or add a dependency to its Cargo workspace.
Each harness runs the same single-use worker protocol and four-method JS SDK. Its parent
supplies only a synthetic read, never a real file, token, or authenticated user session.

## Reproduce

Use a clean checkout of [Jillclimb](https://github.com/openai/jillclimb) at
`0ebfe1cd020ea3e119eb54b6032e7ad606cece77`. From that checkout run
`bazel build //:cargo_workspace` (Bazel 9.3.3, as pinned upstream). Do not edit the export.
The qualification script checks its contents, the host storage helper and upstream notices
against a single digest; it does not fetch dependencies itself.

From Agent Bridge, use two **new** directories outside either checkout:

```text
python3 experiments/code-mode-jillclimb/prepare.py ../ab-ref
python3 experiments/code-mode-jillclimb/prepare.py ../ab-jill --jillclimb ../jillclimb
```

In each generated directory run `cargo test --release --bin code-mode-qualification guest_contract`
to run the same four contract tests (three pre-existing, one new), then `cargo run --release --locked`. The latter checks a brokered read and a denial in separate
child processes; successful exit is the only output. Each harness starts with Agent Bridge's
Cargo.lock. For the candidate, the engine is an upstream Cargo export, **not** a crate with
a similarly spelled name from a registry.

## What this verifies

- No wall clock: Date and performance.now/timeOrigin report zero, not the host time.
- Direct eval sees local JS variables; Function uses the same guest realm's global scope.
  The strict function receives the same synthetic argument ({}) and undefined this as the reference.
  Compiling strings reuses the engine's current execution budget and grants no host capabilities.
- Reads still pass through the single parent broker. No direct files, network or imports are
  exposed. The single-use child and broker protocol remain; the parent still waits for exit, cancellation or its original deadline.
- Jillclimb's memory and work budgets count different things from QuickJS/Wasmi's.
  Passing this limited contract is not proof of resource equivalence or production readiness.
  No change to release packaging, default engine, permission profiles, or installed software.

Math.random returns changing numbers in [0, 1) and resets for each fresh worker in both
engines. The candidate uses a JS-local xorshift64* stream with an explicit seed (1).
The exact sequence differs: its seed does not depend on QuickJS's internal startup. This is
not a cryptographically secure generator. No OS entropy, clock, or Jillclimb host entropy
service is enabled. Do not describe the sequences as identical. Reference sources:
[QuickJS generator](https://github.com/quickjs-ng/quickjs/blob/8e7b152cc9749166d3b454ac12eb5e6adb013cf1/quickjs.c#L49512-L49536)
plus the [rquickjs Wasm shim](https://github.com/DelSkayn/rquickjs/blob/3c02ca7bfb2b90f6102b4544977234e4abc6cb6b/sys/wasm-shim/shim.c#L45-L65).


## Candidate-only process envelope (private qualification)

The worker, not the broker or desktop process, gets a trial one-second CPU budget.
Windows applies a private Job before sending any source, reserving its observed private commit within a 64 MiB trial ceiling,
per-process user-mode time and kill-on-close. The watchdog checks user CPU across watchdog
ticks **and after exit** before accepting a result. Timing is OS-accounted, not an
instantaneous cutoff. On Linux/macOS the child clamps inherited CPU and virtual-address-space
limits before reading input (trial: 192 MiB). Virtual address space is not RSS or Windows
commit. Admission failure refuses execution; there is no guest/CLI budget override or fallback.
No memory, clock, or other new host capabilities are exposed to JavaScript.

Run `cargo test --release --test resource_fixture` in the candidate harness for the
two bounded native probes. Also run the actual protocol smoke above (0/1/8 synthetic reads,
permission refusal, cancellation, failed admission). Guest-only tests alone do not validate
the process limits. Final CLI memory budgets still need qualification with its actual mappings:
the qualification binary is smaller; these provisional numbers are not release defaults.
