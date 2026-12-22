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

In each generated directory run `cargo test --release guest_contract`
to run the same four contract tests (three pre-existing, one new), then `cargo run --release --locked`. The latter checks a brokered read and a denial in separate
child processes; successful exit is the only output. Each harness starts with Agent Bridge's
Cargo.lock. For the candidate, the engine is an upstream Cargo export, **not** a crate with
a similarly spelled name from a registry.

## What this verifies

- No wall clock: the compatibility service supplies the Unix epoch to Date, not the host time.
- Direct eval sees local JS variables; Function uses the same guest realm's global scope.
  Compiling strings reuses the engine's current execution budget and grants no host capabilities.
- Reads still pass through the single parent broker. No direct files, network or imports are
  exposed. The child process, protocol, parent cancellation and deadline logic are unchanged.
- Jillclimb's memory and work budgets count different things from QuickJS/Wasmi's.
  Passing this limited contract is not proof of resource equivalence or production readiness.
  No change to release packaging, default engine, permission profiles, or installed software.
