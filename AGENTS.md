# Agent Bridge

Start with the [contribution guide](CONTRIBUTING.md), then the relevant crate in [architecture](docs/ARCHITECTURE.md) and its existing tests. Read the smallest relevant files and contracts before editing; use the [CI budget](docs/CI-BUDGET.md) for the checks that apply. Read [security boundaries](SECURITY.md) before touching permissions, effects, credentials or protected state.

Keep one focused change, fix the verified cause, and preserve legitimate safety comments and tests. Do not widen policy, add an unexplained retry or delay, silently change a backend, or introduce a new runtime as a shortcut. Record exact evidence and what remains untested. Only use disposable fixtures for local tests; do not change the live installation or exercise real applications without explicit owner approval. Follow the issue/PR naming and review rules in the contribution guide.

Design, implement and test product changes for Windows, macOS and Linux together.
Keep the user-facing contract in shared code. Isolate native calls in adapters.
For an OS-specific fix, test the corresponding behavior on the other two systems.
If a platform lacks a safe equivalent, preserve explicit refusal, document the
gap and ask the owner before shipping a reduced scope. Never infer native
support from cross-compilation.

Before a release, enumerate open pull requests. Review each change, challenge
its assumptions with counterexamples and test the integrated result. Resolve
blockers or agree on exclusions with the owner. Check the list again before
tagging. Follow the [release gates](docs/PUBLIC-RELEASE-SCOPE.md#promotion-gates)
on the exact merged commit and report native results for each OS separately.
Distinguish publication, installation and verification of the running application.
