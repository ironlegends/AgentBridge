# Agent Bridge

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
