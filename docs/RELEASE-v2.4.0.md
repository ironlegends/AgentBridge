# Agent Bridge 2.4.0

Agent Bridge 2.4.0 adds a mission-scoped catalogue, recoverable mission identities, and more detailed request auditing.

## What's new

- **Mission Focus.** Select a mission to start with ten tools. Search returns actions the caller is allowed to use. Calls require a short-lived ticket and check the caller's current rights again.
- **Signed mission identity.** A client can use signed proofs, resume its role after a gateway restart, and recover its context with a separately registered recovery key. Existing local contexts remain supported.
- **Cancellation.** Mission owners can cancel a mission or subtask while keeping checkpoints, assignments, and attempt history.
- **Request audit.** The CLI summarizes request counts, payload bytes, durations, and recorded mutation replays by provider and catalogue. Payload bytes measure serialized messages.

## Upgrade and compatibility

1. Stop Agent Bridge and make a verified offline copy of the SQLite database and its matching configuration.
2. Migrate the database from schema 7 to schema 8 using the 2.4.0 CLI. Startup refuses an unmigrated database.
3. Start the new version and verify the expected catalogue and access profile. Keep the existing unified selection to retain its existing tool set.
4. Selecting Mission Focus changes the MCP catalogue and requires separate OAuth approval. For rollback, use the old application with the matching pre-migration database and configuration.

## Supported distribution

- The desktop archive targets Windows x64 and includes its verified browser and native automation resources. The native UI requires WebView2.
- The public registry's read-only stdio catalogue has its own operating profile. A Windows workstation catalogue depends on its enabled providers and permissions.
- Native Windows capture and input retain the qualification limits documented in the [public release scope](PUBLIC-RELEASE-SCOPE.md). Other desktop platforms require independent qualification.

## Downloads and verification

Use the Windows x64 or Rust source asset on the tagged GitHub release. Verify the detached P-256 signature over `SHA256SUMS` against the pinned Agent Bridge release key, then compare the SHA-256 of each downloaded archive. The MPL companion contains corresponding source for the covered dependencies.
