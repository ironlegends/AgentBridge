# Agent Bridge 2.4.1

Agent Bridge 2.4.1 is a patch for the MCP server distributed through Glama. It gives the directory a new release number for a build from the corresponding source revision.

## Fixes and improvements

- **Glama build provenance.** The new MCP server version lets Glama publish a build whose checkout and reported MCP version agree with the release.
- **Desktop test correction.** The desktop initialization test expects the current SQLite schema version. [Change #43](https://github.com/ironlegends/AgentBridge/pull/43)

## Upgrade and compatibility

The Glama image keeps the existing read-only workspace configuration. MCP tools and SQLite schema stay the same as in 2.4.0. The signed Windows x64 distribution remains available on the [2.4.0 release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.4.0).

## Source and changes

[Compare with 2.4.0](https://github.com/ironlegends/AgentBridge/compare/v2.4.0...v2.4.1)
