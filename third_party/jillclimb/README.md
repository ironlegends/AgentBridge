# Jillclimb source dependency

Run **once per clean checkout or source ZIP**: `python scripts/rust/prepare-jillclimb.py`.
It expands verified source for Cargo locally; no Bazel, network, installer, or executable payload is needed.
Run the same command again to verify existing generated files. They are disposable build inputs, not shipped binaries.

* Upstream: [openai/jillclimb at 0ebfe1cd](https://github.com/openai/jillclimb/tree/0ebfe1cd020ea3e119eb54b6032e7ad606cece77).
  Official Bazel 9.3.3 target `//:cargo_workspace`, plus the original host local-storage helper, LICENSE and NOTICE.
* `source.tar.gz` is pristine. Its full upstream Cargo export, even the packages not reachable by Code Mode, is included to preserve provenance. The compressed asset does not reduce the upstream maintenance/supply-chain footprint.
* The only replaced source is the portable integer issuer (`integer_id.rs`): same 64 KiB storage extent, no 64 KiB alignment request unsupported by Windows COFF. Compare with `generated/bazel-bin/cargo_workspace/crates/jillclimb_integer_id/lib.rs` from a pristine expansion. The checked tree digest covers the entire materialized source.
* `storage/Cargo.toml` gives upstream's unmodified host storage helper a local Cargo identity. It is not an additional engine.
* LICENSE and NOTICE from the pinned tree apply; `legal/` includes its runtime ICU/Unicode/CLDR and time-zone data notices. No demo, upstream conformance suite, or external WASM bridge is linked. See NOTICE for attribution.

The immutable source archive was produced from that export with workspace digest
`5e2059fdb68bba421eaba856cdfb35d6749e8f9420d612d2046091206a7b740b`.
The only changed upstream module is supplied as readable source beside the archive;
`git diff --no-index ORIGINAL/lib.rs third_party/jillclimb/integer_id.rs` shows the complete delta.
To validate behavior, run the CLI's `code_mode` tests and the opt-in native fixture:
`cargo run --release --locked -p agent-bridge --features qualification --example code_mode_resource_fixture`.
