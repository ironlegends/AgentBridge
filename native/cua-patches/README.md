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
`7ff00b10a083f3927337eccd3f85db7996bcbf510047c1a92f919783bc0c798d` and the unchanged Windows UIA companion
`d0b1812ef18b8216fc840f5c387eb450add40758a5c09884b5737be221e1746b`.
Different bytes require a new coordinated pin and qualification, not a fallback to
the stock driver. Retain upstream MIT and third-party notices. The qualification
binary has no Authenticode signature; its compiled pin and sealed manifest are
not an Authenticode or public release signature.
