# Native Unix desktop packaging

This is a host-native, offline candidate-distribution packager for Agent Bridge Desktop. It leaves the Windows release path unchanged. It does not qualify Windows automation resources or claim platform feature parity, stable support, a Developer ID signature, notarization, or a signed apt repository.

## Invocation

Integrate the packager and its review matrix into the reviewed clean source commit first. From its root, using Python 3.11 or newer:

```sh
python3 scripts/rust/package-desktop-unix.py --repo . --out-dir /absolute/existing/output
```

The output directory must already exist, be outside the checkout (and not contain it), and be writable by the ordinary runner account. The script refuses root, a dirty checkout, an existing release destination, cross-compilation, and unsupported hosts. It chooses the native Rust target and exact product version from Cargo metadata; it checks the desktop and companion version match. `CARGO` and `RUSTC` may select the local toolchain exactly as in `package-rust.py`.

Both workspaces must have their lockfiles and complete dependency caches available offline. The standard-library copyright HTML must be present in the compiler sysroot, or explicitly supplied using the existing `--rust-stdlib-notice ABS` contract. Both desktop and companion notices use the tracked exact-record review matrix described below; no key-only override is accepted by the Unix packager. Blocking or unreviewed findings are refused. No new license exemptions are introduced. The validated `--release-channel development|stable` switch is shared with the Windows and CLI packagers. It defaults to `development`; `--release-channel stable` compiles both the GUI and CLI companion with the stable channel via the common Cargo helper. The build channel is recorded in both notice indexes and `receipt.json`, and in the final JSON summary. It does not sign, notarize, publish, or promote a release. Both channels produce candidates, with the same ordinary macOS ad-hoc signing or unsigned Debian package. The stable channel retains the canonical source/version/target archive basename; development adds `-development-candidate` to both the archive and containing directory. Existing destinations are refused. Both channels may therefore be qualified in the same output directory without name collisions.

Pass `--linux-cua-dir /absolute/staging` or `--mac-cua-dir /absolute/staging`
with only the target's pinned `cua-driver`, `LICENSE.md` and
`THIRD_PARTY_NOTICES.md`. Stable packaging requires this input; it remains
optional for development candidates. The driver is placed beside the companion
in `cua-runtime/` and included in standalone CLI archives; Linux dependencies
include its linked libraries. Extracted version and SHA-256 are checked.
This qualifies package placement and startup, not Wayland, TCC, desktop-wide
input or feature parity.

## CI qualification

The accompanying `.github/workflows/desktop-unix.yml` keeps the original macOS 15 arm64 and Ubuntu 24.04 x86_64 matrix. The dependency preparation steps install the required native libraries, packaging/observation tools (including Openbox and `x11-utils`, which supplies `xprop` and `xwininfo`), and `rust-docs` for the selected compiler. They verify the sysroot attribution file and fetch **both** locked Cargo workspaces before offline packaging:

```sh
rustup component add rust-docs
cargo fetch --locked --manifest-path Cargo.toml
cargo fetch --locked --manifest-path app/src-tauri/Cargo.toml
```

These are CI provisioning steps, not part of the offline packager. The workflow invokes the packager directly on both hosts; the packager alone owns Xvfb, D-Bus and Openbox on Linux. The macOS job requires the native graphical login domain. Contract tests run before packaging. Neither contract tests nor the presence of a graphical domain replace the actual unpacked application window gate.

- **Pull request:** default `actions/checkout` checks out GitHub's synthetic merge commit for the PR against `main`, not the head commit or the later final merge/tag. The job checks `HEAD == GITHUB_SHA`, uses `development`, and uses the tracked notice review matrix.
- **Manual dispatch:** select the final tag or a branch pointing at the exact reviewed commit. Choose `release_channel=stable` for a stable-channel candidate; optionally set `expected_commit` to the full lowercase 40-character commit SHA to refuse an unexpected selection. The workflow checks the selected commit, and checks it again before packaging. It does not move a ref or substitute the PR head. The exact checked-out source, not a future tag or a predicted merge SHA, is bound to the output. Use `prepare_cua` for producer artifacts only, then provide their reviewed run ID and builder commit to the consumer dispatch; the workflow verifies same-repository provenance and exact producer inputs.
- **Notice reviews:** `scripts/rust/desktop-unix-reviews.json` records the reviewed findings from the locked 2.5.0 closures, deduplicated into both-role (`all`), desktop-only (`app`) and target-specific groups. It is mandatory and tracked in the release checkout. Both PR and dispatch use the same matrix; the previous key-only dispatch inputs and Unix CLI acknowledgment flags have been removed. The packager passes a key to the existing `evaluate_anomalies` gate only if exactly one actual record has that key and its complete JSON record matches the selected target and closure, including package version, field names, values and JSON types. Absent findings are not acknowledged; new, changed, duplicate or unmatched actual findings stay pending or blocking. Acknowledged actual records remain in the respective packaged notice indexes.

The review evidence for this matrix is the supplied 2.5.0 target/role records: bundled SQLite without SQLCipher; previously reviewed cross-platform records; distro-managed native GTK/ATK/GDK/WebKit/D-Bus libraries; and LLVM-exception texts in the named crates. The `objc2-exception-helper@0.1.1` native-link review is **not** a license waiver. Its missing attribution, or any other `no_notice_file_found`, unknown/blocking error or SQLCipher finding, remains blocking under the unchanged common gate. The matrix does not supply missing licenses and does not prove facts beyond metadata exposed by the collector (for example, `non_registry_source` does not expose an upstream revision). Review provenance and attribution changes separately. To admit a new or changed review record, independently inspect the actual closure and attribution, update the narrowly scoped tracked record, and requalify the reviewed commit. Do not add blocking codes to the matrix or manufacture notices. No dispatch override is needed for the existing reviewed records.

Successful jobs upload only the local candidate archives (desktop and standalone CLI) and receipt in a CI artifact explicitly labeled `candidate`, identified by platform, channel and full event SHA; the workflow has read-only repository permissions and performs no release publication. The GitHub runners still require the real GUI and notice gates to pass. Actual production signing/notarization is a separate local promotion step on a reviewed candidate; signing or repackaging changes hashes and requires verification and a new receipt for the resulting bytes. The CI ad-hoc signature is not Developer ID signing or notarization.

## Runner requirements

Use a **dedicated, newly provisioned, disposable native runner account/session**, without an existing Agent Bridge installation, app configuration, login credentials or another instance. For local qualification, keep network egress disabled by runner provisioning; CI performs its dependency preparation before the offline invocation. No network fetch, install, upload, signing service or release publication is part of this script. Prepare all dependencies before running it. Do not run this against a normal user's workstation or a live operator configuration.

- **macOS arm64:** native Rust toolchain, local Xcode command-line tools including `swiftc`, `otool`, `codesign`, and `ditto`; an active graphical login for the disposable account (not an SSH-only/headless session). The account must have fresh actual application data as well as the temporary HOME supplied by the script, because system frameworks may consult the real login home. The attached source does not show the implementation of `default_app_data_root`; a fresh real runner account is therefore a prerequisite rather than a claim that environment overrides alone isolate all state. The observer uses CoreGraphics onscreen window metadata, not screen pixels or the potentially redacted window title. It requires the launched PID, normal window layer (0), and bounds consistent with the configured Tauri panel (width 340–420 and height 490–680 screen points). It never requests Screen Recording/Accessibility permission or sends keyboard input. Ad-hoc bundle signing is local and does not bypass Gatekeeper or notarization.
- **Ubuntu 24.04 amd64:** native GNU Rust toolchain and standard build tools, `pkg-config`, GTK 3 and WebKitGTK 4.1 development packages (typically `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev` where required by the locked closure), plus `binutils`, `dpkg-dev`, `xvfb`, `xauth`, `openbox`, `x11-utils`, and `dbus-daemon`/`dbus-run-session`. Install the system runtime packages including `libwebkit2gtk-4.1-0` and `libayatana-appindicator3-1`. The runner must support WebKit's normal process sandbox. The script creates its own Xvfb display with X authentication and TCP disabled, its own D-Bus session and a minimal window manager, with fresh HOME/XDG directories; no interaction with a pre-existing graphical session or sandbox disablement occurs. The GTK/WebKit/system libraries remain distro-managed; the package declares dynamic dependencies with `dpkg-shlibdeps` and includes the dynamically loaded tray/WebKit packages explicitly.

The exact native platform build, library/notice closure and GUI behavior still need to pass on each target runner. In particular, the supplied excerpts do not include the complete backend, app state implementation, icon files, dependency lockfiles or Cargo caches. If their actual versions require further legal or platform changes, this gate refuses rather than fabricating success.

## Output contract

On exit 0, the final stdout JSON summary includes the archive path, receipt path, full Git commit/tree, exact upstream version, target, compiled release channel, candidate status, and archive SHA-256. The output contains one new directory:

```text
agent-bridge-desktop-<version>-<target>-<commit12>/
  agent-bridge-desktop-<version>-<target>-<commit12>.zip  # macOS arm64
  receipt.json
```

The example above is the canonical **stable-channel** basename. For development, the output is instead:

```text
agent-bridge-desktop-<version>-<target>-<commit12>-development-candidate/
  agent-bridge-desktop-<version>-<target>-<commit12>-development-candidate.zip
  receipt.json
```

On Ubuntu the archive extension is `.deb` instead of `.zip`. The default invocation creates only the desktop archive. Canonical naming is not proof of release promotion; even the stable-channel receipt explicitly records candidate status. The macOS ZIP contains `Agent Bridge.app`, with the actual GUI and CLI companion in `Contents/MacOS`, icon/Info.plist and the complete shipped notices under `Contents/Resources`. Extract it and move the app to Applications as allowed by local policy. Ubuntu's `.deb` installs the GUI and adjacent companion under `/usr/lib/agent-bridge-desktop-app`, a `.desktop` entry and hicolor icons in the standard system directories, and notices under `/usr/share/doc/agent-bridge-desktop`. It does not overwrite a standalone CLI in `/usr/bin`. Install using the package manager with the declared dependencies available locally. Debian prereleases use the conventional `~` ordering; the exact Cargo version remains in the receipt and filename.

The desktop workflow enables standalone packaging on both channels, so a stable-channel dispatch on the final tag also writes canonical CLI candidates. Add `--standalone-cli` to write `agent-bridge-<version>-<target>-<commit12>[-development-candidate].tar.gz` beside the desktop archive. The directory inside has the same basename without `.tar.gz`. It contains the verified companion as `agent-bridge` (0755), the README, LICENSE, NOTICE, Rust standard-library copyright and CLI dependency notices with `notices/index.json`. The script reuses the extracted executable after the version check, preserving the macOS ad-hoc signature. It checks the name, type, mode and bytes of each tar member. The receipt and stdout include `standalone_cli.archive` (filename), `standalone_cli.sha256` and `standalone_cli.binary_sha256`. A failure blocks both archives.

The receipt includes the full source identity, compiler/target, compiled release channel (`build.release_channel`), candidate status (`release_status`), distribution/signing label, Core schema, Cargo artifact SHA-256, final packaged binary SHA-256 (distinct on macOS if codesigning changes bytes), archive SHA-256, file hashes/modes, and the bounded smoke result, including exact window observations and the extracted companion version check. The notice indexes include the desktop and companion dependency closures separately, reviewed anomalies, and Rust standard-library attribution. Apple system frameworks and Ubuntu shared-library packages are not redistributed. No Windows browser/native automation bundles, user state, raw diagnostic logs, or credentials are included.

The script builds an unpublished archive, extracts it using the host-native archive tool, and verifies exact file inventories, bytes and permissions. Before the GUI launch it executes the **extracted CLI companion** with `--version` in the disposable environment, requiring exit 0 and exact stdout `agent-bridge <Cargo version>\n` within 10 seconds (for example `agent-bridge 2.5.0` followed by LF). The receipt's `smoke.companion` records the observed stdout, exit code and packaged binary SHA-256; a mismatch or timeout refuses the package. No other Agent Bridge CLI command is used. For a supplied Cua runtime the extracted driver also passes `--version` and its pinned digest; the result is recorded under `smoke.cua`.

It then launches the **extracted GUI executable**, without arguments, and requires two consecutive observations of the same visible window owned by the launched PID while that process remains alive. `smoke.proof` records the actual owner PID and both observed window IDs and metadata. On macOS the proof consists of CoreGraphics onscreen status, layer 0 and observed X/Y/Width/Height bounds in screen points within the panel size constraints; the title is not inspected or asserted. On Linux the proof consists of X11 window ID, owner PID, exact `Agent Bridge` title and matching title property, and `IsViewable` map state. The receipt's `smoke.method` distinguishes the two methods. It does not click, enroll, grant consent, call gateway controls, or run the CLI as a substitute for the GUI. On success it stops the owned smoke process group, rechecks the extracted payload, archive digest, frontend inventory/hashes, source identity and compiler, and binds both smoke executable hashes to the packaged identities before exclusively publishing the directory. On failure, no release directory is published. This is a graphical startup smoke, not an IPC, install/rollback, shutdown lifecycle or full operation-matrix qualification.

## Signed desktop update index

Before signing a future stable release, use the existing private native promotion manifest from the clean exact candidate checkout:

```sh
python3 -B scripts/rust/release-update-index.py --promotion /private/proof/promotion.json --output /private/proof/update-v1.json
```

The generator invokes the native promotion gate and binds the three verified desktop archive hashes, platform, version, full source identity and Core schema. Add only the resulting `update-v1.json` to the existing `sign-release.ps1 -ArchivePaths` list before signing the checksums; publish it alongside the signed archives. Never publish the private promotion evidence, and do not produce or sign an index if qualification is incomplete. This does not replace the existing installer or its local consent.

## Verify downloaded CLI archives

The desktop and standalone CLI include the logo at `app/ui/agent-bridge.svg` relative to the README. The verifier requires that file when the README references it. Older archives without that reference keep their original inventory.

After a release is signed and published, verify the downloads on Linux or macOS. Put `SHA256SUMS`, `SHA256SUMS.sig` and the downloaded files in an empty directory, then run from the release checkout:

```sh
python3 scripts/rust/verify-release-downloads.py --dir /absolute/downloads
```

The script requires `Verified OK` from OpenSSL with the pinned [release public key](../../licenses/agent-bridge-release-public.pem), or with `--public-key` for another trusted copy. Every downloaded file must be listed and match. Listed files that were not downloaded are reported under `not_downloaded`, not treated as checked. At least one standalone Unix CLI archive is required. Each archive must contain only regular files under its own directory: executable CLI and any declared Cua runtime at mode 0755, and the README, LICENSE, NOTICE and notice files at 0644. The declared Cua driver and both notices must match the index and the reviewed pins for the archive target in the release checkout. Use the matching trusted checkout for historical pins. Older archives without a Cua index may contain no Cua files. The CLI, the Rust standard-library copyright and each dependency notice must match `notices/index.json`, whose package, version, target and release channel must match the archive name. README, LICENSE and NOTICE are checked for presence only. Nothing may follow the archive's end. Private paths are checked only for each `--private-root` you pass, such as the runner home used for the build; the output lists the roots that were checked. The script does not sign, publish or extract anything. Signing still uses the Windows release key.

## Local contract tests

```sh
python3 scripts/rust/test_package_desktop_unix.py -v
python3 scripts/rust/test_verify_release_downloads.py -v
```

The tests cover host selection, archive extraction/modes, case aliases and links, fresh environment, Linux exact PID/title/visibility matching, macOS PID/layer/visibility/geometry matching without a title, consecutive observations of the same window, exact companion stdout and failure/timeout handling, exact tracked review matching for all four target/role closures, metadata and scope drift, duplicate keys, blocking notices and SQLCipher, and channel-specific filenames and release-channel propagation to both Cargo build calls, notice indexes and the final receipt. The companion subprocess tests execute tiny shell fixtures, not the product. The assembly propagation test uses synthetic ELF and mocked Cargo/GUI inputs, and the small synthetic archive fixtures are not Tauri GUI tests. The actual release invocation is the native GUI test and artifact gate; never bypass it to obtain a package.
