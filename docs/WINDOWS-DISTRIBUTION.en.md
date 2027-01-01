# Windows x64 distribution and verification


For v0.9.0 owned sources and actions, see the [action protocol](ACTIONS.md) and [version notes](V09.md).
[简体中文](WINDOWS-DISTRIBUTION.md) · [PowerShell walkthrough](GUIDE.md) · [Agent API](AGENT-API.en.md)

[0.8 · Receipts, sessions and optional service](V08.md)

## Install or upgrade

1. Choose the exact tag in the handoff on [GitHub Releases](https://github.com/youling/TraceScalpel/releases). Include prereleases when selecting a trial. Download the Windows x64 ZIP and its matching `.zip.sha256`.
2. Use `Get-FileHash -Algorithm SHA256` and compare with the expected digest. Extract to a fresh folder, check `SHA256SUMS.txt` and inspect `package.json`. The [walkthrough](GUIDE.md) performs the file checks on v0.9.0.
3. Run `camera.capabilities` with `tracescalpel.exe`. Check the version, platform, API contract and required methods. Retain these and the ZIP digest in the handoff.
4. Set `TRACESCALPEL_EVIDENCE_DIR` to the same private root for each process. Verify existing captures with `camera.verify_capture` and standalone sources with `camera.verify_source`. For fixture tests, check write access to both the evidence root and the fixture scratch directory (`TRACESCALPEL_FIXTURE_DIR` or user temp).
5. Use `tracescalpel-capture.exe` only for authorized live recording or surveys. It requests administrator privileges at startup. The ordinary reader retains its caller's token.

## Recover after a failure

Keep the native status and the stage where startup failed. Check host permissions and ETW capacity. Leave unrelated sessions alone. Treat an incomplete capture directory without a valid manifest as unsealed. Keep it intact until the collector has stopped and the operator determines how to handle it. Temporary segments cannot restore an interrupted recording. To compare releases, keep each version in its own directory and verify the original evidence before reading it. [Windows qualification](https://github.com/youling/TraceScalpel/issues/11)

## Build and release

From a clean checkout with PowerShell 7, the pinned Rust toolchain and x64 MSVC tools, maintainers can run the following command.

```powershell
./release/windows-package.ps1
```

Output defaults to `dist` under Cargo's target directory. The build binds the source commit, `Cargo.lock` and `x86_64-pc-windows-msvc`. The script requests a static CRT and checks PE dependencies. Packages include project and upstream notices. SQLite's version comes from the bundled header. [Rust CRT linking](https://doc.rust-lang.org/reference/linkage.html#static-and-dynamic-c-runtimes) · [SQLite notices](https://sqlite.org/copyright.html)

For a new release, update `Cargo.toml` and `Cargo.lock` in the reviewed PR. Use `X.Y.Z` and tag `vX.Y.Z`. Increment Z for a fix, Y for a minor iteration or X for a major version, resetting lower components.

1. After the approved merge, verify both `test` and `portable` on the matching push to `main`. Take the ZIP and checksum from that run's `TraceScalpel-windows-x64` artifact.
2. Verify the digest, inventory, full commit, target and version. Tag that commit and use [gh release create](https://cli.github.com/manual/gh_release_create) with `--draft --verify-tag` and both assets.
3. Record the change, commit, CI run, SHA-256 and scope of validation. Keep trials as prereleases.
4. Fetch both published assets independently, verify the downloaded ZIP and post the release link and results to the corresponding issue or PR. Keep older versioned assets unchanged.
