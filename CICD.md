# CI/CD

Lantenna ships GitHub Actions workflows for continuous integration, for a first
review of each pull request, and for cutting desktop releases. CI runs on every
pull request and on pushes to `main`; releases are produced by pushing a version
tag. Everything works with **no secrets configured**: code signing and
notarization are optional and only kick in when the relevant secrets are present,
and the review workflow stops with a warning when its key is missing.

Lantenna started as a **Mac OS X** application and now also ships for Linux, so
the release matrix covers macOS (`.dmg`) and Linux (`.deb` + `.rpm` + `.AppImage` + `.flatpak`).
Each platform has backend code the other never compiles — the AppKit accent and
highlight colors on macOS (`objc2-app-kit`), and on Linux the GTK decoration-state
tracking, the `/proc/net/arp` neighbour reader and the iputils `ping` flag dialect — so
CI lints and tests on both runners to exercise both real targets.

## Workflows
| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `.github/workflows/ci.yml` | PRs, pushes to `main` and manual runs | Type-check, test and build the SvelteKit frontend, then run `cargo fmt`/`clippy`/`test` on macOS and Ubuntu; build the macOS app, the Linux `.deb`/`.AppImage`/`.rpm` and the Flatpak, and check that the license notices are inside them. |
| `.github/workflows/release.yml` | Pushing a `v*.*.*` tag | Build the macOS Tauri `.dmg` bundles (Apple Silicon + Intel) and the Linux `.deb`/`.AppImage` bundles (x86_64), repack the `.deb` as an `.rpm` (`scripts/build-rpm.sh`) and a `.flatpak` bundle (`scripts/build-flatpak.sh`), and attach them to a GitHub Release. |
| `.github/workflows/zai-code-review.yml` | Pull requests from branches of this repository, once they are not drafts | Ask the review service for a first review of the change and post its findings as comments on the pull request; say so on the pull request when the review did not finish. |

## Continuous integration (`ci.yml`)

The platform selection job compares the PR merge tree with its base or
the pushed tree with the previous tip. It skips the Mac jobs only when
every change is a root Markdown file, a file under `flatpak/` or `rpm/`,
or a build or test script for those packages. Ubuntu always runs. Missing
history and manual runs include both platforms. To request both, run
`gh workflow run ci.yml --ref <branch>`.

Four jobs build and check the app.

- **Frontend (check & build)** — runs on Ubuntu. Installs npm dependencies with
  `npm ci`, runs `npm run check` (`svelte-kit sync` + `svelte-check`), then
  `npm test` (vitest under happy-dom: the window, the menus and commands, the
  scan store, the host model and the mock backend, among others), then
  `npm run build` (`vite build`, which
  also writes `build/Third-Party-Notices.txt` for the bundled npm packages),
  and checks that file and the banner that points every chunk at it. The
  frontend is platform-independent, so it builds on the cheaper Linux runner.
- **Rust (fmt, clippy, test)** — builds the frontend into `build/` first (a cargo
  command expects the directory; see the gotchas in AGENTS.md), then runs
  `cargo fmt --all --check`, `cargo clippy --locked --all-targets -- -D warnings`,
  and `cargo test --locked`. `Swatinem/rust-cache` caches the cargo build between
  runs. The job is a matrix over `macos-latest` and `ubuntu-22.04`: each platform's
  `#[cfg(target_os = ...)]` code (AppKit system colors on macOS; GTK
  decoration-state tracking and the `/proc/net/arp` neighbour reader on Linux) only
  compiles on its own OS, so both real targets are exercised. The Ubuntu leg
  also runs `scripts/rust-notices.py --check` for all three release targets,
  which fails when a linked crate has no license text.
- **Bundle notices**: builds the bundles the release ships (`Lantenna.app` on
  macOS; the `.deb` and `.AppImage` on Ubuntu 22.04), runs
  `scripts/appimage-notices.py` on the AppImage as the release does, and
  checks with `test -s` and `grep` that `Third-Party-Notices.txt`,
  `Rust-Licenses.html` and (on Linux) the Debian `copyright` file are inside
  each package. The Ubuntu leg then repacks the `.deb` as an `.rpm` with
  `scripts/build-rpm.sh`, whose file list in `rpm/lantenna.spec` includes the
  notices, and `scripts/test-rpm.sh` installs it in clean Fedora and openSUSE
  containers.
- **Flatpak notices**: builds the `.deb` on Ubuntu 24.04 and repacks it with
  `scripts/build-flatpak.sh`, which fails unless the notices reach
  `/app/share/doc/lantenna/`. `scripts/test-flatpak.sh` then installs the
  bundle and starts it: it must open a window and stay up.

Lantenna's `src-tauri` is a single crate (not a Cargo workspace), so the cargo
commands run without `--workspace`. There is no `Cargo.toml` at the repository
root, so the Rust job sets `defaults.run.working-directory: src-tauri` (and
`workspaces: src-tauri` on the cache).

The Ubuntu jobs install the Tauri v2 Linux system packages first —
`libwebkit2gtk-4.1-dev` (the 4.1 series; Tauri v1 projects use `-4.0-dev`
instead) plus the usual build tools. The release workflow also installs `patchelf`
and `xdg-utils`, following Tauri's GitHub Actions guide; the AppImage builds
without them (linuxdeploy ships its own `patchelf`).

### Running CI checks locally

`scripts/build.sh` runs the frontend and Rust commands below and then builds the
host bundles; `--install` also installs the result. To run the checks by hand:

```bash
# Frontend
npm ci
npm run check
npm test
npm run build

# Rust (run from src-tauri/)
cd src-tauri
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# Rust license notices (run from the repository root, as the Linux leg of the Rust job does)
for target in aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu; do
  python3 scripts/rust-notices.py --manifest-path src-tauri/Cargo.toml --target "$target" \
    --overrides licenses/rust-overrides.json --check
done
```

On Linux you also need the Tauri system dependencies (`libwebkit2gtk-4.1-dev`,
`build-essential`, `libxdo-dev`, `libssl-dev`, `libayatana-appindicator3-dev`,
`librsvg2-dev`, etc.). On macOS none of these are required.

## Releases (`release.yml`)

Write the new version's entry in `CHANGELOG.md` first and merge it. Then, from a
`main` that holds that entry, cut the release:

```
git tag v1.2.3
git push origin v1.2.3
```

Or use the helper, which bumps the version everywhere it's declared (`package.json` and its lock file, `src-tauri/tauri.conf.json`, `Cargo.toml` and `Cargo.lock`) and the README, commits, then creates and pushes the matching tag:

```
scripts/release.sh 1.2.3 --push
```

The workflow:

1. **Creates a draft GitHub Release** named `Lantenna v1.2.3` with auto-generated
   release notes. Tags containing `-` (e.g. `v1.2.3-rc.1`) are marked as
   pre-releases.
2. **Builds the desktop bundles** with `tauri-apps/tauri-action@v1` across a
   three-way matrix and uploads each artifact to the draft release:
   - macOS Apple Silicon (`aarch64-apple-darwin`) — `.dmg` / `.app`
   - macOS Intel (`x86_64-apple-darwin`) — `.dmg` / `.app`
   - Linux x86_64 (`x86_64-unknown-linux-gnu`, built on `ubuntu-22.04`) —
     `.deb` / `.AppImage`; the same job then makes the `.rpm` from the `.deb`

   Each macOS leg also attaches `Lantenna_<version>_<arch>.app.tar.gz`, an
   archive of the app in the form Tauri's updater uses. Lantenna has no updater
   (Check for Updates… only opens the release page), so the `.dmg` is the file
   to download.

   The `bundle.targets` in `src-tauri/tauri.conf.json` is `"all"`; on a macOS
   runner that resolves to the `.app` and `.dmg` formats. On Linux the
   platform-specific `src-tauri/tauri.linux.conf.json` overrides it to
   `["deb", "appimage"]` and declares the `iputils-ping` package the scanner
   shells out to. The `.rpm` is not a Tauri target: Tauri writes one
   set of dependency names, and `rpm/lantenna.spec` lets rpmbuild derive the
   libraries, which Fedora and openSUSE package under different names. The Linux
   leg builds on the
   oldest supported Ubuntu LTS runner so the binaries link against a glibc old
   enough for the systems users run.
   Tauri's `beforeBuildCommand` runs `scripts/notices.sh`, which generates the
   license notices, and the bundle config places them in each package. After
   the build each leg checks them: the macOS legs inside the `.app` and the
   mounted `.dmg`; the Linux leg adds the Ubuntu libraries' and AppImage
   runtime's notices and source links to the AppImage
   (`scripts/appimage-notices.py`), checks the `.deb` and the AppImage, and
   replaces the uploaded AppImage while the release is still a draft. It then
   repacks the `.deb` as an `.rpm`, installs that on Fedora and openSUSE, and
   uploads it.
3. **Publishes the release** (flips it from draft to published) once all build
   jobs succeed. If a build fails, the release stays a draft so nothing
   half-built is published.

> **Why no Windows?** Nobody has built or run Lantenna on Windows. The code has
> Windows branches (`ping -n`, `arp -a`, and generic fallbacks for system colors
> and window-activity tracking), but none of them has been exercised, and the
> custom title bar has only been tested on macOS and Linux. If Windows support is
> wanted later, add a `windows-latest` entry to the matrix the same way the other
> Tauri repos do, then verify those paths.

Without the Apple secrets the macOS app is only ad-hoc signed (the linker's
signature) and not notarized. It still runs, but Gatekeeper asks on the first
launch (the README says how to remove the quarantine flag); add the Apple
secrets later to enable notarization without editing the workflow. The Apple
signing step is skipped on the Linux leg; the Linux packages are not signed.

## Pull request review (`zai-code-review.yml`)

When a pull request from a branch of this repository is opened, marked ready
for review or pushed to, the workflow asks the configured review service for a
review of its diff and posts the findings as comments. Drafts and pull
requests from forks are skipped. One review runs per pull request at a time; a
new push cancels the review of the old diff. A review that fails or runs out of
its time budget is announced on the pull request, so a missing review is never
mistaken for a clean one. Without `GOODPROMPT_API_KEY` the workflow only warns.
It runs with a token that can write to pull requests, which is why it never
runs for forks.

## Secrets

All secrets are **optional** — the workflows build and release successfully
without any of them. They enable code signing and notarization, and the review.

| Secret | Used for |
| --- | --- |
| `APPLE_CERTIFICATE` | Base64 of the Apple Developer ID signing certificate (.p12). |
| `APPLE_CERTIFICATE_PASSWORD` | Password for the .p12 certificate. |
| `APPLE_SIGNING_IDENTITY` | Signing identity name (e.g. `Developer ID Application: …`). |
| `APPLE_ID` | Apple ID used for notarization. |
| `APPLE_PASSWORD` | App-specific password for that Apple ID. |
| `APPLE_TEAM_ID` | Apple Developer Team ID. |
| `TAURI_SIGNING_PRIVATE_KEY` | Tauri updater signing key. Lantenna has no updater and builds no updater artifacts, so nothing reads it today. |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Password for the Tauri updater signing key. Not read either, for the same reason. |
| `GOODPROMPT_API_KEY` | Key for the pull request review. Without it that workflow warns and stops. |

`GITHUB_TOKEN` is provided automatically by GitHub Actions; you do not need to
create it.
