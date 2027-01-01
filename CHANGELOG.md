# Changelog

## 1.2.0 - 2027-01-01

- Choose View > as Map to see the local /24 network as a grid. Use the
  arrow keys to move between devices and Return to open one.
- Scan > Custom Scan… lets you choose private IPv4 addresses, ranges or
  subnets and add ports to the selected scan depth.
- The Fingerprint tab shows when a device first and last appeared, how
  often it was seen and which ports changed since the previous scan at
  the same depth. Edit > Clear Host History… clears those records.
- Favorites, custom names and hidden settings follow devices across IP
  changes when Lantenna can identify them by their hardware address.
  Stopped or failed scans preserve saved names and favorites.
- Copy the host list as tab-separated text, CSV or JSON. File > Save
  Network Survey… saves a printable HTML report where you choose.
- The General tab shows the detected name and DNS name separately.
  A caution mark flags services that may need attention.
- Deep scans show progress in ports and can be stopped while keeping
  the results so far. A device that did not answer is marked separately
  from one that answered with no open ports.
- Online maker lookups are off by default. Automatic update checks are
  on by default and run at most once a day. Both settings can be changed
  in the menus.
- Lantenna remembers the window size and position. Optional sound effects
  announce new devices and the end of a scan. In icon view, Space toggles
  a favorite and Escape clears the Find filter.

## 1.1.1 - 2026-12-31

- The app is drawn with Osmium UI 0.4.0 (was 0.3.1), which carries that
  library's December fixes to menus, list views, tabs, pop-ups and alerts.
- The app is built with SvelteKit 3 and TypeScript 6. This is internal
  build tooling; the app's commands and windows are unchanged.

## 1.1.0 - 2026-12-28

- The app packages ship the third-party license notices: the Rust crates,
  the Rust standard library and the npm packages the app bundles, in
  `Third-Party-Notices.txt` and `Rust-Licenses.html`; the Linux packages
  also carry a Debian `copyright` file, and the AppImage the notices and
  source links of its Ubuntu libraries and runtime.
- A Mac OS 8.5 look, drawn with Osmium UI: a Platinum window with close,
  zoom, collapse and grow boxes; labeled controls on the gray; a Finder
  window header with chasing arrows and a progress bar; a Finder-style list
  with a Status column, a star column and resizable, remembered columns; a
  Host Information pane with General, Ports and Fingerprint tabs; and the
  icon view restyled to match.
- Menus for every command (the native menu bar on macOS, a Mac OS 8 menu
  bar inside the window on Linux), contextual menus in both views and
  keyboard equivalents such as Command-R to scan and Command-period to stop.
- No more toasts: scan state lives in the window header, per-host results in
  the pane's status line, and failures in alerts that say what to do next.
- Balloon Help (Help > Show Balloons) replaces the hover tooltips.
- Favorites, hidden hosts and custom names carry over; the host's name is
  now edited in the General tab, and the Favorites menu jumps to a favorite.
- macOS follows the system accent color; Linux uses Mac OS 8.5's default
  Lavender.
- Linux builds: a `.deb`, an `.rpm` for Fedora and openSUSE, an `.AppImage`
  and a `.flatpak` next to the macOS `.dmg`. On Linux the title bar tracks
  GTK's own active state while dragging.
- Warnings are logged by default (`RUST_LOG` still overrides), so an
  unreadable neighbour table is visible.
- Scans run in two phases: live hosts are found first, then only those are
  port-scanned. Fast, Balanced and Thorough scans finish much sooner.
- Deep ⊇ Standard ⊇ Quick port profiles. Banners are read on the probe
  connection, including SMTP, IPP and Home Assistant.
- Fingerprints are rebuilt every scan, and Macs and NAS boxes are no longer
  labelled "Windows-like". Only the OUI is sent to online lookups, and
  randomized MACs are shown as "Private address" and never looked up.
- Malformed mDNS replies can no longer hang a scan, and a scanner panic no
  longer leaves the app stuck in "scanning".
- The first launch picks the interface that carries the default route instead
  of a VM bridge; virtual and public interfaces rank last.
- The host table stays populated and responsive during a rescan, and a
  "Stopping..." state covers the time between Stop and the scan ending.
- Filter by vendor, type, MAC, port or service; relative "Last Seen"; unnamed
  hosts sort last; double-click or Return opens a host.
- A Chooser-style icon view, next to the list view.
- CI: the Rust job runs from `src-tauri/`; Vite 8, Svelte 5.57, Tauri CLI 2.11
  and newer GitHub Actions versions.
