# Lantenna

> [!IMPORTANT]
> LLM disclosure: This codebase was written with substantial help from large language models: AI coding agents working from the [`AGENTS.md`](AGENTS.md) brief in this repo.

Lantenna is a Tauri-based program for macOS and Linux that scans the local LAN and displays discovered hosts, host names, and open ports.
It looks and works like a Mac OS 8.5 utility, drawn with [Osmium UI](https://github.com/L-K-M/osmium-ui).

**Latest release:** v<!-- version -->1.1.0<!-- /version --> · [Download](https://github.com/L-K-M/Lantenna/releases/latest)

![Screenshot of Lantenna in its Mac OS 8 window: a list of discovered hosts with their IP addresses, kinds, vendors and open ports, and the Host Information pane for a printer](./media-sources/screenshot.png)

## Using Lantenna

Choose an interface and a depth, then click **Scan**. The window header
says what the scan is doing; hosts appear in the list as they are found.
Select a host to see its addresses, ports and fingerprint in the Host
Information pane, and double-click it (or press Return) to open its web
page, file server, remote login or screen sharing.

- Every command is in the menu bar (on Linux, inside the window).
  Control-click or right-click a host, or empty space in the list, for a
  contextual menu.
- Keys (Control instead of Command on Linux): ⌘R Scan, ⌘. Stop, ⌘F Find,
  ⌘O Open, ⌘I Get Info, ⌘D Deep Scan, ⌘W Close Window. While the list or
  the icon grid has the keyboard, ⌘C copies the selected host's IP address
  (Control-C on Linux copies it through the Edit menu), Space toggles its
  star, Esc clears the Find filter, and ⌘⌫ (Control-Backspace on Linux)
  hides or shows it.
- Click a star to make a host a favorite; the Favorites menu jumps to it.
- Edit > Copy Host List copies the listed hosts as tab-separated text, CSV or
  JSON. File > Save Network Survey (⌘S) writes a printable HTML report to
  your Downloads folder.
- Scan > Sound Effects plays a short ping when a new host appears during a
  scan and a chime when the scan finishes (off by default).
- Help > Show Balloons explains every control.
- View > as Icons shows the hosts as icons; View > as Map shows a 16 x 16
  grid of the local /24 with one cell per address. View > Hide Host
  Information gives the list the whole window.
- Lantenna remembers the window's size and place between launches,
  keeping it on screen when a display is no longer attached.
- Scan > Custom Scan… opens a dialog for scanning chosen private IPv4
  addresses (single addresses, ranges or CIDR blocks) and extra ports in
  addition to the chosen depth. Empty fields use the selected interface’s
  network and the depth’s ports. While a custom scan is set, the header
  says what it will search; **Use Defaults** in the same dialog goes back
  to the whole network.

## What Lantenna remembers

Lantenna keeps its data on this computer only:

- The latest scan, the OUI vendor cache and the optional Fingerbank cache are
  stored in `scan_results.json` in the application data folder (`~/Library/Application Support/Lantenna` on macOS, `$XDG_DATA_HOME/Lantenna` or `~/.local/share/Lantenna` on Linux). The caches are bounded; Fingerbank answers expire after 90 days (7 days for "no match").
- Favorites, custom names, hidden hosts, the chosen interface, view settings and host history live in the webview's `localStorage`.
- Host history keeps, for each device, when it was first and last seen, how many scans saw it and which ports opened or were no longer found since the previous scan of the same depth. It is capped at the 500 most recently seen devices; older ones drop out automatically. Entries without a MAC address belong to the address, not to a device.
- **Edit > Clear Host History…** removes the host history after asking for confirmation. Favorites, custom names, hidden hosts and the last scan stay. Clearing the application's data folder or site data removes everything else.

## What leaves your computer

Two actions can contact the internet. Both are on by default and can be
switched off in the menus.

- **Scan > Look Up Makers Online**: when a device's maker is not already in
  the built-in list or a cached answer, sends the first three octets (the
  first half) of its hardware address to maclookup.app. Randomised (private)
  addresses are never sent. If the `FINGERBANK_API_KEY` environment variable
  is set, the full hardware address and the device's hostname (when known)
  are also sent to Fingerbank; without that key Fingerbank is never
  contacted. Switching the item off stops all such requests after normal and
  deep scans; built-in and cached makers still show.
- **Check for Updates Automatically** (beside Check for Updates… in the
  Lantenna menu): asks github.com's release API at most once a day at
  start-up for the latest release, sending Lantenna's version in the
  User-Agent and your IP address as any web request does. Switching it off
  stops the start-up check; Check for Updates… still checks on demand.

Also, for every device found, Lantenna asks the configured name server for
the name of that address; if that server is outside the local network (a
public resolver, say), it sees those questions.

## Platform support

The release workflow builds Lantenna for:

- macOS on Apple Silicon (`aarch64-apple-darwin`), as a `.dmg`
- macOS on Intel (`x86_64-apple-darwin`), as a `.dmg`
- Linux on x86_64 (`x86_64-unknown-linux-gnu`), as a `.deb`, an `.rpm`, an `.AppImage`, and a `.flatpak`

The `.deb` and `.AppImage` are built on Ubuntu 22.04, so they run on Ubuntu 22.04
and later; the `.deb` targets Debian-family distributions, and the `.AppImage`
should work on any distribution with a comparable glibc. The `.rpm` installs the
`.deb`'s files on Fedora and openSUSE. The `.flatpak` runs
against the GNOME runtime on any distribution with Flatpak, independent of the
build host. Lantenna is not released for
Windows.

## Install a release

On macOS, download the `.dmg` for your Mac's architecture from the
[latest release](https://github.com/L-K-M/Lantenna/releases/latest) and copy
Lantenna to your Applications folder.

The build is ad-hoc signed and not notarized. Before the first launch, run:

```bash
xattr -dr com.apple.quarantine "/Applications/Lantenna.app"
```

On Ubuntu (and other Debian-family distributions), download the `.deb` and
install it (double-click it, or run
`sudo apt install ./Lantenna_<version>_amd64.deb`), **or** download the
`.AppImage`, mark it executable (`chmod +x`), and run it directly.

On Fedora, download the `.rpm` and run
`sudo dnf install ./lantenna-<version>-1.x86_64.rpm`; on openSUSE,
`sudo zypper install --allow-unsigned-rpm ./lantenna-<version>-1.x86_64.rpm`.
The package is not signed.

Any distribution with [Flathub](https://flathub.org/setup) set up can use the
`.flatpak` instead: `flatpak install ./Lantenna-<version>-linux.flatpak`.

Lantenna finds hosts by connecting to a few TCP ports, reading the kernel's
neighbour table (`/proc/net/arp` on Linux, `arp` on macOS) and pinging the
addresses that stayed quiet. For that it runs `ping`, so the `.deb` depends on
`iputils-ping` and the `.rpm` on `iputils`. The Flatpak has no `ping` and sends
the pings itself, which works only where the system lets ordinary users do that:
Fedora does, Ubuntu 24.04 does not. Hosts on your own network still turn up
there through the neighbour table.

## Installation

Install Node.js, npm, and the stable Rust toolchain. On Ubuntu, also install the
Tauri v2 system prerequisites:

```bash
sudo apt install libwebkit2gtk-4.1-dev build-essential curl wget file \
  libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev
```

Then run:

```bash
# Clone the repository
git clone https://github.com/L-K-M/Lantenna.git
cd Lantenna

# Install dependencies
npm install

# Run in development mode
npm run tauri dev

# Build for production
npm run tauri build
```

Or let `scripts/build.sh` run the CI checks (svelte-check, vitest, cargo
fmt/clippy/test) and then build the host bundles for you;
`scripts/build.sh --install` also installs the result (`/Applications` on
macOS; the `.deb` via apt or the AppImage into `~/Applications` on Linux).

To work on the interface in a browser without the backend, run
`npm run dev -- --mode mock` and open
`http://localhost:1420/?scenario=scanning&platform=mac`: a mock backend
(`src/lib/dev/mockBackend.ts`) plays scripted scans. Scenarios include
`idle`, `first-run`, `scanning`, `fingerprint`, `stopping`, `error`,
`empty` and `many`; `platform=linux` shows the Linux layout.

Bundles for the host architecture are written below
`src-tauri/target/release/bundle/` — a `.dmg` on macOS; a `.deb` and an
`.AppImage` on Linux. `scripts/build-rpm.sh` repacks the `.deb` as an `.rpm`
(needs `rpmbuild`), and `scripts/build-flatpak.sh` as a `.flatpak`.

## Commands

Every command is in the menu bar (on Linux, inside the window), and a host's
commands are also in its contextual menu.

- **Lantenna** (on Linux the antenna at the left): About Lantenna…, and Check
  for Updates…, which asks GitHub for the latest release now. Check for
  Updates Automatically does that at every start.
- **File**: Close Window (⌘W), and Save Network Survey (⌘S), which writes a
  printable page to Downloads.
- **Edit**: Undo, Cut, Copy, Paste and Select All in text fields. With the
  list focused, Copy (⌘C) copies the selected host's IP address. Copy IP
  Address, Copy Host Name, Copy Detected Name and Copy MAC Address copy that
  value of the selected host. Copy Host List copies the listed hosts as
  tab-separated text, with every open port; the two commands below it as CSV
  or JSON. Clear Host History… forgets when hosts were seen. Find (⌘F) moves
  to the Find field.
- **Scan**: Scan Network (⌘R) or Stop Scan (⌘.). Hosts found before you stop
  are kept. Below that, the interface to scan and the depth. Fast checks
  common ports and does not ping. Balanced checks more ports and also pings
  quiet addresses. Thorough also checks every port from 1 to 2048 and takes
  longest. In subnets with more than 4,096 addresses the /24 around this
  computer is scanned in full and the rest is sampled. Custom Scan… asks for
  addresses and extra ports. Look Up Makers Online and Sound Effects can be
  switched on and off.
- **Host**: Open (⌘O) opens the host's web page, file server, remote login or
  screen sharing, whichever it offers first; the entries below Open choose one
  of them. Get Info (⌘I) shows the host in the Host Information pane. Rename…
  gives it a name of your own; Clear Custom Name returns to the detected one.
  Deep Scan (⌘D) checks every port from 1 to 2048 on the host, plus the
  Balanced ports above 2048. Wake sends a Wake-on-LAN packet to the host's MAC
  address; the device wakes only if Wake-on-LAN is on in its settings. Hide
  Host takes the host out of the list.
- **Favorites**: add or remove the selected host, and jump to a favorite. A
  favorite stays in the list even when a scan does not find it, and is listed
  first.
- **View**: as List, as Icons or as Map; All Hosts, Favorite Hosts or New
  Hosts; Show Hidden Hosts lists hidden hosts again, in gray; Hide Host
  Information; Zoom Window; Collapse Window.
- **Help**: Show Balloons, and Lantenna Help, which opens this page.

The Find field shows only the hosts that match what you type: a name, IP
address, vendor, kind, MAC address, port number or service. Separate words to
match all of them; Escape clears the field.

## License

Lantenna bundles Tauri and its Rust crates, the Rust standard library, and the
Svelte, SvelteKit, `@tauri-apps/api` and Osmium UI npm packages, which keep
their own licenses. Their notices ship inside every package as
`Third-Party-Notices.txt` and `Rust-Licenses.html`:

- macOS: `Lantenna.app/Contents/Resources/`
- Linux `.deb`, `.rpm` and `.AppImage`: `/usr/share/doc/lantenna/`, next to a Debian
  `copyright` file (Flatpak: `/app/share/doc/lantenna/`)

The MPL-2.0 crate `option-ext` is used unmodified; the notices file gives the
location of its source. The `.AppImage` also bundles Ubuntu 22.04 libraries
(GTK, WebKitGTK, GLib and others, mostly under the LGPL) and the AppImage
runtime. Their notices are added to the same `Third-Party-Notices.txt`, their
source packages are listed in `SOURCES.txt` next to it, and each library's
Debian copyright file ships under `usr/share/doc/` inside the AppImage.
