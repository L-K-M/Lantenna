# Lantenna analysis and backlog

A working backlog for Lantenna: open bugs, performance work, missing features,
and design ideas, each written so an agent can pick it up without redoing the
investigation. It consolidates the September 2026 review with the open items
from the June 2026 review in [`awesome.md`](awesome.md), which stays as that
round's historical record.

Last updated 2026-09-26 against `main` at `7076c3c` (v1.0.1).

## How to use this file

- Each item has an ID, where the problem is, what to change, and how to verify
  the change. Sizes are rough: **S** (under an hour), **M** (a focused PR),
  **L** (multi-PR or design work).
- Line numbers drift. Search for the named function instead.
- When you finish an item, delete it here in the same PR. When you find
  something new, add it with the same shape.

---

## Verification toolbox

These are the setups the September review used. Reuse them instead of guessing.

**Rust, matching CI.** CI uses `dtolnay/rust-toolchain@stable`, which is 1.98.1
at the time of writing. Newer clippy flags more (for example
`unnecessary_sort_by`), so install the same version:
`rustup toolchain install 1.98.1 --profile minimal --component clippy,rustfmt`,
then run `cargo +1.98.1 fmt --check`,
`cargo +1.98.1 clippy --all-targets -- -D warnings` and `cargo +1.98.1 test`,
all in `src-tauri/`. On Linux, first install `libwebkit2gtk-4.1-dev`,
`libgtk-3-dev`, `libsoup-3.0-dev` and `librsvg2-dev`. The macOS-only
`system_colors.rs` can't be cross-checked without the macOS SDK. Only CI
checks it.

**A fake LAN for real end-to-end scans (Linux, root).** This needs `iproute2`,
`nftables` and `iputils-ping`:

1. `ip netns add ltlan`, then create a bridge `ltbr0` inside it.
2. Add a `ltscan` namespace (scanner, `10.77.0.100/24` on `eth0`) and one
   namespace per fake host. Connect each with a veth pair whose peer is
   enslaved to the bridge.
3. In each host namespace, run a tiny Python TCP listener on that device's
   ports. Make SSH send `SSH-2.0-...`, and HTTP answer `HEAD` with a lowercase
   `server:` header.
4. For "stealth" hosts, add an nft input chain that accepts only their open
   ports and drops all other TCP and ICMP.
5. Add a temporary `#[ignore]` tokio test that calls `run_scan` with
   `interface_name: "eth0"`, and run it with
   `ip netns exec ltscan cargo test <name> -- --ignored --nocapture`.

This gives real connect, refuse, timeout and ARP behavior. Loopback tests,
where `tokio::net::TcpListener` binds `127.0.0.1:0`, are enough for probe and
banner logic and also run on macOS CI.

**The UI without Tauri.** Serve a production build (`npm run build`, then
`npx vite preview --port <p>`). Dev mode can't serve a symlinked
`node_modules`. Then drive it with Playwright (installed globally; Chromium at
`/opt/pw-browsers`) and a script injected with `addInitScript` that defines
`window.__TAURI_INTERNALS__`:

- `invoke(cmd, args)` answers `get_network_interfaces`, `get_scan_results`,
  `get_system_colors`, `start_scan` and the rest from fixtures.
- `invoke('plugin:event|listen', { event, handler })` records handler ids from
  `transformCallback`.
- Emitting an event calls `callbacks.get(id)({ event, id, payload })`.
- `metadata.currentWindow.label` is `'main'`.
- `plugin:window|*` calls return plausible sizes.

To measure frontend cost, deliver each event in its own task (for example via
`MessageChannel`), as Tauri does, and read CDP `Performance.getMetrics`
(`TaskDuration`, `ScriptDuration`) before and after a scan.

---

## Backlog

### Bugs

**BUG-1: A cancelled scan overwrites the last complete scan (S).**
`start_scan` in `commands.rs` persists every `ScanResult` as `latest_scan`,
including cancelled ones. Cancel after 3 hosts and the next launch shows 3
hosts. Fix: when `cancelled`, merge the partial hosts into the previous result
(or skip persisting). Verify with a unit test on `Storage` using a cancelled
result.

Draft #71: adds a stopped scan to the scan before it when interface and subnet
match, keeps hosts it did not reach and carries earlier data for partly
scanned hosts. It is not part of this review.

**BUG-2: Deep Scan results aren't persisted (S).** `scan_host_ports` returns
the refreshed host to the UI but never updates `latest_scan`, so a restart
loses it. Fix: upsert the host into the stored latest scan. Note the frontend
also keeps favorite snapshots in `localStorage`.

Draft #71: saves a deep scan with the last scan when the host answered, and
keeps the host otherwise. It is not part of this review.

**BUG-3: Deep Scan of an offline host sets `last_seen = now` (S).**
`scan_single_host_with_progress` stamps `last_seen` even when
`reachable == false`. Keep the previous value (it needs to be passed in) or
leave it empty.

Draft #71: keeps the name, MAC address, type and `last_seen` of a host that
does not answer a deep scan. It is not part of this review.

Draft #111: after a deep scan of a host that did not answer at all, the
General tab says "no answer" instead of "no open ports".

Still open, on main and with #71: a favorite marked "Not seen" that gives no
sign of life at all loses that mark after a deep scan, and its row looks like
that of a device that is there. In `refreshHostPorts` (`scanStore.ts`) the
list should stay as it is when the address is in `staleFavoriteIps` and the
result has neither an answer (`reachable`) nor a MAC address.

**BUG-4: Large subnets are sampled, not scanned "first 4096" (M).**
`build_scan_targets` spreads `max_hosts` evenly across the subnet, but the UI
says "Scanning first 4096 hosts" (`scanStore.ts`, `startScan`). On a /16 that
probes 1 in 16 addresses. Fix: scan the /24 (or /22) around the local address
first, fix the message, and offer a custom range (FEAT-3).

Draft #79: scans the local /24 in full before sampling the rest, includes its
.255, avoids building /8 address lists (unit test under 500 ms) and says
sampled addresses in the window. On main 18 of 20 devices were missed in a
/16; the entry's claim that the UI says "Scanning first 4096 hosts" is no
longer true, the header says sampled addresses.

**BUG-5: The mDNS sweep ignores the selected interface (M).**
`sweep_mdns_services` binds `0.0.0.0:0`, so queries go out on the default
interface only. Bind to the selected interface's address and set
`IP_MULTICAST_IF`. Also send QU questions for PTR (12) instead of ANY, and
set the query ID to 0 (`build_mdns_query` derives one from the clock), as RFC
6762 §18.1 asks for multicast queries. Nothing correlates replies by ID.

Draft #92: binds mDNS and SSDP to the interface holding the scanned hosts with
`IP_MULTICAST_IF`, asks with id 0 and PTR questions while the scan runs, and
parses PTR, SRV, TXT and A records. Announcements leave by that interface
instead of the default route. It contains the service-name repair of #70,
which is not part of this review.

**BUG-6: Window shade and zoom probably fight `minHeight: 560` (S, needs a
Mac).** `WindowManager.toggleShade` sets the height to 36 px, and
`resizeHeightBy` can shrink below 560, while `tauri.conf.json` sets
`minHeight: 560`. Call `setMinSize(null)` before shading and restore it after
(which needs `core:window:allow-set-min-size` in `capabilities/default.json`).
Manual resizing while shaded also desyncs `isShaded`. Verify on macOS.

**BUG-7: Custom name editing (S).** The save button in `HostInspector` uses
`DownloadIcon`, a download arrow, and switching hosts silently discards an
unsaved draft. Fix: save on blur or Return, and use a check icon or a "Set"
label.

In the code since then: `InfoGeneral.svelte` commits the name on Return and
focusout (`onKeydown`, `onFocusOut`) and `nameCommit.ts` holds `commitName`;
the entry can go.

**BUG-8: Deep Scan can't be cancelled and blocks every host (M).** There's
no cancel for `scan_host_ports`, and `deepScanRunning` disables the button for
all hosts. Add a per-host cancel token in `ScanManager` (or a second manager)
and a Stop button.

Draft #101: adds a cancel token to deep scans and probes, stops a single-host
scan and keeps the ports found so far; Stop and the Scan menu stop a running
deep scan.

**BUG-9: Listener attach/detach race in `scanStore` (S).** From `awesome.md`
B8. `attachListeners` awaits `listen()` calls one after another, and
`destroy()` can run in between, leaking late listeners. On remount a second
copy attaches. Use a generation token. `init()` is also not awaited in
`onMount`.

Draft #78: adds a generation token and a shared attach promise, unlistens late
listeners, stops state writes after destroy and rolls back a partly failed
attach.

**BUG-10: OUI vendor cache eviction is alphabetical (S).** From `awesome.md`
G6. `prune_oui_vendor_cache` drops the lexicographically smallest OUIs. Store
an insertion or last-used timestamp and evict the oldest.

Draft #72: records last-used times in a new defaulted map and evicts the
oldest vendor cache entries, while older files keep parsing.

**BUG-11: `select_interface` can scan a subnet the interface isn't on (S).**
From `awesome.md` G8. If the requested subnet matches no interface but the
name does, the scan uses the requested subnet anyway. Reject the mismatch or
fall back to the interface's own subnet. It's reachable only through stale
persisted state today.

Draft #79: `run_scan` uses the selected interface's own subnet and ignores a
requested subnet no interface is on, instead of scanning it over a mismatched
interface.

**BUG-12: The NEW badge can overflow the IP column (S).** On long addresses
(`192.168.100.254`), star + icon + address + NEW may not fit in about 190 px.
Check after #23 and move the badge to the name cell if needed.

In the code since then: `HostList.svelte` shows Status in its own cell from
`hostModel.ts` `rowStatus` instead of a badge over the IP column; the entry
can go.

**BUG-13: The icon view has no context menu (S).** After #24, right-clicking a
tile doesn't offer Hide or Clear Friendly Name. Extract the list's context menu
into a shared component (see FEAT-9).

In the code since then: `contextMenus.ts` `openHostMenu` and `openViewMenu`
plus `HostIconView.svelte` `onContextmenu` give the icon view shared context
menus; the entry can go.

**BUG-14: Deep Scan progress mixes units (S).** `scan_host_ports` in
`commands.rs` reports ports scanned out of ports in total while running, but
its final events report `0/1` or `1/1` (the host), with `found` =
open-port count. The UI only shows the running values, but pick one unit for
the whole stream: report the final port counts.

Draft #101: reports running, final and error deep-scan events in port units
and keeps the total when the host result arrives.

**BUG-15: Macs with Screen Sharing get the KVM icon (S).** In
`$lib/util/hostIcons.ts`, `hasKvmLikePort` fires on 5900–5902 or any `vnc`
service. That check runs before the Mac-name, NAS and OS branches, so a
"Johns-MacBook-Pro" with Screen Sharing on shows as "KVM device". This matters
more now that the icon view (#24) makes the icon the main visual. Fix: keep
623 (IPMI) and the name hints (`pikvm`, `idrac`, `ilo`, `bmc`), and treat VNC
alone as no evidence. Test that a Mac with 5900 open gets `pc-mac` and that
PiKVM still gets `kvm`.

Draft #82: VNC alone no longer implies KVM, hints match whole words and model
suffixes, and 26 of 29 Fast-scan ports mark an accept-every-port trap.

Draft #97: makes backend kinds follow evidence, with VNC alone as no KVM
evidence, announced models before port rules and a 26 of 29 Fast-port trap.

**BUG-16: iOS devices get the desktop Mac icon (S).** `isMacLike()` includes
`'ios'`, and the mobile branch only checks name hints. An iPhone whose
`os_guess` says iOS but whose name has no "iPhone" in it shows as "Apple host".
Fix: drop `'ios'` from `isMacLike` and add an `ios`/`ipados` → mobile branch
before the Mac fallback.

Draft #82: recognises iOS, iPadOS and Android from the OS before the Mac
fallback and gives Apple and network hints their icons.

Draft #97: changes the backend kind rules that feed the icons; see BUG-15.

### Performance

**PERF-1: Adaptive per-host timeouts (M).** After #18, Thorough time is
dominated by firewalled hosts: every one of their 2,057 ports waits out the
full timeout. Measure each host's RTT from its first answer (open or refused)
and use `max(100 ms, 8 × RTT)` for its remaining ports. For hosts that never
answer TCP (found via ARP), cap the per-host budget. Verify on the netns fake
LAN (4 stealth hosts): Thorough should drop well below 200 s.

Draft #99: per-host timeouts of max(300 ms, 8 x RTT), capped at 5 s, raised by
slower answers and never lowered, with a short calibration for hosts found
only by ARP. In a test network with 20 devices a Fast scan takes 4.0 to 4.2 s
and a Balanced one 6.6 to 6.9 s, against 8.8 s and 29.3 s on main. A full
Thorough scan still takes more than 150 s; see REV-4.

**PERF-2: Unprivileged ICMP instead of spawning `ping` (M).** `ping_host`
forks a `ping` process per address. macOS allows `SOCK_DGRAM` + `IPPROTO_ICMP`
without root, as used by the `surge-ping` crate: one socket, thousands of
probes, and the TTL is available for OS hints (FP-6).

Draft #99: on the own network, batches of at most 300 addresses get one
datagram each and an echo request where the system allows an unprivileged ICMP
socket; then the neighbour table is read. Without such a socket the ping
program runs once, only for addresses with a complete entry. Linux keeps 1,024
neighbour entries for the whole kernel and an address without a device holds
one for about 3 s, so a scan that asks faster loses entries without an error;
an address without an entry is asked again, up to four times. A /20 with 120
devices spread over it takes 27 s with none missed; main does not finish it
within 210 s.

**PERF-3: Raise `RLIMIT_NOFILE` at startup (S).** GUI apps on macOS start with
a soft limit of 256 file descriptors. Fast mode allows 128 sockets, and EMFILE
(24) is retried once, then reported as closed. At startup, set the soft limit
to `min(hard, 4096)` (`libc::setrlimit`) and log the result.

Draft #99: raises soft `RLIMIT_NOFILE` to min(hard, 4096) at app and scan
start (`scanner/limits.rs`), allowing up to 512 concurrent ICMP sockets.

**PERF-4: One storage save per scan (S).** Merges `awesome.md` G3. At the end
of a scan, `Storage::save` runs up to 3 times (vendors, Fingerbank, latest
scan). Each time it pretty-prints the whole JSON under the mutex on an async
worker. Batch into one save, use compact JSON, and write inside
`spawn_blocking`.

Draft #80: closes this entry. The result and both caches go into memory, the
window hears that the scan is done, and one write in `spawn_blocking` follows.
It writes compact JSON to a temp file, syncs it, renames it and syncs the
folder, one write at a time, and removes a failed .tmp. A power cut right
after a scan can cost that scan, never the file. An earlier version of the
draft wrote up to three times before the window heard of the end; with the
sync that took 3 to 9 seconds longer in 4 of 16 scans on a busy disk.

**PERF-5: Negative cache for maclookup.app (S).** An OUI that isn't in the
bundled database and that maclookup doesn't know is queried on every scan
(2 s timeout). Cache "not found" per OUI for 7 days, as #20 does for
Fingerbank. Also put a small semaphore (2 or 3) around online lookups; the free
tier allows about 2 req/s.

Draft #72: caches unknown OUIs for seven days, claims each OUI once per scan
so waiters share one request, and does not cache network failures. It adds no
separate rate semaphore.

**PERF-6: Reverse DNS threads pile up (S).** `resolve_hostname_with_timeout`
drops the future after 250 ms, but the `spawn_blocking` `getnameinfo` keeps
running. Bound the blocking lookups with a semaphore.

Draft #100: bounds blocking reverse DNS lookups with a process-wide semaphore
of 16 slots, matching `HOSTNAME_LOOKUP_CONCURRENCY`, and a timed-out waiter
never starts a blocking job.

### Fingerprinting, names and privacy

**FP-1: Real host names from mDNS, NetBIOS, SSDP and HTTP (L).** Merges
`awesome.md` M1 and M7. Many hosts show "Unknown". Sources, in order of value:

Draft #92: reads mDNS PTR/SRV/TXT/A records, NetBIOS, UPnP descriptions and
HTTP titles, records `name_source` and keeps `dns_name`; announcements leave
on the selected interface instead of the default route. For the kind of a
device an announced Apple model comes first, then Handoff, AirPlay, Google
Cast and printer services. HomeKit, Spotify, `iTunes` and file sharing decide
only when ports and name have not, because computers, cameras and NAS boxes
offer them too. This and the repaired service names contain all of #70, which
is not part of this review: it can be closed once #92 is merged. Names from
TLS certificates are not added; FP-3 stays open.

- (a) keep the mDNS PTR RDATA instance names ("Living Room Apple TV"), and
  parse SRV/TXT/A in the additional section;
- (b) the `_device-info._tcp` TXT `model=` value (for example `MacBookPro18,3`),
  mapped to a friendly Mac model name and icon;
- (c) a NetBIOS node-status query (UDP 137, NBSTAT) for Windows and Samba
  names;
- (d) the SSDP `LOCATION` XML `friendlyName` and `modelName`. SSDP discovery
  exists but is dead code: `discover_ssdp_devices`;
- (e) the HTTP `<title>` of the device's web UI.

Add a `name_source` field so the UI can show where a name came from. Test with
recorded packet fixtures.

**FP-2: Show confidence as Low/Medium/High (S).** Merges `awesome.md` G9. The
confidence is a clamped sum of boosts shown as "92%", which reads as a
calibrated probability. Show a qualitative chip and list the contributing
sources.

Draft #98: shows Low below 50, Medium from 50 to 79 and High from 80 beside
the meter, and gives the meter the word as accessible value.

**FP-3: TLS certificate peek (M).** On 443, 5001 and 8443, read the
self-signed certificate's CN/O (printers, NAS, UniFi and iDRAC often put the
model there). Use `rustls` with a no-verify verifier limited to reading the
certificate.

**FP-4: TTL-based OS family hint (S, after PERF-2).** Initial TTL 64 means
Unix or macOS, 128 Windows, 255 network gear.

**FP-5: Banner notes duplicate the banner (S).** `extract_os_from_banners`
stores the whole HTTP `Server` value as the software and keeps only the first
banner. Record one note per distinct software.

**FP-6: Online lookups opt-in and Fingerbank key in settings (M).** Merges the
rest of `awesome.md` G4. After #20, only OUIs leave the machine, but it still
happens by default. `FINGERBANK_API_KEY` is read from the environment, which a
Finder-launched `.app` never has, so the Fingerbank path is unreachable in
practice. Add an "Online vendor lookups" setting (off or on, disclosed) and a
Fingerbank key field stored in the Keychain (FEAT-8).

Draft #103: adds menu toggles for online maker lookups and automatic update
checks, both on by default, stops maclookup, Fingerbank and launch update
requests when off, documents what leaves in README and FINGERPRINTING, and
uses the package version as User-Agent. It does not add a Fingerbank key
field; the key still comes only from `FINGERBANK_API_KEY`, so that part stays
open.

**FP-7: `FINGERPRINTING.md` overstates what's implemented (S).** It lists
SSDP and the Fingerbank DHCP/UA/FQDN parameters as implemented, but SSDP is
dead code and the parameters are never filled. Correct the status table when
FP-1(d) lands, or sooner.

Draft #92: updates `FINGERPRINTING.md` for the implemented name sources and
says that the Fingerbank DHCP, UA and FQDN parameters are not filled. Draft
#103 describes the privacy choices there, and Draft #110 the ports whose
banners are read.

### Features

**FEAT-1: "This Mac" row (S).** The local address is excluded from targets, so
your own machine never appears. Add it with its interface, MAC and hostname,
tagged "This Mac".

**FEAT-2: Gateway badge (S, builds on #22).** `route -n get default` also
prints `gateway:`. Return it with the interfaces and tag that host "Gateway"
with the router icon.

**FEAT-3: Custom range and custom ports (M).** Merges `awesome.md` M6. Scan
`10.0.5.0/24`, `192.168.1.10-50`, or a port list like `8123,1883` from an
"Advanced..." popover. Validate the input in Rust (`ipnet`).

Draft #104: adds Scan > Custom Scan... for private IPv4 addresses, ranges and
CIDR blocks with extra ports, validates in Rust before probing (4,096
addresses and 1,024 extra ports), keeps hosts outside the range and shows the
target in the header.

**FEAT-4: Stable device identity (M).** Custom names, favorites and hidden
flags are keyed by IP, so after DHCP churn your "NAS" label lands on someone's
phone. Key by MAC when known, keep IP as a fallback, and migrate the
`localStorage` maps once.

Draft #74: keys favorites, custom names and hidden flags by normalised unicast
MAC when it identifies one device, else by IP; migrates 1.1.0 data, rejects
malformed snapshots and reconciles shared MAC addresses. On main two devices
that swap addresses keep names and stars at the address; #74 moves them with
the MAC address.

**FEAT-5: History and presence (L).** Merges `awesome.md` M4 and D5. Keep a
per-MAC record of first seen, last seen, times seen, IPs used, and last open
ports. This enables:

Draft #89: records first seen, last seen, sighting count and per-depth port
changes in `localStorage`, shows them in Fingerprint and adds Clear Host
History. Gone-since rows, a known-device list, birthdays, port-change alerts
and watch mode remain open. Its table must not compare extra ports of #104 as
"no longer found".

- "Gone since..." rows;
- NEW badges across launches;
- a "known devices" list;
- first-seen "birthdays";
- port-change alerts ("the printer opened 23").

Store it in the existing JSON store or SQLite.

**FEAT-6: Watch mode (L, after FEAT-5).** Merges `awesome.md` D4 and D7.
Rescan every N minutes and notify when an unknown MAC appears, using a macOS
notification plus an optional System 7 alert. A menu bar item with the host
count and new devices is a natural companion.

**FEAT-7: Export (M).** Merges `awesome.md` M3 and D6. Copy the list as
Markdown, CSV or JSON, and "Save Network Survey..." as a retro monospaced
report with `====` rules. Clipboard needs no new dependency; saving to a file
needs `tauri-plugin-dialog`.

Draft #85: Copy Host List now includes every open port (main stops after six
with "+N"), adds CSV and JSON copies, and saves a printable HTML Network
Survey to Downloads without overwriting, with escaping, formula guards and a 5
MB cap. The entry's claim that saving needs tauri-plugin-dialog is only true
for choosing a path; #85 writes to Downloads with std::fs and adds no
dependency. The Flatpak gets access to that one folder (xdg-download).
Markdown copy is not added, and a native Save panel is left as an owner
question.

**FEAT-8: Settings window, a "Control Panel" (M).** Default approach and
timeout, online lookups, the Fingerbank key, sounds, the watch interval, and
the theme. Use system7-ui's `MovableDialog`.

**FEAT-9: Richer context menu (M).** Today: Hide and Clear Friendly Name. Add
Open, Copy IP/MAC/Name, Rename..., Favorite, Deep Scan, Wake and Get Info.
Share it between the list and icon views (BUG-13), and make it keyboard
accessible.

In the code since then: `commands.ts` `hostMenuSpec` and `contextMenus.ts`
`openHostMenu` provide Open, Copy IP, Name and MAC, Get Info, Favorite,
Rename, Clear Custom Name, Hide, Deep Scan and Wake in both views, with
menu-key access; the entry can go.

**FEAT-10: Keyboard shortcuts (S).** Merges `awesome.md` M9. ⌘R scan/stop, ⌘F
focus filter, Esc clear filter, ⌘C copy the selected IP, Space favorite, ⌘I
inspector, ⌘⌫ hide. (Return and double-click to open arrive with #23 and #24.)
Also add native menu items for these.

In the code since then: `keys.ts` `pageKey` and `commands.ts` describe provide
Scan and Stop, Find, Copy IP, Space favorite in the list, Get Info, Deep Scan
and Hide. Space in the icon view and Escape from the list and icon grid are
still open, so the entry stays for those.

**FEAT-11: Latency (S, after PERF-1).** Merges `awesome.md` M5. Record the
connect RTT of the first answer per host, and show it as a column or as signal
bars (DELIGHT-4).

**FEAT-12: Security hints (M).** Flag services worth a look: Telnet 23, FTP 21,
the Docker API on 2375 without TLS, Redis, Mongo and Elasticsearch reachable,
VNC 5900, and RDP. Show a small caution glyph in the table with a one-line
reason in the inspector. Avoid alarmism.

Draft #75: adds calm caution marks and one-line explanations for Telnet, FTP,
Docker API, Redis, MongoDB, Elasticsearch, VNC and RDP in the list and the
General tab.

**FEAT-13: Deep-scan several selected hosts (M).** Needs multi-select in the
list and a queue.

**FEAT-14: IPv6 neighbors (L).** From `awesome.md` M8. List IPv6 neighbors
from the NDP table next to the IPv4 results, and link v4 and v6 records by MAC.

### UX

**UX-1: Welcome state (S).** Replace "No hosts yet. Start a scan." with a
System 7-style welcome panel: a big Scan button, the chosen interface and
subnet, and one line on what a scan does.

Draft #94: adds a first-launch welcome panel with a Scan Network button and
says "No hosts were found. Click Scan to search again." after an empty
finished scan.

**UX-2: Better interface labels (S).** Add the hardware port name from
`networksetup -listallhardwareports` (Wi-Fi, Ethernet, Thunderbolt Bridge),
your own address, and a "default" marker (#22 provides `is_default_route`).

**UX-3: ETA in the footer (S).** Estimate from the measured rate during each
phase (#18 provides the phases).

**UX-4: Remember sort, view and inspector width (S).** Store them in
`localStorage` (#24 already remembers the view).

In the code since then: `ui.ts` `loadState`, patch and the setters persist
`viewMode`, `infoPane`, `infoTab`, `listSort`, `columnWidths` and balloons in
`localStorage`; the entry can go.

**UX-5: Why is this host listed? (S).** "Answered on TCP 443", "Seen in ARP
only", "Replied to ping". Carry a `discovered_via` field from `run_scan`.

Draft #112: the scanner keeps `discovered_via` (TCP with the port, ARP or
ping; a port that answers later replaces the weaker evidence), and the
Reachable line of the General tab says it in words: "Yes (port 443)", "Yes
(answered a ping)", "Yes (no open port)" when closed ports refused the
connection, or "Yes (no port answered)" when only the neighbour table knows
the device. Scans stored by older versions show "Yes" as before.

**UX-6: Rename inline (S).** Double-click the Name cell to edit, like the
Finder. (Double-clicking the row opens the host after #23, so use a slow second
click or ⌘-Return for rename.)

Seen in this review: Host > Rename… and the menu of a host put the keyboard
into the Name field, and Return saves the name, but the keyboard stays in the
field and ⌘-Return in the list does nothing. Naming twenty devices therefore
takes a click on every row. The smallest step is to give the keyboard back to
the list or the icons after Return and Escape.

**UX-7: "port 22" in the filter matches nothing (S).** After #23 the filter
placeholder says "…port…", and every term must match. The word "port" never
appears in the searchable text, so "port 22" empties the list while "22"
works. In `hostSearch.ts`, treat `port`/`ports` as stopwords, or support
`port:22`, and add tests for both.

Draft #73: parses "port 22" and qualifiers for port, vendor, kind, os, name,
mac, ip and service, including port lists and ranges, with unknown alias names
treated as plain text. `service:` also finds what a device announces without
an open port.

**UX-8: Cap the ports tooltip (S).** `describePorts()` in `HostTable.svelte`
lists every open port in the row's `title`. After a Deep Scan of a busy server
that gets unwieldy. Show about 24 and then "+N more". The inspector already
has the full list.

In the code since then: `hostModel.ts` `portsText` caps the text at six ports
plus "+N" (`MAX_LISTED_PORTS`) and `HostList.svelte` shows that text with no
full-port title; the entry can go.

### Visual and theming

**VIS-1: The narrow layout starves the table (S).** Below 980 px the
inspector stacks under the table with a 280 px max height, which leaves about
4 rows at 900×620. Keep the panels side by side down to the 840 px window
minimum with a 240 px inspector, or make the inspector collapsible.

Draft #96: narrows the inspector to 252 px below 1000 px, which gives the list
48 px more room, uses compact port columns and keeps sort, selection and
caption across the change. The entry describes an older layout: today the
panes stay side by side down to 840 px, with a 300 px inspector.

**VIS-2: Fractional borders and focus rings (S).** `1.5px` rules in the
toolbar, footer and inspector render blurry at 1x and uneven at 2x. Use 1 px or
2 px, and make keyboard focus a consistent 1 px dotted black ring.

**VIS-3: NEW badge style (S).** The yellow pill with `line-height: 0.7`
clips. Use an inverse black-on-white tag or a folded-corner marker in System 7
style.

**VIS-4: Footer summary, a "network weather report" (S).** Merges
`awesome.md` D3. When idle, show "23 hosts · last scan 14:02 · 2 new" instead
of "Idle", or a one-line summary after each scan: "Quiet evening on
192.168.1.0/24: 12 regulars, 1 stranger."

**VIS-5: Typography (S).** Use Chicago (`Sysfont`) for chrome and Geneva 9/10
for list content, as System 7 did. Both fonts ship with system7-ui.

**VIS-6: Themes (M).** Offer "System 7 B&W" (1-bit), "System 7 Color" (the
current accent-driven look) and "Mac OS 8 Platinum" (grey bevels), built on
the `--system7-*` variables and chosen in Settings (FEAT-8).

**VIS-7: A size box (S).** The borderless window has no visible resize
affordance. Put a System 7 grow box in the footer corner that calls
`startResizeDragging('SouthEast')`, which needs
`core:window:allow-start-resize-dragging`.

**VIS-8: Separate Kind and Vendor columns; fewer toasts (S).** The
Fingerprint column crams "Vendor • Type (NN%)" into one cell. Finder-style
"Kind" and "Vendor" columns would scan better, especially together with FP-2.
Toasts for "Scan complete" and every copy action are noise when the footer and
the clipboard already confirm them. Keep toasts for errors and for results that
aren't otherwise visible.

**VIS-9: About box (S).** "About Lantenna..." with the antenna icon, the
version and a quip, in System 7 style.

### Delight

**DELIGHT-1: A broadcasting antenna (S).** Merges `awesome.md` D2. During a
scan, show a small pixel antenna in the footer emitting "waves" (CSS steps
animation), or a dithered 1-bit radar sweep while there are no results yet.

**DELIGHT-2: Sonar sound, opt-in (S).** Merges `awesome.md` D1. Synthesize a
short 8-bit "ping" with WebAudio (no copyrighted samples) when a new device
appears, and a chirp when the scan completes. Include a mute setting.

Draft #95: adds an opt-in Scan > Sound Effects item with a synthesized
WebAudio ping for new hosts and a chirp on completion, stored in
`localStorage`.

**DELIGHT-3: Subnet map (M).** From `awesome.md` D8. A 16×16 grid for a /24
where each cell is one address, filled when alive, clickable to select. It
could be a third view next to List and Icons.

Draft #93: adds View > as Map, a 16 by 16 grid of the local /24 with icons,
selection, arrow keys and shared context menus; filtered hosts dim and hosts
outside the block are counted.

**DELIGHT-4: Signal bars (S, after FEAT-11).** Show RTT as 1 to 4 pixel
antenna bars per row.

**DELIGHT-5: A "Get Info" window (M).** Pop the inspector out as a movable
System 7 dialog (`MovableDialog`) with ⌘I.

**DELIGHT-6: A bomb dialog for fatal errors (S).** Show "The scanner stopped
unexpectedly" (the message from #17) in system7-ui's `SystemErrorDialog` with
the bomb icon and a Restart button, instead of a banner.

**DELIGHT-7: A welcome splash (S).** A "Welcome to Lantenna" box on first
launch, whose progress bar actually tracks interface detection.

**DELIGHT-8: An Easter egg (S).** Typing `appletalk` into the filter shows
every device as a LaserWriter for a moment.

### Code health, tooling and docs

**CODE-1: Split `scanner.rs` (M, after the in-flight PRs merge).** It is
about 2,500 lines covering targets, the probe engine, ICMP, ARP, mDNS, SSDP,
banners, OUI and online lookups, heuristics, and service names. Split it into
`discovery/{tcp,arp,icmp}.rs`, `mdns.rs`, `banners.rs`,
`fingerprint/{heuristics,lookups}.rs` and `ports.rs`, as a pure move with no
behavior change.

**CODE-2: A named struct for `infer_device_profile` (S).** It returns a
5-tuple. Replace it with a struct.

**CODE-3: A shared device-kind vocabulary (M).** `device_type` is free text
matched by substring in `hostIcons.ts` (for example "tv" matches inside other
words), and service names and port meanings are duplicated between Rust
(`service_name`) and TypeScript (`portTargets.ts`). Introduce a `DeviceKind`
enum and a service table serialized to the frontend.

**CODE-4: Remaining duplicate helpers (S).** `ipToNumber` exists in
`scanStore.ts`, `HostTable.svelte` and `HostIconGrid.svelte`. Move it to a
util.

**CODE-5: Frontend tests and formatting (M).** vitest and an `npm test` CI
step exist (the window-activity and title-bar drag tests), but there's no
eslint or prettier, and the Svelte files mix 2- and 4-space indentation. Do
this in two steps:

1. Add vitest tests for the pure utils (`format.ts`, `hostSearch.ts`,
   `portTargets.ts`, `hostIcons.ts`, `scanProgress.ts`, `mac.ts`, `errors.ts`).
   The September review checked these with ad-hoc assertions; turn those into
   tests.
2. Add prettier, in its own mechanical PR.

**CODE-6: A mock-IPC dev mode and UI smoke tests (M).** Ship the Tauri IPC
mock from the verification toolbox as `?mock` in dev builds, for a fast UI
loop, README screenshots, and Playwright smoke tests in CI (scan, filter,
select, icon view).

**CODE-7: Pin GitHub Actions to commit SHAs (S).** Tags like `@v5` and `@v2`
are mutable. Pin every workflow action to a SHA, with a version comment. The
GLM review workflow already does this.

**CODE-8: Shrink the favicon (S).** `static/favicon.png` is 2481×2481
(2.5 MB, 83% of the built frontend) and is embedded in the binary. Replace it
with a 64×64 PNG.

Draft #108: a 128 x 128 copy of 13,877 bytes. The macOS program shrinks from
20.8 to 18.3 MB and the disk image from 10.1 to 7.5 MB; the Linux packages
were not built.

**CODE-9: Metadata and README (S).**

- `Cargo.toml` has `authors = ["you"]`.
- The README repeats the LLM disclosure, has no feature list or usage notes,
  and doesn't mention the optional `FINGERBANK_API_KEY`.
- `media-sources/screenshot.png` still shows the old "Ports: Quick" toolbar.

Draft #109: lists every command with its menu, the three depths and what Find
matches in a section of its own. The author field, the repeated disclosure and
the old screenshot are still open.

**CODE-10: Upgrade Tauri to 2.11 on both sides (M).** The Tauri CLI refuses to
build when the `tauri` crate and `@tauri-apps/api` differ in major.minor, so
bump them together: `cargo update -p tauri --precise 2.11.6` (or the newest 2.11 patch; `--precise` needs an exact version) (it pulls a large
set of transitive updates, including brotli and cssparser) and
`@tauri-apps/api@2.11`. Verify with a macOS `npm run tauri build`, not just CI,
which never runs the bundler. Dependabot's api-only bump (#9) was closed for
this reason.

**CODE-11: TypeScript 7 (S, blocked).** `@sveltejs/kit` 2.53 declares
`typescript ^5.3.3` as a peer, so `npm ci` fails on 7.x (Dependabot #15 was
closed). Retry once SvelteKit and svelte-check accept TypeScript 7.

## Review of 30 December 2026

### Decisions for the owner

#### 1. Looking up makers online and automatic update checks for a new install

Today: Draft #103 adds two menu check items, Look Up Makers Online and Check
for Updates Automatically. Both start on and are stored in `localStorage`;
turning them off stops maclookup.app, Fingerbank and the start-up GitHub
request. The pull request asks whether either should start off for new
installs.

Choices: Keep both on; start one or both off for a fresh install; or show a
first-run choice that explains what each sends before enabling it.

Costs: On is convenient, with makers resolved and updates offered without
setup, but a first scan sends unknown OUIs to maclookup.app and the first
launch contacts GitHub. Off protects privacy by default, loses maker names
until switched on, and leaves updates to the manual menu item; a first-run
choice adds one more screen and state to the welcome flow.

#### 2. Which licence Lantenna's own code has

Today: The repository states three things. `package.json` and
`src-tauri/Cargo.toml` say MIT. `flatpak/ch.lkmc.lantenna.metainfo.xml` says
LicenseRef-proprietary. `AGENTS.md`, `rpm/lantenna.spec` and
`licenses/linux/copyright.json` say no licence is published yet. There is no
LICENSE file, `src-tauri/tauri.conf.json` has no licence field, and the
README's License section describes only the bundled third-party notices, not
the project's own code.

Choices: Publish the code under MIT and add a LICENSE file, correct the
Flatpak metadata, the RPM spec and the Debian copyright text; publish it as
proprietary and remove the MIT statements; or keep it unpublished and remove
or qualify the MIT metadata so the package metadata no longer contradicts
itself.

Costs: MIT allows reuse and redistribution and needs a LICENSE file and
consistent package metadata. Proprietary keeps control but makes the MIT
fields false and may conflict with source-distribution expectations. Leaving
it unpublished means all rights stay reserved, but software centres and
package notices must stop claiming MIT or describing an absent licence, and
users have no clear answer about reuse.

#### 3. What belongs on the release page

Today: The v1.1.0 release has `Lantenna_1.1.0_aarch64.app.tar.gz` and
`Lantenna_1.1.0_x64.app.tar.gz`, 9,288,439 and 9,414,606 bytes (18.7 MB
together). They are the updater bundle format, there is no updater and no .sig
files. Only `Lantenna-1.1.0-linux.flatpak` has a .sha256 file; the two .dmg
files, the .deb, the .rpm and the .AppImage have no checksum, the macOS build
is only ad-hoc signed, and the README tells users to remove the quarantine
flag.

Choices: Drop the two .app.tar.gz files and add one SHA256SUMS file over every
shipped asset with a README line, or keep the bundles and add signatures, or
leave the page as it is.

Costs: Dropping 18.7 MB of unused files makes the release page clearer; a
SHA256SUMS file is about ten lines in `release.yml` and one README sentence,
but changes the release workflow. Keeping the bundles costs space and invites
confusion. Signing adds Apple secrets and build complexity, and notarization
was not set up.

#### 4. The committed `.claude/settings.json`

Today: `.claude/settings.json` is in the repository and sets
permissions.defaultMode to `bypassPermissions`, with an allow entry for a
remote tool action. Everyone who clones the repository gets that file with the
clone, so a coding tool that reads it can run actions without asking.

Choices: Remove the file from the repository, change `defaultMode` to the
tool's normal ask mode, keep the file but document why it is safe, or move the
setting to each developer's own configuration outside the repository.

Costs: Removing or loosening it means more permission prompts for developers
who use that tool, and may slow their routine commands. Keeping it lets
anybody who opens the repository run commands without prompts, which is a
supply-chain and data-loss risk on a real machine; documenting it does not
remove that risk.

#### 5. Devices switched off less than 45 seconds ago

Today: Linux trusts a neighbour entry for 15 to 45 seconds after the last word
from a device. In that time a scan cannot tell a device that has just left
from one that is there and silent, such as a sleeping phone. Draft #99 drops
entries that turn out to be old, but a device switched off seconds before a
scan can still be listed once. How long macOS keeps such an entry was not
measured (REV-1).

Choices: Accept it; wait until the entry has run out before the result is
final; or list such a device with a mark ("did not answer").

Costs: Accepting it means one wrong row until the next scan. Waiting makes
every scan with a silent device up to 45 seconds longer. A mark is honest and
costs no time, but sleeping phones get it in every scan. Asking each device
with an ARP request of its own would settle it, but needs rights that an
installed app does not have.

#### 6. Where Save Network Survey writes

Today: Draft #85 writes the printable HTML survey to Downloads (or home when
Downloads is absent), creates the folder if needed, never overwrites (it adds
-2, -3) and refuses files over 5 MB. It does not open a file dialog, to avoid
adding tauri-plugin-dialog and its crate, npm package and licence notices. The
alert names the path written.

Choices: Keep the Downloads folder with its suffix rule, or add a native Save
panel so the user picks a name and location.

Costs: Downloads needs no new dependency and always succeeds without a dialog,
but users may look in the wrong place and cannot choose a name. A Save panel
gives control, but adds a Rust crate and npm package, capability permissions,
another licence notice entry, platform testing and a failure path when the
dialog is cancelled.

#### 7. The Command symbol in the Linux menu bar

Today: The in-window Linux menu bar draws the Command symbol for Control, such
as the Mac-style symbol before W and R, because Osmium's menu hard-codes it.
The modifier is Control and the aria-keyshortcuts, README and balloons say
Control. A Linux user may not recognise the symbol.

Choices: Leave the Mac symbol for visual consistency; fix the glyph in
Osmium's menu code and update the pinned dependency; or override the menu-key
markup or CSS inside Lantenna.

Costs: Leaving it is free but confusing on Linux. Changing Osmium means
updating the pinned commit and package lock and checking other Osmium users.
An app-side override fights a library's internal markup and may break on an
Osmium update.

#### 8. Reading names from TLS certificates (FP-3)

Today: FP-3 stays open. Reading the CN or O on ports 443, 5001 and 8443 needs
a TLS and X.509 parsing crate, which would be a new dependency and new licence
notices. No such dependency is in the project now.

Choices: Leave FP-3 out, add a TLS/X.509 crate with its licence texts and
notices, or delay it until another feature needs the same crate.

Costs: Leaving it out keeps dependencies small and safe. Adding it brings a
certificate parser and TLS stack, licence notices, binary size and an attack
surface for hostile certificates from devices on the network, for one extra
name hint.

#### 9. Favorites of another network

Today: A favorite that a scan did not find stays in the list as "Not seen",
whichever network was scanned. After a scan at the office the starred devices
from home stand there too, and they go into the copied list and into the
survey of #85.

Choices: Leave it; show only favorites whose address lies in the scanned
network; or keep the others in the window but leave them out of copies and
surveys.

Costs: Leaving it is simple, and no favorite ever seems lost, but a survey of
the office names devices from home. An address alone does not always tell two
networks apart, because many homes and offices use 192.168.1.0/24. Leaving
them out of copies only makes the copy differ from the list it was made from.

### Drafts of this review

These drafts came into `main` together, through the branch
`review/all-drafts-2026-12`. The text below describes them as they were during
the review.

| # | what somebody using the app notices | best merged after |
| --- | --- | --- |
| #72 | Unknown makers are not asked about again every scan; old vendor cache entries leave by age. | - |
| #73 | Find understands "port 22" and fields such as vendor:, kind:, mac: and port:22,443. | #81 |
| #74 | Favorites, names and hidden flags follow the device's MAC address through DHCP changes; corrupt snapshots are dropped. | #78 |
| #75 | A calm caution mark and one-line reason appear for risky services in the list and General tab. | #81 |
| #76 | The packaged app's security policy no longer allows development WebSocket or localhost origins. | - |
| #77 | The update check stops after 10 s, accepts only HTTPS, reads at most 512 KiB and opens only release pages. | - |
| #78 | Scan listeners no longer leak or double on destroy, remount or a failed attach. | - |
| #79 | On a large network the devices around this computer are found, not only the few in a sample; a stale subnet falls back to the chosen interface. | - |
| #80 | A crash or power cut while saving no longer costs the stored scan, and the window does not wait for the disk at the end of a scan. | - |
| #81 | Find finds rows by the labels shown, such as MSI, Private address and Unknown. | - |
| #82 | VNC no longer gives a Mac the KVM icon; iOS, Apple and network devices get the right icon; hints match whole words; 26 of 29 Fast ports mark a trap. | - |
| #84 | External URLs are strictly validated and Wake refuses broadcast, multicast and all-zero MAC addresses. | - |
| #85 | Copy Host List keeps every port, CSV and JSON copies exist, and Save Network Survey writes a printable HTML sheet to Downloads. | - |
| #87 | Space toggles a favorite in the icon view and Escape clears Find from either host view. | - |
| #89 | Fingerprint shows first and last seen times, sighting count and port changes; Clear Host History removes them. | #74 |
| #90 | Window controls and title bar have Balloon Help and screen-reader descriptions. | - |
| #91 | Window size and position are remembered, clamped to a visible display, and the window shows after restore. | - |
| #92 | Real names come from mDNS, UPnP, NetBIOS and HTTP titles, DNS names are kept, and announcements leave on the chosen interface. | #72, #74, #75, #99, #100, #101 |
| #93 | A third view shows the local /24 as a 16 by 16 map with keyboard movement and the shared menus. | #94 |
| #94 | A first-launch welcome panel offers Scan Network, and an empty finished scan has its own wording. | - |
| #95 | An optional Sound Effects check item pings for new hosts and chirps when a scan ends. | - |
| #96 | Below 1000 px the inspector narrows to 252 px, giving the table more room and keeping ports usable at 840 px. | - |
| #97 | Device kinds follow evidence: announced models, AirPlay ports, Hikvision, Cast, ESPHome and KVM are separated, and 26 of 29 Fast ports is a trap. | #82, #92 |
| #98 | Fingerprint shows Low, Medium or High instead of a percentage, and the meter carries the word for assistive technology. | - |
| #99 | On-link discovery uses neighbour and ICMP checks in batches, port timeouts adapt, and large or slow networks are found faster. | #79 |
| #100 | Reverse DNS lookups are bounded to 16 blocking jobs at once. | - |
| #101 | Deep scans can be stopped promptly, keep the ports found so far, and report progress in ports. | #99 |
| #103 | Menu check items turn online maker lookups and automatic update checks off; README and FINGERPRINTING explain what leaves, and the User-Agent is corrected. | #72, #75, #89, #92, #95, #101 |
| #104 | Scan > Custom Scan takes private IPv4 ranges and extra ports, validates them, keeps hosts outside the range, and names the target in the header. | #74, #79, #89, #92, #95, #99, #103 |
| #105 | Wake sends the magic packet on the device's network instead of the default route and refuses an address on no connected network. | - |
| #106 | People reading the contributor docs see the real test runner, workflow versions, secrets, changelog rule and the custom-protocol build detail. | - |
| #107 | build.sh --flatpak fails with a reason where no Flatpak can be built, and the check of the notices names the file that is missing. | - |
| #108 | Smaller downloads: the favicon every package carries is 13,877 instead of 2,547,119 bytes, and the macOS disk image shrinks from 10.1 to 7.5 MB. | - |
| #109 | Help > Lantenna Help lists every command, what the three depths do and what Find matches. | - |
| #110 | FINGERPRINTING.md names the ports whose banners are read and the ports only Balanced and Thorough probe. | - |
| #111 | A deep scan that got no answer says "no answer" instead of "no open ports". | #101 |
| #112 | The General tab says how a device was found: a port that answered, a ping, or only the neighbour table. | #99, #101, #92 |

- **#83** closed in favour of #87: #87 gives the icon view the same Space
  toggle, adds Escape from both host views, and takes over the balloon
  sentence about Return and Space.
- **#86** closed in favour of #101: stopping a deep scan needs the same
  port-unit progress from first to last event, so #101 contains it and keeps
  the test; it can be reopened if #101 is not wanted.
- **#88** closed in favour of #78: #78 repairs the same listener race and also
  covers a second init while the first attaches; the cleanup of already
  attached listeners after a later failure moved to #78.
- **#102** closed in favour of #98: both solve FP-2 by replacing the
  percentage with Low, Medium or High; #98 keeps the meter, gives the word as
  its accessible value, and changes less of the panel, while the boxed word
  could look like a button.

### How the drafts fit together

A sensible order, in groups:

1. Base repairs and independent work: #72, #76, #77, #78, #74, #79, #80, #81,
   #82, #84, #87, #90, #91, #94, #96, #98, #100, #105 to #110.
2. Search, map, export and sound: #73, #75, #93, #85, #95.
3. Scanner, names and kinds: #99, #101, #111, #92, #97, #112.
4. History, privacy and custom scans: #89, #103, #104.

This order keeps the store, scanner and shared UI work below the drafts that
add to it. The pairs below say what to keep where when two drafts touch the
same lines.

- #92 with #74 (important), `sanitizeHostSnapshot` in
  `src/lib/util/deviceIdentity.ts`: it builds a stored favorite from the
  fields it knows, so the new `name_source` and `dns_name` of #92 are lost
  without a word from the compiler. Copy both, but only when the source has
  them (`...(value.name_source === undefined ? {} : { name_source:
  nullableString(value.name_source) })`); two tests of
  `deviceIdentity.test.ts` compare whole snapshots. `mockReload.test.ts` and
  `mockBoot.test.ts` fail until then.
- #92 with #75, General tab: #92 adds a row (DNS Name), and the heading "Worth
  a look" of #75 then sits on the "Hidden" checkbox. Move the hints 18 px down
  (`.lan-cautions` in `InfoGeneral.svelte`: `top: 236px`).
- #92 with #72 and #103, `scanner.rs`: in the tests of #92 the calls of
  `build_fingerprint` need
  `Arc::new(Mutex::new(PendingVendorLookups::default()))` in place of the
  empty map (#72) and `None` as one more argument (#103): in
  `probe_announcements`, `fingerprint_from_mdns` and
  `airplay_model_overrides_ports_that_look_like_a_nas`.
- #92 with #100, `resolve_hostname`: the bounded lookup of #100, and at its
  end `.and_then(|name|
  announce::sanitize_device_name(name.trim_end_matches('.')))` of #92 instead
  of the two lines of main.
- #92 with #101, `scan_single_host_with_cancel`: first the name (none after a
  stop), then `name_source` and `dns_name` from it.
- #92 with #101, `scan_host_ports` in `commands.rs`: after Stop the listener
  of #92 is dropped and nothing is evaluated (`if cancelled { drop(listener);
  host }`), otherwise Stop waits for names nobody wants any more.
- #80 with #72, `storage.rs`: `record_vendor_lookups` of #72 replaces
  `cache_vendors`. It changes the memory only, like the other cache function
  of #80, and ends with `prune_stored_data(&mut data); Ok(())`. The two tests
  of #80 call it with `Vec::new()` for the misses.
- #80 with #104, `start_scan`: the merged result of a custom scan goes into
  memory (`storage.store_scan_result(to_store)`), then the event, then
  `save_in_background`.
- #82 with #97: both know the rule "26 of the 29 ports of a Fast scan", once
  for the icon (TypeScript), once for the kind (Rust). A change has to be made
  in both.
- #78 with #86/#101 and #74, `scanStore.test.ts`: every draft adds tests at
  the end; all of them stay.
- #74 with #78, `scanStore.ts`: the handlers of #74 (`applyRecords`), indented
  once more inside the guarded block of #78.
- #89 with #74, `scanStore.ts`: `lastScanProfile` goes into the two objects
  given to `applyRecords`.
- #89 with #74: `normalizeMac` and the rule for shared MAC addresses exist
  twice after both are merged; `hostHistory.ts` should import them from
  `deviceIdentity.ts`.
- #101 replaces #86 (closed): take the lines of #101 in `commands.rs`,
  `mockBackend.ts` and `scanStore.ts`.
- #73 with #81, `hostSearch.ts`: the searched fields of #73 with the shown
  labels of #81; `vendor:` and `kind:` also search `hostVendorLabel` and
  `hostKindLabel`.
- #75 with #81, `hostModel.ts`: only the imports.
- #84 with #85, `commands.rs`: both new commands stay, and #84's
  `validate_external_url`.
- #90 with #91, `page.test.ts`: both tests stay.
- #91, #93 and #95, `README.md`: the lines of all three.
- #93 with #94, `+page.svelte`: the welcome panel lies over the list and the
  icons, not over the map: `{#if $hostModel.welcome && $ui.viewMode !==
  'map'}`.
- #94 makes `HostModel.welcome` a required field; test fixtures of later
  drafts need `welcome: false`.
- #89 with #85, `commands.ts`: the commands of both; #89 and #95,
  `+page.svelte`: both disposers.
- #103 with #92, `build_fingerprint`: both add parameters and Clippy allows
  only seven. Replace the flag and the client of #103 by one `online:
  Option<&reqwest::Client>` (`online_lookups.then(http_client)` at both
  calls). Fingerbank keeps `fingerbank_hostname(host)` of #92.
- #103 with #92, `enrich_hosts_with_announcements` and
  `enrich_host_with_announcements`: both take `online_lookups` of #103 as
  well, before `heard`; the two calls in the test of #92 get `false`.
- #103 with #72, `build_fingerprint`: the claim of #72 stays; the condition
  becomes `if let (Some(oui_value), Some(http)) = (oui.as_ref(), online)`, and
  `lookup_vendor_via_maclookup(oui_value, http)` returns the `VendorLookup` of
  #72.
- #103 with #101, `commands.rs` and `scanStore.ts`: the third argument also in
  the lines for a stopped deep scan.
- #103 with #95, Scan menu: "Look Up Makers Online" first, then "Sound
  Effects", in one group at the end; the same order in `commands.test.ts` and
  `nativeMenu.test.ts`.
- #103 with #75, `columnBalloon`: `extra` (caution column) and `online`
  (Vendor column) both stay.
- #99 with #79, `run_scan`: the list of #79 begins with the /24 around this
  computer, and #99's queue keeps that order. Where #99 builds `tcp_targets`
  for a system whose neighbour table cannot be read, leave out
  `all.sort_by_key(…)`, or the order is lost there.
- #99 with #101, `scanner.rs`: take #99's `PortScanRequest`, with `cancel:
  cancel::Token` of #101 in place of `cancel_flag`. Every probe waits in
  `tokio::select!` for the token first (both loops of `scan_open_ports`, the
  pings in `discover_hosts_via_icmp`, socket and program alike), otherwise
  Stop waits for running time limits again. #101's test
  `cancel_during_a_slow_banner_stops_promptly` then builds a
  `PortScanRequest`.
- #99 with #92, `scanner.rs`: `use tokio::net::{TcpStream, UdpSocket};` for
  every system; the import for Linux only goes.
- #99 with #92, `Cargo.toml`: one `socket2` for all systems, needed by both.
- #104 with #79, `run_scan`: the custom range leaves out all addresses of this
  computer (`local_ips`), not only the one of the selected interface, and
  `options.subnet` is the interface's own subnet in both cases.
  `build_scan_targets_for` only without a custom range.
- #104 with #99, `run_scan`: in the sweep for routed addresses
  `discovery_sweep_ports(custom_ports)` replaces `DISCOVERY_PORTS` at three
  places (the ports, the number of hosts at a time, the ports at a time). On
  the own network nothing has to be swept: whoever is found there is asked for
  all ports of the depth and the extra ones.
- #104 with #92, `announcement_address_for_scan` in `scanner.rs`: a custom
  range may lie on another of this computer's networks than the selected
  interface. Look at `options.custom_addresses` first and choose the interface
  with `select_announcement_address_for_ips`, otherwise the devices in the
  range are not heard.
- #104 with #74, `scanStore.ts`: `applyRecords(state, records,
  sortHosts([...scannedHosts, ...keptHosts]), …)`. Kept rows count as present,
  rows of favorites that were not seen are never kept, and a kept row whose
  MAC address was found in the range has moved and goes. Otherwise two rows
  with one MAC address make #74 treat it as shared, and the name is lost.
- #104 with #89, `hostHistory.ts`: only the addresses in `lastScanHostIps`
  were seen; kept rows are not recorded. A scan with extra ports counts as
  seen, but its ports are not compared with the last scan of the same depth (a
  third value in the store tells it: `lastScanExtraPorts`), or 8123 would be
  "opened" once and "no longer found" the next time.
- #104 with #103: the test literals of `ScanOptions` need `online_lookups`
  (`custom_scan.rs`) and `custom_addresses`, `custom_ports` (`models.rs`).
  With #92 the `Host` literal in `custom_scan.rs` needs `name_source` and
  `dns_name`.
- #104 with #95 and #103, Scan menu: "Custom Scan…" is a group of its own in
  front of "Look Up Makers Online" and "Sound Effects"; the same order in
  `commands.test.ts` and `nativeMenu.test.ts`. In `commandContext`
  `customScanDialogOpen` follows `modal`.
- #105 with #84, `wol.rs`: different functions, no conflict.
- #104 with #74, `scanStore.test.ts`: #104's test "shows a favorite whose
  device moved into a scanned range as not seen" describes main. With #74 the
  star moves along: `favoriteIps` is the new address and nothing is stale.
- #104 with #74 and #89: `normalizeMac` exists a third time
  (`customScanHosts.ts`); import it from `deviceIdentity.ts`.
- #105 with #85, `mockBackend.test.ts`: both tests stay.
- #109 with the drafts that add commands, `README.md`: its list describes the
  commands of main. Add: Check for Updates Automatically (#103), Save Network
  Survey and Copy Host List as CSV and as JSON (#85), Clear Host History…
  (#89), Custom Scan… (#104), Look Up Makers Online (#103), Sound Effects
  (#95) and as Map (#93). The sentence about large subnets becomes "the /24
  around this computer is scanned in full and the rest is sampled" (#79).
- #104 with #89, `recordHosts` in `hostHistory.ts`: the branch for devices
  with more than 500 open ports applies only when the ports are compared
  (`previous && comparePorts && ports.length > MAX_STORED_PORTS`). Without a
  comparison the lists and their counts stay those of the last scan of the
  same depth.
- #89 with #103 and #104, `commandContext`: `hasHostHistory` comes from
  `$hostHistory`, the last store in the list.
- #111 with #101, `scanEvents.ts` and `scanStore.ts`: `deep-scan-cancelled`
  and the new `reachable` of `deep-scan-done` both stay. A stopped deep scan
  returns before the event of #111.
- #112 with #99, `scanner.rs`: `scan_open_ports` returns the first port that
  answered in place of `reachable` (`(Vec<PortInfo>, Option<u16>,
  Option<Duration>)`), and `PortProbeOutcome::Reachable` carries the port.
  `hosts_with_names` takes pairs of address and method; on the own network the
  method is Ping when the address is in `answered`, otherwise Arp. In the port
  phase a port that answers replaces that evidence, and `on_host` is called
  for it, too. Take #99's side of every conflict and put these changes on top.
- #112 with #101, `scan_single_host_with_cancel`: `reachable:
  answered_port.is_some()` and `discovered_via:
  answered_port.map(DiscoveryEvidence::tcp)`.
- #112 with #92 and #104: `discovered_via: None` in the `Host` of the tests in
  `storage.rs` and `custom_scan.rs`.
- #112 with #74 (important), `sanitizeHostSnapshot` in `deviceIdentity.ts`:
  like `name_source`, the new `discovered_via` has to be copied, after a check
  that `method` is `tcp`, `arp` or `ping`. `mockReload.test.ts` and
  `mockBoot.test.ts` fail until then.
- #112 with #74, `refreshHostPorts` in `scanStore.ts`:
  `upsertHost(presentHostsOf(state), mergedHost)` and `applyRecords` of #74,
  with `mergedHost` of #112.
- #112 with #96, `reachableOf` in `InfoGeneral.svelte`: `if (r.stale &&
  narrow) return 'No (not in last scan)';` first, then `return
  reachableText(r.host, r.stale);`.
- #71 (older, not part of this review) with #80, `storage.rs` and
  `commands.rs`: `save_scan_result` becomes `store_scan_result(&self, result)
  -> ScanResult`. In memory it adds the stopped scan to the last one and
  returns what the window shows; then comes the event, then the one write of
  #80. `save_host` becomes `store_host` and writes nothing by itself.
- #71 with #104: the merge of a custom scan moves from `start_scan` into
  `store_scan_result`. After a complete custom scan the store keeps the hosts
  outside the range and the window gets only the range. After a stopped one
  the store keeps everything and the window gets the known hosts whose address
  is in `target_ips`. `add_stopped_scan` compares interface and subnet only
  when there is no range. In the mock backend `allPortsChecked` compares with
  `profilePorts`, which include the extra ports.
- #71 with #74 (important): a device that a stopped scan finds at a new
  address must not stay at its old one as well. Two rows with one MAC address
  mark it as shared for good, and its star and name then no longer move with
  it. End `add_stopped_scan` with
  `merge_hosts_with_previous_scan(&stopped.hosts, Some(previous), &[])` of
  #104 instead of adding all remaining hosts.
- #71 with #101, `scan_host_ports`: `if host.reachable && !cancelled {
  state.storage.store_host(&host); }`, or a stopped deep scan replaces the
  stored ports by the few it got to.
- #71 with #92: `name`, `name_source` and `dns_name` belong together. A host
  that was only half scanned, or did not answer its deep scan, keeps all three
  of the last scan (`add_stopped_scan` and `withoutAnswer` in `scanStore.ts`).
- #71 with #92, #103 and #104, test data: `name_source` and `dns_name` in
  `Host`, `online_lookups`, `custom_addresses` and `custom_ports` in
  `ScanOptions`, `target_ips` in `ScanResult`, and `all_ports_checked` in the
  `Host` of `custom_scan.rs`. With #112 every `Host` has both new fields, and
  in the port phase `host.all_ports_checked = !is_cancelled();` comes first.

### New findings

#### Finding devices

**REV-1. How long macOS lists a device that has left is not known (S).**
Where: `src-tauri/src/scanner.rs` `read_arp_table` and `run_scan`. What
happens: on main every complete entry of the neighbour table counts as a
device, so one that was switched off stays in the results. Draft #99 believes
an old entry only if it is still complete 8.5 s after a new question; that
time fits Linux, which re-checks old entries on its own. macOS may keep an
entry much longer. Seen: in the Linux test network, where the switched-off
printer is reported by main and gone with #99; not tried on a Mac. Proposal:
on a Mac scan, switch a device off, wait a minute and scan again. If it is
still listed, accept an old entry there only with an answer to a ping or a
port.

**REV-2. A second scan waits for silent devices (S).** Where:
`src-tauri/src/scanner.rs` `run_scan` (`NEIGHBOUR_RECHECK_WAIT`) in Draft #99
and `src-tauri/src/commands.rs` `scan_and_enrich`. What happens: a silent
device that a scan has found keeps its neighbour entry, so the next scan
cannot tell at once whether it is still there. #99 believes the entry only
after the kernel has checked it again, 8.5 s after the question. Seen: in the
test network the first Fast scan takes 4.0 s and a second one right after it
9.1 s (main 8.7 s both times), Balanced 6.6 s and 9.1 s (main 29.6 s); with
all drafts together 5.9 s and 10.9 s, and 8.3 s and 10.9 s. Proposal: look for
names and kinds during that wait instead of after it, which saves the 2.4 s of
the evaluation, and leave the wait out on macOS if REV-1 shows that it proves
nothing there.

**REV-3. The Ports phase can be silent for over a minute (M).** Where:
`src-tauri/src/scanner.rs` `run_scan` and `src/lib/app/headerText.ts`
`scanRow`. What happens: the second phase passes a no-op progress callback
into `scan_open_ports`, so the header only moves when a whole host finishes; a
firewalled host with thousands of ports leaves the bar at "Probing ports: X of
20 hosts". Seen: a full Deep scan on the 20-device test network had 86 s gaps
between progress events while a firewalled host finished. Proposal: forward
port progress for the active host, or count phase ports, with `headerText`
tests.

**REV-4. A full Deep scan takes minutes (M).** Where:
`src-tauri/src/scanner.rs` `run_scan` and `scan_open_ports`,
`src-tauri/src/commands.rs` `scan_host_ports`. What happens: a firewalled host
answers nothing, so each of its thousands of ports costs a full timeout (300
ms with Draft #99, 350 to 600 ms by depth on main). Seen: with #99 a Deep scan
of the 20-device network took 153 s, and with Wi-Fi delays it was stopped
after 210 s; main was stopped after 210 s without delays as well. Proposal: a
smaller port list or more ports at a time for hosts that have not answered a
single port, while slow devices keep their time; measure with and without
Wi-Fi delays.

**REV-5. Two addresses on one interface get the same label (S).** Where:
`src/lib/components/ControlStrip.svelte` `interfaceItems`,
`src/lib/app/commands.ts` describe scan.interface, `src/lib/util/scanStore.ts`
`interfaceKey`. What happens: the label is name (subnet), so two addresses on
one interface in the same subnet show identical entries in the pop-up and Scan
menu, while `interfaceKey` already distinguishes name|ip. Seen: code
inspection against the interface list shape from `scanner.rs`
`list_network_interfaces`. Proposal: include the address or a counter when
labels repeat, and add a menu and pop-up test for two addresses on one
interface.

**REV-6. A sampled scan does not say what it covers (S).** Where:
`src/lib/app/headerText.ts` idle and scanning rows. What happens: on a network
larger than 4,096 addresses the window says "4,096 sampled addresses", but not
that the /24 around this computer is covered in full and comes first (Draft
#79). Seen: the texts for a 10.0.0.0/8 interface. Proposal: "Click Scan to
search 10.0.0.0/24 and 3,842 more addresses of 10.0.0.0/8", and the same in
the README.

#### Names and kinds

**REV-7. A camera port overrides every other sign (M).** Where:
`src/lib/util/hostIcons.ts` `getHostIcon` and `hasRtspLikePort`. What happens:
554 or 8554 returns the camera icon before the KVM, router, mobile, printer,
media, Mac and NAS checks, so a NAS or Mac with a camera service gets the
camera icon even when `device_type` or the name says otherwise. Seen: code
inspection on main; a NAS advertising 554 is drawn as Camera. Proposal: rank
camera port evidence below explicit type, name and maker hints, or require a
second camera clue; test a NAS with 554 and 8554.

**REV-8. The Kind column shows an operating-system guess (S).** Where:
`src/lib/app/hostModel.ts` `kindText` and `src-tauri/src/scanner.rs`
`infer_device_profile`. What happens: `kindText` falls back from `device_type`
to `os_guess` and `model_guess`, so rows without a type show Windows-like in
Kind although it is an OS guess. Seen: fixtures and screenshots at 1200x760
and 840x560 on both platforms show Windows-like in Kind for DESKTOP and LAPTOP
hosts. Proposal: show a device type or Unknown in Kind and keep the OS guess
in the Fingerprint tab, or label it as OS in a distinct field.

**REV-9. Search matches inside unrelated words (S).** Where:
`src/lib/util/hostSearch.ts` `searchableText` and `hostMatchesQuery`. What
happens: every term is matched with text.includes(term) over one joined
string, so a kind or vendor word can match inside another token; Draft #73
narrows fields with qualifiers but keeps substring matching. Seen: code
inspection; kind matches inside unrelated words such as words containing silo
or praxis. Proposal: use word-boundary matching for name-like fields and exact
or numeric matching for ports and addresses, with tests for those words.

**REV-10. A web server that never answers holds up the end of a scan (S).**
Where: `src-tauri/src/announce.rs` `fetch_http_title` in Draft #92. What
happens: a device without a name is asked for its page title on up to two
ports, one after the other, with up to one second for each answer. A device
that accepts every connection and stays silent costs two seconds at the end of
the scan. Seen: in the test network the evaluation of 20 devices takes 2.4 s,
2.0 s of it for one such device; the next slowest needs 0.9 s. Proposal: ask
both ports at the same time, or skip the title for a device that answers on
nearly all ports of a Fast scan.

#### What is stored

**REV-11. An unreadable store starts empty and corrupt backups grow (M).**
Where: `src-tauri/src/storage.rs` `load_stored_data` and
`quarantine_corrupt_scan_file`. What happens: a read error logs a warning and
returns empty `StoredData`, so a later save can overwrite an unreadable or
locked file once permissions return; parse errors are copied or renamed to a
file with a timestamp suffix and those backups are never pruned. Seen: code
inspection; no test or cleanup bounds the number of corrupt backup files.
Proposal: log the path, preserve a read-failed file before any save, and cap
or rotate old backups; test unreadable and corrupt files.

**REV-12. What 1.1.0 stored for an address can end up at another device (S).**
Where: `src/lib/util/deviceIdentity.ts` `reconcileRecords` in Draft #74. What
happens: a star, a name or Hide that 1.1.0 stored for an address missing from
the last stored scan stays with the address, and the next complete scan gives
it to whatever device with a MAC address is found there. Seen: a unit test in
which a hidden host was offline and another device had taken its address;
after the scan the new device is hidden. Proposal: move such records to a MAC
address only at start-up, against the stored scan, and leave the others at the
address until somebody changes them.

**REV-13. A MAC address in two rows can be an old one, and is then never
trusted again (S).** Where: `src-tauri/src/scanner.rs` `read_arp_table` and
`build_fingerprint`; `sharedMacs` in `src/lib/util/deviceIdentity.ts` (#74)
and the same rule in `src/lib/util/hostHistory.ts` (#89). What happens: for up
to 45 seconds the system trusts its old neighbour entry. When a NAS and a
silent phone swap addresses in that time, the phone is listed with the MAC
address and the maker of the NAS, on main and with #99. Two rows with one MAC
address, from that or from a repeater, then mark it as shared for good, and
names, stars and history go by address again. Seen: a scan right after the
swap in the test network, and unit tests. Proposal: when one of two rows with
the same MAC address answered and the other is known only from an old entry,
leave the second without one; and forget the mark after a few complete scans
in which the MAC address had one row.

**REV-14. The host history can start again or stand still (S).** Where:
`src/lib/util/hostHistory.ts` in Draft #89. What happens: a device that is
seen without its MAC address once is "first seen" that day under its address,
although the record of its MAC address holds the older date and the same
address. A remembered scan dated in the future, after a wrong system clock,
stops all recording until that date. When `localStorage` is full, the history
stands still with one warning in the console. Seen: unit tests for the first
two; the third by reading. Proposal: look for a record whose last address
matches, ignore a remembered time in the future, and say in the Fingerprint
tab when nothing can be stored.

#### The window

**REV-15. Larger text is not supported (M).** Where:
`src/routes/+page.svelte`, `src/lib/app/layout.ts` fixed pixel geometry and
`src-tauri/capabilities/default.json`. What happens: system font scaling and
webview zoom do not enlarge the interface, which uses fixed bitmap pixels and
fixed sizes; users who need larger text cannot enlarge it. Seen: the mock page
at 1200x760 and 840x560 with both platform looks; reduced motion is respected,
but font size and text scaling are not. Proposal: add View > Make Text Bigger
and Smaller using webview.setZoom in integer steps and scale the minimum
window size, or design an OS text-size mode; grant only the needed capability
and test at 1x and 2x.

**REV-16. The no-interface alert names a control that is not there (S).**
Where: `src/lib/app/feedback.ts` `onScanEvent` no-interface and
`src/lib/components/ControlStrip.svelte` `interfaceItems`. What happens: when
there are no IPv4 interfaces the alert says to choose one from the Interface
pop-up, but the pop-up only shows a disabled No interfaces found item; Scan is
also dimmed, so the path is rare but the advice is wrong. Seen: code
inspection of `feedback.ts` and `ControlStrip.svelte`. Proposal: branch on
interfaces.length and tell the user to connect to Wi-Fi or plug in a cable
when none exist; keep the current sentence when interfaces exist but cannot
scan.

**REV-17. Vendor names are cut while Name has room (S).** Where:
`src/lib/components/HostList.svelte` COLUMNS widths. What happens: Name grows
from 200 px while Vendor is fixed at 112 px, so long vendors end in ellipses
at the default 1200x760 size while the Name column has spare space. Seen:
screenshots at 1200x760 and 840x560 on mac and linux mock pages show ASRock
Incorporati..., Proxmox Server So... and LCFC(HeFei) Elect.... Proposal: give
Vendor a wider default or flexible share, or let Name and Vendor take unused
width, and check that the 840 px layout stays readable.

**REV-18. Icon labels drop .local and truncate unevenly (S).** Where:
`src/lib/app/hostNames.ts` `iconName` and
`src/lib/components/HostIconView.svelte` `wrapLabel`. What happens: the list
keeps .local but `iconName` removes a trailing .local, so the same host has
two names; `wrapLabel` wraps one long name onto two lines while the next is
cut with an ellipsis depending on its break points. Seen: screenshots at
1200x760 and 840x560 on both platforms show homeassistant and Mac-Studio
without .local and inconsistent truncation. Proposal: choose one display rule
for both views and test label lengths so truncation is consistent, or use an
explicit ellipsis rule for both lines.

**REV-19. Changes after a scan have no plain summary (M).** Where:
`src/lib/app/headerText.ts` `idleRow` and `src/lib/util/scanStore.ts`
scan-complete handling. What happens: the header shows N hosts and M new and
stale favorites say Not seen, but ordinary hosts that disappeared and port
changes are not summed up in words after a scan; the comparison baseline lives
only in memory during a rescan, though the stored scan is available at next
launch. Seen: code inspection and the mock page: only counts and Not seen at
favorites appear, with no summary sentence. Proposal: compare the completed
scan with the baseline and show a short sentence or report section for new,
missing and changed ports; use the stored scan when it matches the same
target.

**REV-20. The Fingerprint tab speaks the scanner's language (S).** Where:
`src/lib/components/InfoFingerprint.svelte` and the source and note texts in
`src-tauri/src/scanner.rs` `build_fingerprint`. What happens: "Sources and
notes" lists the internal names of the sources, such as arp-table, oui-cache,
mdns and banner-grab, and notes such as "mDNS service: _ipp._tcp". Somebody
who wants to know why a device counts as a printer has to guess. Seen: the tab
for a printer in both window looks. Proposal: name the sources in words when
they are shown ("hardware address, list of makers, its own announcement, its
web server") and keep the short names in the data.

#### Platforms and packages

**REV-21. Linux download advice ignores file size (S).** Where: `README.md`
Install a release, Linux paragraphs. What happens: the README offers .deb and
.AppImage as equal choices without saying the AppImage is much larger. Seen:
v1.1.0 assets are .deb 9,075,942 bytes and .AppImage 88,828,408 bytes.
Proposal: say the .deb is much smaller and needs system packages, while the
AppImage carries the web view and widget libraries; keep both instructions.

**REV-22. `scripts/release.sh` does not check the changelog (S).** Where:
`scripts/release.sh` exports, the release engine and `CHANGELOG.md`. What
happens: releasing tags a version without requiring a heading for that
version, so a release can ship with no entry for it; the engine already runs a
`RELEASE_PRE_TAG` command with `RELEASE_NEW_VERSION` set. Seen: the script has
no pre-tag hook; v1.1.0 shows the changelog entry as a separate commit before
the bump. Proposal: add a pre-tag hook that fails unless `CHANGELOG.md` has a
heading for the new version, tested in a throwaway clone.

**REV-23. The AppStream release date changes on rebuild (S).** Where:
`scripts/build-flatpak.sh` metainfo replacement and
`flatpak/ch.lkmc.lantenna.metainfo.xml` release entry. What happens: @DATE@ is
filled with date -u +%F at build time, so rebuilding an old version later
moves its release date in software centres. Seen: code inspection; the
metainfo has one placeholder date. Proposal: write the release date with the
version or take the tag's committer date, and leave rebuilds unchanged.

#### Privacy and safety

**REV-24. The URL opener accepts schemes the UI never builds (S).** Where:
`src-tauri/src/commands.rs` `open_external_url` and `validate_external_url` in
Draft #84. What happens: main accepts eight schemes including ftp, telnet and
rtsp and any host; the UI only interpolates a validated IPv4 address into web,
file, login and screen sharing links. Draft #84 validates the URL text and
host but keeps all eight schemes. Seen: code inspection of the `commands.rs`
scheme list; device data does not currently reach the command. Proposal:
restrict the command to the schemes the UI builds, or document why the extra
schemes must stay; test rejected schemes.

**REV-25. `.claude/settings.json` disables permission prompts for every clone
(S).** Where: `.claude/settings.json` permissions.defaultMode and allow list.
What happens: the committed file sets `defaultMode` to `bypassPermissions` and
allows a remote tool action, so anyone opening the repository with that tool
gets commands without prompts. Seen: file inspection in the repository root;
it is not ignored by .gitignore. Proposal: remove the file or set a normal ask
mode, and keep personal permissions outside the repository.

**REV-26. README still does not list all traffic a scan sends (M).** Where:
`README.md` Install a release paragraph and Online section,
`src-tauri/src/scanner.rs` `DISCOVERY_PORTS`, `HTTP_BANNER_PORTS`,
`sweep_mdns_services` and `resolve_hostname`. What happens: the README says a
few TCP ports, the neighbour table and ping, but not the five discovery ports
(22, 80, 443, 445, 62078), the 29, 71 and Deep port lists, the 23-question
mDNS query, reverse DNS for each host, or that subnets over 4,096 are sampled;
Draft #103 adds what leaves the computer for online lookups, the update check
and name-server questions, leaving the scan traffic itself incomplete. Seen:
code inspection of `scanner.rs` constants and README text. Proposal: add a
short What a scan sends section listing ports, mDNS, neighbour table, ping,
DNS and online requests, with counts per depth.

#### Documents

**REV-27. `CHANGELOG.md` is behind and has no Unreleased rule (S).** Where:
`CHANGELOG.md`, `package-lock.json` and `AGENTS.md`. What happens: the 1.1.0
entry says Tauri CLI 2.11 while `package-lock.json` at the tag has
@tauri-apps/cli 2.12.3; the entry omits the in-app update check and About box;
there is no Unreleased section and no rule for when to write an entry, while
main already has SvelteKit 3 and TypeScript 6 changes. Seen: comparison of
`CHANGELOG.md` with `package-lock.json` and history. Proposal: add an
Unreleased section and a line in `AGENTS.md` to add an entry in the change's
pull request, and correct the 1.1.0 entry.

**REV-28. Comment headers cite a plan nobody can read (M).** Where: about
sixty files under `src/` and `scripts/check-built-html.mjs` begin with Owner:
unit and a spec number; some bodies cite spec 5.4, unit D or scaffold notes.
What happens: the plan is not in the repository, so a reader cannot look up
unit E or spec 4.1 and the headers add noise to the code. Seen: repository
search finds 119 matching lines across source and test files; one is
`scripts/check-built-html.mjs`. Proposal: one mechanical change drops the
Owner and spec headers and keeps sentences that explain intent, scheduled
after other drafts to avoid conflict.

**REV-29. Smaller text drift in updater comment, `CLAUDE.md` and generator
examples (S).** Where: `src-tauri/src/updates.rs` module comment, `CLAUDE.md`,
`scripts/deb-copyright.py`, `scripts/appimage-notices.py` and
`scripts/rust-notices.py`. What happens: `updates.rs` tells readers to
register `updates::check_for_update` and add `updateChecker.ts` and
`UpdateNotice.svelte`, while the command is `check_self_update` and the files
are `updateChecker.ts` and `app/updates.ts`; `CLAUDE.md` describes a pull
request routine that overlaps and partly disagrees with `AGENTS.md`; the three
generators refer to example files not in this repository
(`deb-copyright.example.json`, `appimage-overrides.example.json`,
`fetch-spdx-texts.py`). Seen: comparison of comments with source and
repository files. Proposal: update the updater comment, align or remove the
`CLAUDE.md` routine, and ship the example files or point to real overrides.

#### Tests and build

**REV-30. CI builds everything for documentation-only changes (M).** Where:
`.github/workflows/ci.yml` on push and `pull_request`. What happens: a pull
request that changes one Markdown file still builds the frontend in every job
and Rust on three runners across four jobs, with no paths-ignore or docs-only
job. Seen: workflow triggers have no path filter; CI has frontend, Rust matrix
of two, bundle matrix of two and Flatpak jobs. Proposal: add paths-ignore for
docs or one docs-only job, keeping required checks stable.

**REV-31. Nothing lints the shell scripts (S).** Where:
`.github/workflows/ci.yml` and `scripts/*.sh`. What happens: shellcheck -x
`scripts/*.sh` runs in about a second and is clean today apart from two
informational messages, but no CI step invokes it, so packaging script changes
can introduce shell errors unnoticed. Seen: shellcheck over `scripts/*.sh`; no
shellcheck step in workflows. Proposal: add a shellcheck step to CI and
address the two informational messages if wanted.

**REV-32. Mock fixtures lack the new name and kind evidence (S).** Where:
`src/lib/dev/fixtures.ts` and `src/lib/dev/mockBackend.ts`. What happens: the
fixture hosts do not include an every-port trap, a HomeKit or Cast speaker
with a TXT model, an Apple TV or HomePod with an announced model, or a printer
with a TXT model, so icon and kind changes from #82, #92 and #97 can pass
tests while mock screenshots never show those cases. Seen: fixture list has a
Chromecast and an Apple TV but no trap, model TXT or announced-model fields.
Proposal: add those fixtures and a fixture icon and kind test, keeping the 26
of 29 trap boundary in both layers.

### Ideas

**IDEA-1.** Try DHCP hostname, LLDP or SNMP `sysName` and SMB negotiate names
as further name sources, with the same precedence tests as #92.

**IDEA-2.** When SSDP has no `friendlyName`, use the UPnP `modelName` as a
last-resort name if it reads well on screen and still passes the sanitizer.

**IDEA-3.** Cap stored cache files by total bytes as well as entry count, and
test with a real 4,096-entry vendor cache; compact JSON is already in #80.

**IDEA-4.** Move host history from `localStorage` into the JSON store beside
`latest_scan` so backups, clearing and migration share one place; #89 keeps it
in `localStorage`.

**IDEA-5.** Show caution marks in the icon and map views and decide which
services beyond the current eight deserve hints, keeping the wording calm.

**IDEA-6.** Measure the printable survey and JSON export on the 1,500-host
mock scenario; cap or paginate if browser print or download is slow.

**IDEA-7.** Add a short Find hint or placeholder for qualifiers where width
allows; space is tight at 840 px, so the balloon may stay the only hint.

### Measured

The numbers below come from one invented home network in a container: 20
devices, each in a network namespace of its own behind one bridge, with
nftables for devices that stay silent, delays and losses for a wireless link,
a slow name server, a VPN with the default route, crowds of 100 extra devices
and networks up to /16. It can be rebuilt from the Verification toolbox above.
Fast, Balanced and Thorough mean the settings the window sends: the quick
ports without pings at 350 ms, the standard ports with pings at 450 ms, the
deep ports with pings at 600 ms. "Quick" and "Standard" in quotes are the
scanner's own defaults, which no depth of the window uses. The time is the
whole scan with fingerprints and names.

Main snapshot: npm test ran 43 files and 593 tests under happy-dom; npm run
check reported 0 errors and 49 Svelte deprecation warnings; npm run build took
5.9 s, wrote 3,025,071 bytes into `build/` and a notices file with 7 npm
components. `static/favicon.png` is 2,547,119 bytes, about 84% of the built
page; the Rust notice checks found 204 crates for each macOS target and 216
for Linux, about 1.8 MB of text each; 15 vendored licence texts matched their
SHA-256 table. The v1.1.0 files are .deb 9,075,942 bytes, .AppImage 88,828,408
bytes and the two .app.tar.gz files 9,288,439 and 9,414,606 bytes.

Target selection (#79): with Fast on a /16, main missed 18 of the 20 devices
(127 s) and #79 missed 4 (115 s), the four that only a ping or the neighbour
table finds, which Fast does not use. Balanced found all 20 on a /24 (29.7 s,
main 29.3 s) and on a /22 (103.5 s, main 102.2 s), and did not finish a /16
within 210 s with or without the change. A test over 540 combinations of
prefix length, position and cap found no target missing, doubled or outside
the network; 4,096 targets of a /8 are chosen in under a millisecond. The /24
around this computer now comes first, so its devices appear at once.

Discovery and timeouts (#99, as an ordinary user): Fast 4.0 to 4.2 s (main 8.8
s), with Wi-Fi delays and 3% loss 5.6 s (main 9.3 s); Balanced 6.6 and 6.9 s
(main 29.3 s), with Wi-Fi delays 9.2 s (main 30.3 s); without an ICMP socket,
as on Ubuntu, 4.4 s and 9.3 s. With the scanner's own defaults, three runs
each: "Quick" with 120 devices on a /24 7.8 to 7.9 s, with Wi-Fi delays 8.1 to
8.5 s; a /20 with 120 devices spread over it 27.3 to 27.4 s, without an ICMP
socket 36.4 to 37.8 s, while main was stopped after 210 s; a /22 12.2 s; full
"Deep" 153.3 to 153.9 s, stopped after 210 s with Wi-Fi delays. Every other
run found every device with no wrong report, and the first one after 1.5 s
(2.4 s without an ICMP socket). A printer that was switched off a minute
before the second scan was present, missing and present again in three scans;
the second and third took about 9 s, because an old entry is checked once more
after 8.5 s.

Reverse DNS (#100): with 120 hosts and a 90 ms name-server delay, main
resolved 44 names, a four-slot semaphore 26 and the sixteen-slot version 44; a
two-slot unit test with 80 ms jobs showed two started at once and a waiter
timing out at 10 ms never started.

Names (#92): 16 of 20 devices get a name (main 10 or 11), and the same 16 with
a VPN on the default route. The listener that runs beside the scan makes Fast
10.5 to 10.7 s and Balanced 31.4 to 32.4 s long, against 8.8 s and 29.3 s on
main; asking after the scan took 11.9 to 12.1 s and 32.7 to 33.1 s. With Wi-Fi
delays 11.1 s and 31.9 s. No device was missed or reported wrongly.

Custom scan (#104): range 10.77.0.10-22 with extra port 8123 found all 13
in-range devices with their depth ports, 0 wrong reports, and did not look for
the 7 outside; the whole /24 with extra ports 8000-9023 (1,024 ports) took
54.7 s, 38 s of it for the ports, with 0 missed and 0 wrong.

Privacy choices (#103): in the 20-device network with a fake Fingerbank key, a
scan with online lookups sent 51 requests and one without them none, with 17
makers from the built-in list; a deep scan of one host sent 3 and none.

Wake on LAN (#105): with a VPN on the default route main reported success
while no device received a packet; with the change the NAS received both
datagrams, the one to the broadcast address of its network and the limited
broadcast. An address on no connected network is refused.

Window and report checks: at 840x560 the inspector narrowed from 300 to 252 px
and the list grew from 526 to 574 px, with the ports scroller at 189 by 189 px
and a long banner caption wrapping at 104 px (list 195 px) instead of 78 px
(list 221 px); at 1200x760 the pane stayed 300 px and the list 886 px. The
welcome panel is 372 by 112 px with a 116 px button (86 px of text and 15 px
each side). A Network Survey of 26 hosts was 7,271 bytes. A loopback
slow-banner test cancelled after 50 ms returned in under 500 ms, compared with
the 1,000 ms banner timeout without cancellation.

Browser render timings in the production mock build on main, measured through
CDP in Chromium (not WebKit): 26 hosts ready in 272 ms with a 2 ms filter
task; 1,500 hosts list ready in 253 ms with 41 rows windowed, a 10 ms filter
task and a 13 ms sort task; 1,500 icons ready in 295 ms with a 13 ms filter
task.

Everything together: all drafts were merged into one local tree. `npm run
check` has no errors, 807 frontend and 170 Rust tests pass, and so do Clippy
and the lints for Linux and Windows. In the test network Fast takes 5.8 to 6.0
s (main 8.8 s) and Balanced 8.3 to 8.4 s (main 29.3 s); with Wi-Fi delays 6.7
s and 10.8 s (main 9.3 s and 30.3 s), with a VPN on the default route 5.9 s
and 8.3 s, without an ICMP socket 6.0 s and 11.5 s. A second scan right after
the first takes 10.9 s in both depths (main 8.7 s and 29.6 s), because a
silent device is checked once more. The first device appears after 1.4 to 1.5
s, or 2.4 s with Balanced without an ICMP socket. The evaluation at the end
takes 2.4 s, 2.0 s of it for the one device that accepts every connection and
never answers. No device was missed or reported wrongly. A "Quick" scan of a
/20 with 120 devices takes 33.5 s, 42.9 s without an ICMP socket; a custom
range found all 13 devices in it; the wake-up packet reached the NAS with a
VPN. Find needs 2 to 38 ms, also with 1,503 hosts. The older draft #71 was
tried on top of all this: with the hints above, 811 frontend and 182 Rust
tests pass.

Not measured: WebKit rendering, a real macOS or Linux desktop window, real
screen reader or text-scaling behaviour, a live DNS resolver, live maclookup
or GitHub replies, a real Flatpak, the real Tauri save path or print dialog,
power loss or full disk, and how long macOS keeps a departed device's
neighbour entry.