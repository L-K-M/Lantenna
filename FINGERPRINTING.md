Several online databases allow programs to query device manufacturer via MAC address OUI, with some extending to product models and other details using LAN fingerprints like DHCP options.[1][2][3]

## OUI Lookup Services
These focus on manufacturer/vendor from the MAC address's first 3 bytes (OUI), registered with IEEE.[4][5]
- **maclookup.app**: Free REST API for vendor, address, and block info; accepts full MAC or OUI.[3]
- **macaddress.io**: API retrieves vendor, location, VM detection.[6]
- **IEEE OUI**: Downloadable text/CSV for local use; no hosted query API but basis for others.[5]

## Advanced Device Fingerprinting
**Fingerbank** (fingerbank.org) provides the most comprehensive API for LAN devices.[2][7]
- Queries with MAC, DHCP fingerprints (options order), User-Agent, etc., to identify manufacturer, model (e.g., "Samsung Galaxy S8"), OS, and confidence score.[8][2]
- REST API (v2) requires free API key via GitHub signup; supports interrogation endpoint for profiling.[9][2]
- Example: Submit device signals to get structured JSON with device name, manufacturer, version.[8]

## Integration Tips
Download IEEE OUI for offline/local lookup in scripts (e.g., Python dict from oui.txt).[10][11]
For full product info, combine with LAN protocols like LLDP/mDNS or nmap for fingerprints before API query.[12][13]
APIs are lightweight; rate limits apply (e.g., maclookup free tier).[3]

## Practical improvements implemented in Lantenna

Based on the references above and additional port-signature research, fingerprinting was improved with local-first signals:

### Phase 1: Port Signatures and Heuristics (Implemented)

- Expanded scan profiles with high-signal identification ports:
  - Apple mobile sync: `62078`
  - MikroTik RouterOS / Winbox + API: `8291`, `8728`, `8729`
  - Plex Media Server: `32400`
  - DVR/NVR families (Dahua/Amcrest-style): `37777`, `37778`
  - Camera/streaming and NAS admin signals: `554`, `5001`

  Every depth probes `62078`, `554`, `5001` and `32400`. Balanced and Thorough
  scans also probe the MikroTik and DVR ports, so a Fast scan cannot
  recognise a MikroTik router by its ports.

- Added richer heuristic inference combining:
  - open-port signatures
  - reverse-DNS/hostname text hints
  - vendor/manufacturer hints from OUI/fingerprint sources
- Added stronger device-class/model guesses for:
  - cameras and NVRs
  - routers/network appliances (including MikroTik)
  - NAS/storage (including Synology-style profiles)
  - Apple mobile/Apple ecosystem hosts
  - media servers (Plex)
  - virtualization hosts/VMs
  - database/container-oriented server profiles

### Phase 2: Enhanced Fingerprinting (Implemented)

#### Service Banner Grabbing
`read_banner()` in `scanner.rs` reads the banner on the probe's own connection, so an open port costs one connection:
- **SSH (port 22)**: Parses `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3` style banners to detect:
  - SSH software and version
  - Operating system (Ubuntu, Debian, CentOS, FreeBSD, OpenBSD)
- **HTTP (ports 80, 631, 3000, 5000, 8000, 8008, 8080, 8081, 8123, 8888, 9000)**: Sends HEAD request, parses `Server:` header for:
  - Web server software (nginx, Apache, IIS, etc.)
  - Operating system hints
- **FTP and SMTP (ports 21, 25, 587)**: Reads the greeting line the server sends first. TLS ports such as 443 and 8443 are not read: a plain request there only waits out the timeout.

Banners are stored in `PortInfo.banner` field and used for OS fingerprinting.

#### mDNS/Bonjour Service Discovery
During a scan a background listener starts before the port phase and sends a
DNS-SD multicast query (transaction id 0, PTR questions, RFC 6762 section 18.1)
to `224.0.0.251:5353` immediately and again at 1 and 3 seconds if still
listening. It binds to the interface address whose
subnet holds the scanned hosts with `IP_MULTICAST_IF` (falling back to the
system default for routed networks), and groups each reply by the address that
sent it. It listens until the port phase ends (at least 1.3 s, the time an SSDP answer may take) and remembers at most 1,024 senders. Without a matching
interface the sweep sends the query twice after the scan instead. The parser skips
the repeated question section, reads PTR, SRV, TXT and A records from the
answer and additional sections, and bounds record counts, names and TXT
values. Services discovered include:
- `_airplay._tcp` / `_raop._tcp` - AirPlay devices (Apple TV, speakers)
- `_googlecast._tcp` - Google Cast devices (Chromecast, speakers)
- `_hap._tcp` / `_homekit._tcp` - Apple HomeKit devices
- `_ipp._tcp` / `_printer._tcp` / `_pdl-datastream._tcp` - Network printers
- `_spotify-connect._tcp` - Spotify Connect speakers
- `_smb._tcp` / `_afpovertcp._tcp` - File servers
- `_companion-link._tcp` - Apple Mac/iOS devices
- `_daap._tcp` / `_dacp._tcp` - Apple media sharing

PTR instance names become device name candidates (the `fn` TXT value for
Google Cast), TXT `model=` on `_device-info._tcp` and `_airplay._tcp` is mapped
from Apple model identifiers to friendly names, and `ty=`/`md=` supply model
names for printers and Cast devices. Services are stored in
`DeviceFingerprint.discovered_services` and used to infer device type.

#### SSDP/UPnP Discovery
M-SEARCH requests to `239.255.255.250:1900` at 0 and 1 s during the scan
(two over about 1.3 s when the sweep runs after the scan) from the same selected
interface address. Responses are
grouped by source address and the `LOCATION` is fetched only when it is plain
HTTP on the responder's own IPv4 address (no redirects, 64 KiB and 900 ms
limits). The XML gives
`friendlyName`, `manufacturer` and `modelName`, which supply a name, model and
kind hint for routers, speakers, NAS boxes and TVs.

#### NetBIOS and HTTP titles
- For hosts with SMB/RPC ports and no better announced name, a NetBIOS node
  status query (UDP 137, two attempts over 600 ms) yields the Windows/Samba
  workstation name.
- Hosts still without a name and with a plain HTTP port open get one bounded
  GET (32 KiB, 1 s); its `<title>` is used if it is not a generic placeholder.

#### Detected name precedence
Names that devices announce beat names returned by DNS. The first available
source wins and `Host.name_source` records which one (the Fingerprint notes
show it). When an announced name wins, the reverse DNS name is kept in
`Host.dns_name` and shown as DNS Name in the General tab. A name the user typed
in the Name field always wins over all of them:

1. mDNS instance name or Google Cast `fn` (`mdns`)
2. UPnP `friendlyName` (`upnp`)
3. NetBIOS workstation name (`netbios`)
4. Reverse DNS hostname (`reverse-dns`)
5. HTTP page title (`http-title`)

All names, model names, titles and UPnP fields pass through one sanitizer:
control, zero-width and bidirectional override characters and angle brackets
are removed, whitespace is collapsed and the text is capped at 80 characters.

#### TLS certificate peek
Not implemented. It would need a TLS and X.509 parsing crate, which is a
dependency and licence decision rather than something added by default.

#### Enhanced Fingerbank Integration
Fingerbank requests send `key`, `mac` and (when known) `hostname`. The
`FingerbankQueryParams` struct has fields for `dhcp_fingerprint`, `dhcp_vendor`,
`user_agents` and `fqdn` for future work, but no code fills them yet.

#### Freshness and privacy

- Fingerprints are rebuilt from the latest scan every time, so device type,
  OS guess and notes follow the current open ports. Only network lookups are
  cached: OUI vendors per OUI, and Fingerbank answers per MAC for 90 days (7
  days for "no match" answers, so newly catalogued devices are picked up).
- Scan > Look Up Makers Online (on by default) controls both online
  services. When it is off, no request goes to maclookup.app or Fingerbank
  from a normal or a deep scan; the built-in OUI list and cached answers are
  still used.
- Vendor lookups on maclookup.app send only the OUI (first half of the
  hardware address: the first three octets), never the full MAC. Addresses
  already in the built-in list or cache are not requested.
- Fingerbank is only queried when `FINGERBANK_API_KEY` is set; it receives
  the full MAC address and the device hostname when one is known. The
  Look Up Makers Online setting adds no key and stores none.
- Locally administered MACs (bit `0x02` of the first octet: randomized
  "private" Wi-Fi addresses, VMs, containers) are never sent to maclookup.app
  or Fingerbank, even when online lookups are on. The UI shows their vendor
  as "Private address".

---

## Implementation Status Summary

| Feature | Status | Impact |
|---------|--------|--------|
| Port signature scanning | ✅ Phase 1 | High |
| OUI vendor lookup | ✅ Phase 1 | High |
| Heuristic device inference | ✅ Phase 1 | High |
| Fingerbank API (basic) | ✅ Phase 1 | High |
| Service banner grabbing | ✅ Phase 2 | High |
| mDNS service discovery and names | ✅ Implemented | High |
| SSDP/UPnP discovery and description fetch | ✅ Implemented | Medium |
| NetBIOS and HTTP-title names | ✅ Implemented | Medium |
| TLS certificate name peek | ❌ Not implemented (needs a crate) | Low |
| Fingerbank DHCP/UA/FQDN parameters | ❌ Not filled (MAC and hostname only) | Low |
| DHCP fingerprint capture | ❌ Not implemented | High |
| LLDP capture | ❌ Not implemented | High |
| SNMP probing | ❌ Not implemented | Medium |
| Nmap-style OS detection | ❌ Not implemented | High |

---

## Additional Fingerprinting Techniques (Not Yet Implemented)

### LLDP (Link Layer Discovery Protocol) - IEEE 802.1AB

LLDP provides authoritative device information via multicast frames:
- System name and description
- Port name and description
- VLAN name and IP management address
- System capabilities (switch, router, station, etc.)
- MAC/PHY information
- Power over Ethernet status

**Technical details:**
- Multicast address: `01:80:C2:00:00:0E`
- EtherType: `0x88CC`
- Frame contains TLV (Type-Length-Value) structures
- Cross-platform capture via pcap or raw sockets

### DHCP Fingerprinting

Capture DHCP packets to extract:
- DHCP option ordering (unique per OS)
- Vendor class identifier
- Client architecture hints

**Implementation:** Requires packet capture integration (pcap/socket)

### SNMP Device Identification

Network infrastructure often exposes SNMP:
- `1.3.6.1.2.1.1.1.0` - System description (sysDescr)
- `1.3.6.1.2.1.1.5.0` - System name (sysName)
- `1.3.6.1.2.1.1.2.0` - System OID (identifies vendor/model)

### Nmap-Style TCP/IP Fingerprinting

Advanced OS detection via protocol behavior:
- **ISN analysis**: Initial Sequence Number patterns reveal OS
- **TCP options ordering**: Different per OS (MSS, WScale, SACK, Timestamp)
- **Window size patterns**: 64=Linux, 128=Windows, varied for embedded
- **IP TTL initial values**: 64=Unix/Linux, 128=Windows, 255=Cisco/network
- **IP ID sequence**: Random (modern), incremental (Windows), zero (embedded)

*Note: Requires raw socket access and elevated privileges*

### NetBIOS/SMB Enumeration

For Windows host identification:
- NetBIOS name query on port 137/UDP
- SMB negotiate response for Windows version
- Workgroup/domain membership discovery

---

## Code Locations

| Component | File | Description |
|-----------|------|-------------|
| Port profiles | `scanner.rs` | `ports_for_profile()` function |
| Heuristic inference | `scanner.rs` | `infer_device_profile()` function |
| Banner grabbing | `scanner.rs` | `read_banner()`, `read_until()`, `parse_ssh_banner()`, `parse_http_server_banner()` |
| mDNS parsing and name precedence | `announce.rs` | `parse_mdns_response()`, `mdns_display_name()`, `mdns_model()`, `sanitize_device_name()` |
| NetBIOS, UPnP and HTTP title | `announce.rs` | `query_netbios_name()`, `fetch_upnp_description()`, `fetch_http_title()` |
| mDNS sweep | `scanner.rs` | `sweep_mdns_services()`, `build_mdns_query()` |
| Fingerbank query | `scanner.rs` | `lookup_fingerbank_with_params()`, `FingerbankQueryParams` |
| Fingerprint building | `scanner.rs` | `build_fingerprint()` function |
| Data models | `models.rs` | `PortInfo`, `DeviceFingerprint` structs |

---

Sources
[1] MAC Address Lookup | MAC/OUI/IAB/IEEE Vendor Search https://dnschecker.org/mac-lookup.php
[2] API documentation - Fingerbank https://api.fingerbank.org/api_doc/2.html
[3] Api V2 Documentation - MAC Address Lookup https://maclookup.app/api-v2/documentation
[4] standards‑oui.ieee.org https://standards-oui.ieee.org
[5] Registration Authority - IEEE Standards Association https://standards.ieee.org/products-programs/regauth/
[6] MAC address, OUI, IAB vendor API - MAC Address Vendor Lookup https://macaddress.io/api
[7] Fingerbank | Device Fingerprints https://www.fingerbank.org
[8] GET /api/v2/combinations/interrogate - Fingerbank https://api.fingerbank.org/api_doc/2/combinations/interrogate.html
[9] Fingerbank API - Free API Documentation | FindAPIs https://findapis.com/de/api/fingerbank
[10] Python script to get device vendor name from MAC Address https://www.tutorialspoint.com/python-script-to-get-device-vendor-name-from-mac-address
[11] Bash script for OUI lookups using IEEE OUI data file - Reddit https://www.reddit.com/r/networking/comments/rwpniq/bash_script_for_oui_lookups_using_ieee_oui_data/
[12] LanIdentifier Class (Windows.Networking.Connectivity) https://learn.microsoft.com/fr-fr/uwp/api/windows.networking.connectivity.lanidentifier?view=winrt-28000
[13] FingerBank: Device Fingerprinting & Identification Database https://datadome.co/anti-detect-tools/fingerbank/
[14] MAC Address Vendor Lookup: MAC/OUI/IAB/IEEE Vendor ... https://macaddress.io
[15] OUI Lookup Tool - Wireshark https://www.wireshark.org/tools/oui-lookup.html
[16] MAC Address Lookup - MAC/OUI Vendor Search https://macaddresslookup.io
[17] MAC Manufacturer Search - ipchecktool.com https://www.ipchecktool.com/tool/macfinder
[18] Get the device data for the given device id (Uuid) - Cisco DevNet https://developer.cisco.com/docs/dna-center/2-3-7-6/get-the-device-data-for-the-given-device-id-uuid/
[19] How to get device details from a mac address - Stack Overflow https://stackoverflow.com/questions/56730561/how-get-device-details-from-a-mac-address
[20] MAC Address Lookup: MAC Address Vendor Lookup https://maclookup.app
[21] Read Network Device Information with REST API and Store ... https://blog.ipspace.net/2019/06/read-network-device-information-with/
[22] MAC Address Lookup - Find Vendor - ScaniteX https://scanitex.com/en/tools/mac-lookup
[23] GET /api/v1/combinations/interogate - Fingerbank https://api.fingerbank.org/api_doc/1/combinations/interogate.html
[24] Implement API calls on fingerbank.org - GitHub https://github.com/siddharoodh/fingerbank-api
[25] MAC address vendor lookup API https://publicapis.io/mac-address-vendor-lookup-api
[26] Device Knowledge Base https://www.devicekb.com
[27] How to Use https://www.fingerbank.org/usage/
[28] Get Model Identifier of Device in Network https://stackoverflow.com/questions/75698677/get-model-identifier-of-device-in-network
[29] API documentation https://api.fingerbank.org/api_doc/2/static.html
[30] Link Layer Discovery Protocol - Wikipedia https://en.wikipedia.org/wiki/Link_Layer_Discovery_Protocol
[31] Nmap OS Detection Methods https://nmap.org/book/osdetect-methods.html
[32] DNS-SD Service Types https://www.dns-sd.org/ServiceTypes.html
