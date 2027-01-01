//! Device names and service announcements from the network.
//!
//! Everything here parses bytes supplied by an untrusted device, so every
//! parser bounds its record count and sizes, and every string that can reach
//! the UI goes through [`sanitize_device_name`]. The network helpers only talk
//! to the address that announced the information: HTTP/UPnP fetches refuse
//! redirects and any URL whose host is not the device's own IPv4 address.

use crate::scanner::{parse_dns_name, DiscoveredService};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::time::{sleep, sleep_until, timeout, Instant};

/// Longest device name kept, in characters.
const MAX_DEVICE_NAME_CHARS: usize = 80;
/// DNS records read from one mDNS packet.
const MAX_MDNS_RECORDS: usize = 96;
/// Services kept per host after one mDNS sweep.
const MAX_MDNS_SERVICES_PER_HOST: usize = 12;
/// TXT entries read from one record.
const MAX_TXT_ENTRIES: usize = 24;
/// UPnP description XML and HTTP title bodies are bounded.
const MAX_UPNP_BYTES: usize = 64 * 1024;
const MAX_HTML_BYTES: usize = 32 * 1024;
const UPNP_HTTP_TIMEOUT: Duration = Duration::from_millis(900);
const TITLE_HTTP_TIMEOUT: Duration = Duration::from_millis(1000);
const NETBIOS_TIMEOUT: Duration = Duration::from_millis(600);
const SSDP_WAIT: Duration = Duration::from_millis(1300);
/// Senders remembered across both announcement protocols during one scan.
pub(crate) const MAX_ANNOUNCEMENT_SENDERS: usize = 1024;
/// mDNS questions at 0, 1 and 3 s: at least one second apart, then doubling.
const MDNS_LISTEN_SEND_OFFSETS: [Duration; 3] = [
    Duration::from_secs(0),
    Duration::from_secs(1),
    Duration::from_secs(3),
];
/// SSDP M-SEARCH at 0 and 1 s.
const SSDP_LISTEN_SEND_OFFSETS: [Duration; 2] = [Duration::from_secs(0), Duration::from_secs(1)];
/// Never listen for less than 1.3 s, the time an SSDP answer may take.
const ANNOUNCEMENT_MIN_LISTEN: Duration = SSDP_WAIT;

/// Cleans a device-supplied name or model for storage and display: drops
/// control, zero-width and bidirectional override characters, drops angle
/// brackets so it can never look like markup, collapses whitespace and caps
/// the length.
pub(crate) fn sanitize_device_name(raw: &str) -> Option<String> {
    let cleaned = raw
        .chars()
        .filter_map(|ch| {
            if ch.is_control() {
                // Line breaks and tabs separate words instead of gluing them.
                return Some(' ');
            }
            if matches!(
                ch,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
                    | '\u{00AD}'
                    | '<'
                    | '>'
            ) {
                return None;
            }
            Some(ch)
        })
        .collect::<String>();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        return None;
    }

    Some(
        trimmed
            .chars()
            .take(MAX_DEVICE_NAME_CHARS)
            .collect::<String>(),
    )
}

/// Maps an Apple model identifier (`MacBookPro18,3`, `Mac16,10`,
/// `AppleTV14,1`, `iPhone15,2`, ...) to a friendly model name. Unknown
/// identifiers keep their sanitized text.
pub(crate) fn friendly_model(raw: &str) -> String {
    let clean = sanitize_device_name(raw).unwrap_or_default();
    if clean.is_empty() {
        return clean;
    }

    let lower = clean.to_ascii_lowercase();
    let families: [(&str, &str); 14] = [
        ("macbookpro", "MacBook Pro"),
        ("macbookair", "MacBook Air"),
        ("macbook", "MacBook"),
        ("imac", "iMac"),
        ("macmini", "Mac mini"),
        ("macstudio", "Mac Studio"),
        ("macpro", "Mac Pro"),
        ("appletv", "Apple TV"),
        ("audioaccessory", "HomePod"),
        ("homepod", "HomePod"),
        ("iphone", "iPhone"),
        ("ipad", "iPad"),
        ("watch", "Apple Watch"),
        ("ipod", "iPod"),
    ];

    for (prefix, friendly) in families {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if rest.starts_with(|ch: char| ch.is_ascii_digit()) {
                return friendly.to_string();
            }
        }
    }

    if let Some(rest) = lower.strip_prefix("mac") {
        if rest.starts_with(|ch: char| ch.is_ascii_digit()) {
            return format!("Mac ({})", clean);
        }
    }

    clean
}

/// Keeps the human part after an `@`, as in RAOP's `AABBCCDDEEFF@Living Room`
/// and Sonos' `Sonos-5CAAFD102020@Kitchen`.
fn at_display_name(name: &str) -> &str {
    match name.rsplit_once('@') {
        Some((prefix, rest)) if !prefix.is_empty() && !rest.trim().is_empty() => rest,
        _ => name,
    }
}

/// True for names that are only an identifier (RINCON IDs, GUIDs, MAC-like or
/// long hexadecimal strings) rather than a name a person chose.
fn looks_like_identifier(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.contains("rincon_") || lower.starts_with("uuid:") {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("sonos") {
        let compact = rest
            .trim_start_matches(|ch: char| !ch.is_ascii_hexdigit())
            .chars()
            .take_while(|ch| ch.is_ascii_hexdigit())
            .collect::<String>();
        if compact.len() >= 8 {
            return true;
        }
    }
    let compact = name
        .chars()
        .filter(|ch| !matches!(ch, '-' | ':' | '.' | '_' | ' ' | '{' | '}'))
        .collect::<String>();
    compact.len() >= 12 && compact.chars().all(|ch| ch.is_ascii_hexdigit())
}

/// Cleans an mDNS instance name: takes the part after `@`, drops an Avahi
/// `[hardware address]` bracket, sanitizes the text and refuses bare IDs.
fn clean_mdns_name(raw: &str) -> Option<String> {
    let raw = at_display_name(raw);
    let raw = match raw.find('[') {
        Some(index) => &raw[..index],
        None => raw,
    };
    let name = sanitize_device_name(raw)?;
    if looks_like_identifier(&name) {
        return None;
    }
    Some(name)
}

/// Device kind implied by an Apple model identifier's friendly name, if it
/// is one Lantenna can tell apart. AirPlay alone must not turn a Mac into a
/// media device.
pub(crate) fn apple_model_kind(model: &str) -> Option<&'static str> {
    let lower = model.to_ascii_lowercase();
    if lower.starts_with("macbook")
        || lower.starts_with("imac")
        || lower.starts_with("mac mini")
        || lower.starts_with("mac studio")
        || lower.starts_with("mac pro")
        || lower.starts_with("mac (")
        || lower == "mac"
    {
        return Some("Apple device");
    }
    if lower.starts_with("iphone")
        || lower.starts_with("ipad")
        || lower.starts_with("ipod")
        || lower.starts_with("apple watch")
    {
        return Some("Mobile device");
    }
    if lower.starts_with("apple tv") || lower.starts_with("homepod") {
        return Some("Media device");
    }
    None
}

/// True if `service_type` comes from the DNS-SD query list or is a service
/// whose instance name is a useful device name. The wildcard `_services`
/// browsing responses and `_http._tcp` (a web page, not a name) are excluded.
fn is_name_service(service_type: &str) -> bool {
    matches!(
        service_type,
        "_airplay._tcp"
            | "_raop._tcp"
            | "_googlecast._tcp"
            | "_spotify-connect._tcp"
            | "_hap._tcp"
            | "_homekit._tcp"
            | "_printer._tcp"
            | "_ipp._tcp"
            | "_pdl-datastream._tcp"
            | "_smb._tcp"
            | "_afpovertcp._tcp"
            | "_nfs._tcp"
            | "_ssh._tcp"
            | "_sftp-ssh._tcp"
            | "_companion-link._tcp"
            | "_daap._tcp"
            | "_dacp._tcp"
            | "_eppc._tcp"
            | "_net-assistant._tcp"
            | "_rfb._tcp"
            | "_workstation._tcp"
            | "_device-info._tcp"
            | "_home-assistant._tcp"
            | "_esphomelib._tcp"
            | "_sonos._tcp"
    )
}

/// Extracts the DNS-SD service type (`_airplay._tcp`) from a record name
/// such as `Living Room._airplay._tcp.local` or `_airplay._tcp.local`.
pub(crate) fn extract_service_type(name: &str) -> Option<String> {
    let labels = name.split('.').collect::<Vec<_>>();
    for index in (1..labels.len()).rev() {
        let label = labels[index];
        if !label.eq_ignore_ascii_case("_tcp") && !label.eq_ignore_ascii_case("_udp") {
            continue;
        }
        let service = labels[index - 1];
        if service.starts_with('_') && service.len() > 1 {
            return Some(format!("{}.{}", service, label).to_ascii_lowercase());
        }
    }
    None
}

fn instance_label(full_name: &str, service_type: &str) -> Option<String> {
    let lower = full_name.to_ascii_lowercase();
    let suffix = format!(".{}.local", service_type.to_ascii_lowercase());
    let raw = match lower.strip_suffix(&suffix) {
        Some(_) => &full_name[..full_name.len() - suffix.len()],
        None => {
            // Some responders omit `.local` or use a longer domain.
            let marker = format!(".{}.", service_type.to_ascii_lowercase());
            match lower.find(&marker) {
                Some(index) => &full_name[..index],
                None => full_name,
            }
        }
    };
    clean_mdns_name(raw)
}

fn parse_txt(data: &[u8]) -> HashMap<String, String> {
    let mut properties = HashMap::new();
    let mut offset = 0usize;
    let mut entries = 0usize;

    while offset < data.len() && entries < MAX_TXT_ENTRIES {
        let length = data[offset] as usize;
        offset += 1;
        if length == 0 {
            continue;
        }
        let Some(end) = offset.checked_add(length) else {
            break;
        };
        if end > data.len() {
            break;
        }
        entries += 1;
        let text = String::from_utf8_lossy(&data[offset..end]);
        offset = end;

        let Some((key, value)) = text.split_once('=') else {
            continue;
        };
        let key = key
            .trim()
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
            .take(32)
            .collect::<String>()
            .to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let Some(value) = sanitize_device_name(value) else {
            continue;
        };
        properties.entry(key).or_insert(value);
    }

    properties
}

/// Parses one mDNS response packet into its services. The question section is
/// skipped (`QDCOUNT` questions); PTR, SRV, TXT and A records in the answer,
/// authority and additional sections are read. Malformed names, truncated
/// records and compression loops return `None` or stop cleanly.
pub(crate) fn parse_mdns_response(data: &[u8]) -> Option<Vec<DiscoveredService>> {
    if data.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if (flags & 0x8000) == 0 {
        return None;
    }
    let question_count = u16::from_be_bytes([data[4], data[5]]) as usize;
    let answer_count = u16::from_be_bytes([data[6], data[7]]) as usize;
    let authority_count = u16::from_be_bytes([data[8], data[9]]) as usize;
    let additional_count = u16::from_be_bytes([data[10], data[11]]) as usize;
    let record_count = answer_count
        .saturating_add(authority_count)
        .saturating_add(additional_count);

    let mut offset = 12usize;
    // Truncating the question section would parse its tail as answers.
    if question_count > MAX_MDNS_RECORDS {
        return None;
    }
    for _ in 0..question_count {
        let (_, next) = parse_dns_name(data, offset)?;
        offset = next;
        if offset + 4 > data.len() {
            return None;
        }
        offset += 4;
    }

    // Keyed by instance fully qualified name, lowercased.
    let mut entries: HashMap<String, DiscoveredService> = HashMap::new();
    let mut order: Vec<String> = Vec::new();

    for _ in 0..record_count.min(MAX_MDNS_RECORDS) {
        if offset >= data.len() {
            break;
        }
        let (owner, next) = parse_dns_name(data, offset)?;
        offset = next;
        if offset + 10 > data.len() {
            break;
        }
        let record_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let rdlength = u16::from_be_bytes([data[offset + 8], data[offset + 9]]) as usize;
        offset += 10;
        let Some(rdata_start) = offset.checked_add(rdlength) else {
            break;
        };
        if rdata_start > data.len() {
            break;
        }
        let rdata_end = rdata_start;

        match record_type {
            12 => {
                // PTR: owner is the service type, RDATA the instance name.
                if let Some(service_type) = extract_service_type(&owner) {
                    // Compression pointers can refer back into the packet, but
                    // the encoded name must fit exactly in this record.
                    if let Some((instance, _)) = parse_dns_name(&data[..rdata_end], offset)
                        .filter(|(_, next)| *next == rdata_end)
                    {
                        let Some(display) = instance_label(&instance, &service_type) else {
                            offset = rdata_end;
                            continue;
                        };
                        let key = instance.to_ascii_lowercase();
                        if !entries.contains_key(&key) {
                            if entries.len() >= MAX_MDNS_SERVICES_PER_HOST {
                                offset = rdata_end;
                                continue;
                            }
                            order.push(key.clone());
                            entries.insert(
                                key.clone(),
                                DiscoveredService {
                                    service_type,
                                    service_name: Some(display),
                                    port: None,
                                    properties: HashMap::new(),
                                },
                            );
                        }
                    }
                }
            }
            33 => {
                // SRV: priority, weight, port, target.
                if rdlength >= 6 {
                    if let Some(service_type) = extract_service_type(&owner) {
                        let port = u16::from_be_bytes([data[offset + 4], data[offset + 5]]);
                        let key = owner.to_ascii_lowercase();
                        if !entries.contains_key(&key) && entries.len() < MAX_MDNS_SERVICES_PER_HOST
                        {
                            let display = instance_label(&owner, &service_type)
                                .unwrap_or_else(|| service_type.clone());
                            order.push(key.clone());
                            entries.insert(
                                key.clone(),
                                DiscoveredService {
                                    service_type,
                                    service_name: Some(display),
                                    port: None,
                                    properties: HashMap::new(),
                                },
                            );
                        }
                        if let Some(entry) = entries.get_mut(&key) {
                            entry.port = Some(port);
                        }
                    }
                }
            }
            16 => {
                // TXT belongs to an instance name that carries the service type.
                if let Some(service_type) = extract_service_type(&owner) {
                    let key = owner.to_ascii_lowercase();
                    if !entries.contains_key(&key) && entries.len() < MAX_MDNS_SERVICES_PER_HOST {
                        let display = instance_label(&owner, &service_type)
                            .unwrap_or_else(|| service_type.clone());
                        order.push(key.clone());
                        entries.insert(
                            key.clone(),
                            DiscoveredService {
                                service_type,
                                service_name: Some(display),
                                port: None,
                                properties: HashMap::new(),
                            },
                        );
                    }
                    if let Some(entry) = entries.get_mut(&key) {
                        for (property, value) in parse_txt(&data[offset..rdata_end]) {
                            entry.properties.entry(property).or_insert(value);
                        }
                    }
                }
            }
            _ => {}
        }

        offset = rdata_end;
    }

    Some(
        order
            .into_iter()
            .filter_map(|key| entries.remove(&key))
            .collect(),
    )
}

/// Merges services into a host's list, capped and deduplicated by service
/// type and name.
pub(crate) fn merge_services(
    existing: &mut Vec<DiscoveredService>,
    incoming: Vec<DiscoveredService>,
) {
    for service in incoming {
        if existing.len() >= MAX_MDNS_SERVICES_PER_HOST {
            break;
        }
        let duplicate = existing.iter().any(|known| {
            known.service_type == service.service_type && known.service_name == service.service_name
        });
        if duplicate {
            continue;
        }
        existing.push(service);
    }
}

fn first_property(services: &[DiscoveredService], service_type: &str, key: &str) -> Option<String> {
    services
        .iter()
        .filter(|service| service.service_type == service_type)
        .find_map(|service| service.properties.get(key).cloned())
}

/// The best human name in a host's mDNS services, in precedence order:
/// device-announced display names first, `_device-info` hostnames last.
pub(crate) fn mdns_display_name(services: &[DiscoveredService]) -> Option<String> {
    const PRIORITY: [&str; 23] = [
        "_googlecast._tcp",
        "_airplay._tcp",
        "_sonos._tcp",
        "_spotify-connect._tcp",
        "_ipp._tcp",
        "_printer._tcp",
        "_pdl-datastream._tcp",
        "_hap._tcp",
        "_homekit._tcp",
        "_smb._tcp",
        "_afpovertcp._tcp",
        "_home-assistant._tcp",
        "_esphomelib._tcp",
        "_companion-link._tcp",
        "_device-info._tcp",
        "_raop._tcp",
        "_daap._tcp",
        "_dacp._tcp",
        "_eppc._tcp",
        "_net-assistant._tcp",
        "_rfb._tcp",
        "_ssh._tcp",
        "_sftp-ssh._tcp",
    ];

    for service_type in PRIORITY {
        for service in services
            .iter()
            .filter(|service| service.service_type == service_type)
        {
            if service_type == "_googlecast._tcp" {
                if let Some(friendly) = service.properties.get("fn") {
                    if let Some(name) = clean_mdns_name(friendly) {
                        return Some(name);
                    }
                }
            }
            if let Some(name) = service.service_name.as_deref().and_then(clean_mdns_name) {
                if !name.eq_ignore_ascii_case(service_type)
                    && !name.to_ascii_lowercase().ends_with(".local")
                {
                    return Some(name);
                }
            }
        }
    }

    services.iter().find_map(|service| {
        if !is_name_service(&service.service_type) {
            return None;
        }
        service.service_name.as_deref().and_then(clean_mdns_name)
    })
}

/// The model name announced in mDNS TXT records, mapped to a friendly Apple
/// model when the identifier is an Apple one.
pub(crate) fn mdns_model(services: &[DiscoveredService]) -> Option<String> {
    if let Some(model) = first_property(services, "_device-info._tcp", "model") {
        let friendly = friendly_model(&model);
        if !friendly.is_empty() {
            return Some(friendly);
        }
    }
    if let Some(model) = first_property(services, "_airplay._tcp", "model") {
        let friendly = friendly_model(&model);
        if !friendly.is_empty() {
            return Some(friendly);
        }
    }
    if let Some(model) = first_property(services, "_googlecast._tcp", "md") {
        return Some(model);
    }
    if let Some(model) = first_property(services, "_ipp._tcp", "ty") {
        return Some(model);
    }
    if let Some(model) = first_property(services, "_printer._tcp", "ty") {
        return Some(model);
    }
    if let Some(model) = first_property(services, "_hap._tcp", "md") {
        return Some(model);
    }
    if let Some(model) = first_property(services, "_hap._tcp", "model") {
        return Some(model);
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UpnpDescription {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
}

impl UpnpDescription {
    pub(crate) fn is_empty(&self) -> bool {
        self.friendly_name.is_none() && self.manufacturer.is_none() && self.model_name.is_none()
    }

    pub(crate) fn model_or_name(&self) -> Option<String> {
        self.model_name
            .clone()
            .or_else(|| self.friendly_name.clone())
    }
}

/// Device kind suggested by a UPnP description's own words, if any.
pub(crate) fn kind_from_upnp(description: &UpnpDescription) -> Option<&'static str> {
    let text = format!(
        "{} {}",
        description.model_name.as_deref().unwrap_or_default(),
        description.friendly_name.as_deref().unwrap_or_default()
    )
    .to_ascii_lowercase();
    let has_word = |word: &str| {
        text.split(|ch: char| !ch.is_ascii_alphanumeric())
            .any(|part| part == word)
    };

    if has_word("printer") || has_word("laserjet") || has_word("deskjet") {
        return Some("Printer");
    }
    if has_word("camera") || has_word("cctv") {
        return Some("Camera");
    }
    if has_word("speaker") || has_word("soundbar") || has_word("tv") || has_word("television") {
        return Some("Media device");
    }
    if has_word("nas") || has_word("storage") || has_word("diskstation") {
        return Some("NAS/Storage");
    }
    let network_switch = has_word("switch")
        && (has_word("ethernet") || has_word("gigabit") || has_word("managed") || has_word("poe"));
    if has_word("router")
        || has_word("gateway")
        || has_word("modem")
        || network_switch
        || (has_word("access") && has_word("point"))
    {
        return Some("Network device");
    }
    None
}

/// Decodes the basic XML entities found in UPnP text and HTML titles.
fn decode_entities(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find('&') {
        output.push_str(&rest[..index]);
        let after = &rest[index..];
        let Some(end) = after.find(';').filter(|end| *end <= 12) else {
            output.push('&');
            rest = &after[1..];
            continue;
        };
        let entity = &after[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => {
                entity[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        match decoded {
            Some(ch) => {
                output.push(ch);
                rest = &after[end + 1..];
            }
            None => {
                output.push('&');
                rest = &after[1..];
            }
        }
    }
    output.push_str(rest);
    output
}

fn extract_tag_text(body: &str, tag: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let open = format!("<{}", tag.to_ascii_lowercase());
    let mut search_from = 0usize;
    while let Some(relative) = lower[search_from..].find(&open) {
        let start = search_from + relative;
        let name_end = start + open.len();
        let next_byte = *lower.as_bytes().get(name_end)?;
        if next_byte != b'>' && !next_byte.is_ascii_whitespace() {
            search_from = name_end;
            continue;
        }
        let open_end_rel = lower[start..].find('>')?;
        let open_end = start + open_end_rel + 1;
        let close = format!("</{}>", tag.to_ascii_lowercase());
        let Some(close_rel) = lower[open_end..].find(&close) else {
            // No closing tag follows this opening tag, so none can follow a
            // later one either; stop instead of rescanning the tail each time.
            return None;
        };
        let raw = &body[open_end..open_end + close_rel];
        let decoded = decode_entities(raw);
        if let Some(clean) = sanitize_device_name(&decoded) {
            return Some(clean);
        }
        search_from = open_end + close_rel + close.len();
    }
    None
}

/// Parses the few UPnP description fields Lantenna uses from its XML.
pub(crate) fn parse_upnp_description(body: &str) -> UpnpDescription {
    UpnpDescription {
        friendly_name: extract_tag_text(body, "friendlyName"),
        manufacturer: extract_tag_text(body, "manufacturer"),
        model_name: extract_tag_text(body, "modelName"),
    }
}

/// Parses the `LOCATION` header of an SSDP response, keeping only an HTTP URL
/// on a literal IPv4 address equal to the responder's own address.
pub(crate) fn parse_ssdp_location(data: &[u8], source: Ipv4Addr) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    let mut lines = text.lines();
    let status = lines.next()?.trim();
    if !status.starts_with("HTTP/") || !status.contains("200") {
        return None;
    }
    for line in lines {
        if line.trim().is_empty() {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("location") {
            continue;
        }
        let value = value.trim();
        return parse_same_host_http_url(value, source);
    }
    None
}

/// Returns the URL if it is plain HTTP on the given IPv4 address; anything
/// else (other hosts, https, credentials, fragments, control characters) is
/// refused.
fn parse_same_host_http_url(value: &str, source: Ipv4Addr) -> Option<String> {
    if value.len() > 512
        || value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let rest = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("HTTP://"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return None;
    }
    let (host, port_text) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host != source.to_string() {
        return None;
    }
    let port = match port_text {
        Some(text) => text.parse::<u16>().ok().filter(|port| *port != 0)?,
        None => 80,
    };
    if !path.starts_with('/') || path.contains('#') {
        return None;
    }
    Some(format!("http://{}:{}{}", source, port, path))
}

fn split_same_host_url(url: &str, source: Ipv4Addr) -> Option<(u16, String)> {
    let valid = parse_same_host_http_url(url, source)?;
    let rest = valid.strip_prefix("http://")?;
    let (authority, path) = rest.split_once('/')?;
    let (_, port) = authority.split_once(':')?;
    Some((port.parse::<u16>().ok()?, format!("/{}", path)))
}

/// One SSDP M-SEARCH, returning the first valid description URL per responder
/// address.
pub(crate) async fn sweep_ssdp_locations(
    local_address: Option<Ipv4Addr>,
) -> HashMap<Ipv4Addr, String> {
    let mut locations = HashMap::new();
    let Some(socket) = bind_announcement_socket(local_address) else {
        return locations;
    };
    let m_search = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: ssdp:all\r\n",
        "\r\n"
    );
    let Ok(multicast) = "239.255.255.250:1900".parse::<SocketAddr>() else {
        return locations;
    };
    if socket
        .send_to(m_search.as_bytes(), multicast)
        .await
        .is_err()
    {
        return locations;
    }

    let started = tokio::time::Instant::now();
    let deadline = started + SSDP_WAIT;
    let second_send = started + SSDP_WAIT / 2;
    let mut second_sent = false;
    let mut buffer = vec![0u8; 4096];
    loop {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            break;
        }
        if !second_sent && now >= second_send {
            let _ = socket.send_to(m_search.as_bytes(), multicast).await;
            second_sent = true;
        }
        let wait_until = if second_sent {
            deadline
        } else {
            deadline.min(second_send)
        };
        let wait = wait_until
            .saturating_duration_since(now)
            .max(Duration::from_millis(1));
        match timeout(wait, socket.recv_from(&mut buffer)).await {
            Ok(Ok((read, source))) => {
                let IpAddr::V4(ip) = source.ip() else {
                    continue;
                };
                if locations.contains_key(&ip) || locations.len() >= MAX_ANNOUNCEMENT_SENDERS {
                    continue;
                }
                if let Some(location) = parse_ssdp_location(&buffer[..read], ip) {
                    locations.insert(ip, location);
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {}
        }
    }
    locations
}

async fn read_bounded(
    stream: &mut TcpStream,
    limit: usize,
    budget: Duration,
    stop: impl Fn(&[u8]) -> bool,
) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + budget;
    let mut data = Vec::new();
    let mut chunk = [0u8; 2048];
    while data.len() < limit && !stop(&data) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(read)) if read > 0 => {
                let take = read.min(limit.saturating_sub(data.len()));
                data.extend_from_slice(&chunk[..take]);
            }
            _ => break,
        }
    }
    data
}

fn response_body(response: &[u8]) -> Option<String> {
    // The read stops at the block containing </title or at the byte limit,
    // which can cut a multi-byte character; a page in Latin-1 is invalid
    // UTF-8 throughout. Read it lossily so one trailing byte never drops it.
    let text = String::from_utf8_lossy(response);
    let header_end = text.find("\r\n\r\n").map(|index| index + 4)?;
    let head = &text[..header_end];
    let status = head.lines().next()?;
    if !status.starts_with("HTTP/") || !status.contains(" 200") {
        return None;
    }
    Some(text[header_end..].to_string())
}

/// Fetches and parses the UPnP description from a URL vetted by
/// [`parse_ssdp_location`]; the TCP connection always goes to `ip`.
pub(crate) async fn fetch_upnp_description(
    ip: Ipv4Addr,
    location: &str,
) -> Option<UpnpDescription> {
    let (port, path) = split_same_host_url(location, ip)?;
    let mut stream = timeout(
        UPNP_HTTP_TIMEOUT,
        TcpStream::connect(SocketAddr::new(IpAddr::V4(ip), port)),
    )
    .await
    .ok()?
    .ok()?;
    let request = format!(
        "GET {} HTTP/1.0\r\nHost: {}:{}\r\nUser-Agent: lantenna\r\nConnection: close\r\n\r\n",
        path, ip, port
    );
    timeout(UPNP_HTTP_TIMEOUT, stream.write_all(request.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let response = read_bounded(&mut stream, MAX_UPNP_BYTES, UPNP_HTTP_TIMEOUT, |_| false).await;
    let body = response_body(&response)?;
    let description = parse_upnp_description(&body);
    (!description.is_empty()).then_some(description)
}

const TITLE_LOGIN_WORDS: [&str; 5] = ["login", "log in", "sign in", "anmelden", "anmeldung"];

fn is_title_separator(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '-' | '–' | '—' | '|' | ':' | '·' | '•' | '/' | ',' | '»' | '«'
        )
}

/// Removes a login word with its separator from either end of a page title,
/// so "Router Login" reduces to the generic "Router" while
/// "Synology DS920 - Login" keeps the device model.
fn strip_login_title_edges(title: &str) -> &str {
    let mut text = title.trim();
    for _ in 0..4 {
        let lower = text.to_ascii_lowercase();
        let mut changed = false;
        for word in TITLE_LOGIN_WORDS {
            if lower.starts_with(word)
                && lower[word.len()..]
                    .chars()
                    .next()
                    .is_none_or(is_title_separator)
            {
                text = text[word.len()..].trim_matches(is_title_separator);
                changed = true;
                break;
            }
            if lower.ends_with(word) {
                let before = text.len().saturating_sub(word.len());
                if text[..before]
                    .chars()
                    .next_back()
                    .is_none_or(is_title_separator)
                {
                    text = text[..before].trim_matches(is_title_separator);
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            break;
        }
    }
    text
}

/// Extracts the first `<title>` text of an HTML document.
pub(crate) fn parse_html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start_tag = lower.find("<title")?;
    let name_end = start_tag + "<title".len();
    let next_byte = *lower.as_bytes().get(name_end)?;
    if next_byte != b'>' && !next_byte.is_ascii_whitespace() {
        return None;
    }
    let open_end = lower[start_tag..].find('>')? + start_tag + 1;
    let close = lower[open_end..].find("</title")? + open_end;
    let raw = decode_entities(&body[open_end..close]);
    let clean = sanitize_device_name(&raw)?;
    let stripped = strip_login_title_edges(&clean);
    if stripped.is_empty() {
        return None;
    }
    let key = stripped
        .chars()
        .flat_map(|ch| ch.to_lowercase())
        .filter(|ch| ch.is_alphanumeric())
        .collect::<String>();
    const GENERIC: [&str; 28] = [
        "untitled",
        "untitleddocument",
        "indexof",
        "404notfound",
        "itworks",
        "welcometonginx",
        "apache2ubuntudefaultpageitworks",
        "document",
        "login",
        "signin",
        "logon",
        "home",
        "index",
        "welcome",
        "dashboard",
        "status",
        "loading",
        "pleasewait",
        "redirecting",
        "webinterface",
        "setup",
        "error",
        "default",
        "webserver",
        "maintenance",
        "router",
        "gateway",
        "willkommen",
    ];
    if GENERIC.contains(&key.as_str()) {
        return None;
    }
    Some(stripped.to_string())
}

fn preferred_title_ports() -> &'static [u16] {
    &[80, 3000, 5000, 8000, 8008, 8080, 8081, 8123, 8888, 9000]
}

/// Fetches the web page title from a plain HTTP port the host has open.
pub(crate) async fn fetch_http_title(ip: Ipv4Addr, host: &crate::models::Host) -> Option<String> {
    let ports = preferred_title_ports();
    let candidates = host
        .open_ports
        .iter()
        .map(|port| port.port)
        .filter(|port| ports.contains(port))
        .take(2)
        .collect::<Vec<_>>();
    for port in candidates {
        if let Some(title) = fetch_title_from_port(ip, port).await {
            return Some(title);
        }
    }
    None
}

async fn fetch_title_from_port(ip: Ipv4Addr, port: u16) -> Option<String> {
    let mut stream = timeout(
        Duration::from_millis(500),
        TcpStream::connect(SocketAddr::new(IpAddr::V4(ip), port)),
    )
    .await
    .ok()?
    .ok()?;
    let request = format!(
        "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: lantenna\r\nConnection: close\r\n\r\n",
        ip
    );
    timeout(
        Duration::from_millis(500),
        stream.write_all(request.as_bytes()),
    )
    .await
    .ok()?
    .ok()?;
    let response = read_bounded(&mut stream, MAX_HTML_BYTES, TITLE_HTTP_TIMEOUT, |data| {
        let lower = String::from_utf8_lossy(data).to_ascii_lowercase();
        lower.contains("</title")
    })
    .await;
    let body = response_body(&response)?;
    parse_html_title(&body)
}

fn build_nbstat_query() -> Vec<u8> {
    let mut packet = Vec::with_capacity(50);
    packet.extend_from_slice(&[0x12, 0x34]); // transaction id
    packet.extend_from_slice(&[0x00, 0x00]); // standard query
    packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // one question
    let mut name = [0u8; 16];
    name[0] = b'*';
    packet.push(32);
    // First-level encoding (RFC 1002, 4.1): each half byte is added to "A".
    for byte in name {
        packet.push(b'A' + (byte >> 4));
        packet.push(b'A' + (byte & 0x0F));
    }
    packet.push(0);
    packet.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]); // NBSTAT, IN
    packet
}

/// Chooses the detected host name from the available sources. The order is
/// the documented precedence: announced names first (mDNS, UPnP, NetBIOS),
/// then the existing reverse DNS name, then an HTTP page title. A name the
/// user typed is stored separately by the UI and always wins over this.
pub(crate) fn pick_detected_name(
    mdns: Option<String>,
    upnp: Option<String>,
    netbios: Option<String>,
    existing: Option<(String, String)>,
    title: Option<String>,
) -> Option<(String, String)> {
    if let Some(name) = mdns {
        return Some((name, "mdns".to_string()));
    }
    if let Some(name) = upnp {
        return Some((name, "upnp".to_string()));
    }
    if let Some(name) = netbios {
        return Some((name, "netbios".to_string()));
    }
    if let Some(existing) = existing {
        return Some(existing);
    }
    title.map(|name| (name, "http-title".to_string()))
}

/// Binds a UDP socket for an announcement question. When `local` is given,
/// the socket is bound to that interface's address and its outgoing multicast
/// is pinned to it with `IP_MULTICAST_IF`, so a VPN default route does not
/// carry the question away.
pub(crate) fn bind_announcement_socket(local: Option<Ipv4Addr>) -> Option<UdpSocket> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    let bind_address = SocketAddr::new(IpAddr::V4(local.unwrap_or(Ipv4Addr::UNSPECIFIED)), 0);
    socket.bind(&SockAddr::from(bind_address)).ok()?;
    if let Some(local) = local {
        socket.set_multicast_if_v4(&local).ok()?;
    }
    socket.set_nonblocking(true).ok()?;
    UdpSocket::from_std(socket.into()).ok()
}

/// What a listener heard during a scan: mDNS services and SSDP description
/// URLs grouped by the address that sent them.
#[derive(Debug, Clone, Default)]
pub(crate) struct HeardAnnouncements {
    pub(crate) mdns_services: HashMap<Ipv4Addr, Vec<DiscoveredService>>,
    pub(crate) ssdp_locations: HashMap<Ipv4Addr, String>,
    senders: HashSet<Ipv4Addr>,
}

impl HeardAnnouncements {
    pub(crate) fn from_sweeps(
        mdns_services: HashMap<Ipv4Addr, Vec<DiscoveredService>>,
        ssdp_locations: HashMap<Ipv4Addr, String>,
    ) -> Self {
        Self {
            mdns_services,
            ssdp_locations,
            senders: HashSet::new(),
        }
    }

    fn admit_sender(&mut self, sender: Ipv4Addr) -> bool {
        if self.senders.contains(&sender) {
            return true;
        }
        if self.senders.len() >= MAX_ANNOUNCEMENT_SENDERS {
            return false;
        }
        self.senders.insert(sender);
        true
    }

    fn record_mdns(&mut self, sender: Ipv4Addr, services: Vec<DiscoveredService>) {
        if services.is_empty() || !self.admit_sender(sender) {
            return;
        }
        merge_services(self.mdns_services.entry(sender).or_default(), services);
    }

    fn record_ssdp(&mut self, sender: Ipv4Addr, location: String) {
        if !self.admit_sender(sender) {
            return;
        }
        self.ssdp_locations.entry(sender).or_insert(location);
    }
}

/// A background mDNS/SSDP listener started before a scan's ports and stopped
/// when the scan ends. Dropping it aborts the task and closes its sockets.
pub(crate) struct AnnouncementListener {
    handle: Option<tokio::task::JoinHandle<HeardAnnouncements>>,
    stop_tx: Option<oneshot::Sender<()>>,
    started: Instant,
    #[cfg(test)]
    alive: std::sync::Weak<()>,
}

impl AnnouncementListener {
    /// Stops after listening at least 1.3 s, the time an SSDP answer may take.
    pub(crate) async fn finish(mut self) -> HeardAnnouncements {
        let remaining = ANNOUNCEMENT_MIN_LISTEN.saturating_sub(self.started.elapsed());
        if !remaining.is_zero() {
            sleep(remaining).await;
        }
        self.shutdown().await
    }

    /// Stops immediately, for a cancelled or failed scan.
    pub(crate) async fn stop_now(mut self) -> HeardAnnouncements {
        self.shutdown().await
    }

    async fn shutdown(&mut self) -> HeardAnnouncements {
        if let Some(stop_tx) = self.stop_tx.take() {
            let _ = stop_tx.send(());
        }
        match self.handle.take() {
            Some(handle) => handle.await.unwrap_or_default(),
            None => HeardAnnouncements::default(),
        }
    }
}

impl Drop for AnnouncementListener {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// Starts the background listener bound to the scanned interface address.
/// Returns `None` when neither socket can be opened, so the caller falls back
/// to the sweep after the scan.
pub(crate) fn start_announcement_listener(local: Ipv4Addr) -> Option<AnnouncementListener> {
    let mdns_socket = bind_announcement_socket(Some(local));
    let ssdp_socket = bind_announcement_socket(Some(local));
    if mdns_socket.is_none() && ssdp_socket.is_none() {
        log::warn!("announcement listener could not open mDNS or SSDP sockets");
        return None;
    }
    if mdns_socket.is_none() {
        log::warn!("announcement listener could not open the mDNS socket; mDNS names are missing from this scan");
    }
    if ssdp_socket.is_none() {
        log::warn!("announcement listener could not open the SSDP socket; SSDP locations are missing from this scan");
    }

    let (stop_tx, stop_rx) = oneshot::channel();
    let started = Instant::now();
    let marker = Arc::new(());
    let task_marker = marker.clone();
    #[cfg(test)]
    let alive = Arc::downgrade(&marker);
    let handle = tokio::spawn(async move {
        let _marker = task_marker;
        listen_for_announcements(mdns_socket, ssdp_socket, stop_rx, started).await
    });

    Some(AnnouncementListener {
        handle: Some(handle),
        stop_tx: Some(stop_tx),
        started,
        #[cfg(test)]
        alive,
    })
}

async fn recv_announcement(
    socket: Option<&UdpSocket>,
    buffer: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}

async fn listen_for_announcements(
    mdns_socket: Option<UdpSocket>,
    ssdp_socket: Option<UdpSocket>,
    mut stop_rx: oneshot::Receiver<()>,
    started: Instant,
) -> HeardAnnouncements {
    let mut heard = HeardAnnouncements::default();
    let mdns_packet = crate::scanner::mdns_query_packet();
    let m_search = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: ssdp:all\r\n",
        "\r\n"
    );
    let mdns_multicast: SocketAddr = "224.0.0.251:5353".parse().expect("mDNS multicast address");
    let ssdp_multicast: SocketAddr = "239.255.255.250:1900"
        .parse()
        .expect("SSDP multicast address");
    let mut mdns_sent = 0usize;
    let mut ssdp_sent = 0usize;
    let mut mdns_buffer = vec![0u8; 4096];
    let mut ssdp_buffer = vec![0u8; 4096];

    loop {
        let now = Instant::now();
        if let Some(socket) = mdns_socket.as_ref() {
            while mdns_sent < MDNS_LISTEN_SEND_OFFSETS.len()
                && now >= started + MDNS_LISTEN_SEND_OFFSETS[mdns_sent]
            {
                let _ = socket.send_to(&mdns_packet, mdns_multicast).await;
                mdns_sent += 1;
            }
        } else {
            mdns_sent = MDNS_LISTEN_SEND_OFFSETS.len();
        }
        if let Some(socket) = ssdp_socket.as_ref() {
            while ssdp_sent < SSDP_LISTEN_SEND_OFFSETS.len()
                && now >= started + SSDP_LISTEN_SEND_OFFSETS[ssdp_sent]
            {
                let _ = socket.send_to(m_search.as_bytes(), ssdp_multicast).await;
                ssdp_sent += 1;
            }
        } else {
            ssdp_sent = SSDP_LISTEN_SEND_OFFSETS.len();
        }

        let mdns_deadline = (mdns_sent < MDNS_LISTEN_SEND_OFFSETS.len())
            .then(|| started + MDNS_LISTEN_SEND_OFFSETS[mdns_sent]);
        let ssdp_deadline = (ssdp_sent < SSDP_LISTEN_SEND_OFFSETS.len())
            .then(|| started + SSDP_LISTEN_SEND_OFFSETS[ssdp_sent]);
        let mdns_sleep = async {
            match mdns_deadline {
                Some(deadline) => sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        let ssdp_sleep = async {
            match ssdp_deadline {
                Some(deadline) => sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            _ = &mut stop_rx => break,
            _ = mdns_sleep => {}
            _ = ssdp_sleep => {}
            result = recv_announcement(mdns_socket.as_ref(), &mut mdns_buffer) => {
                if let Ok((read, source)) = result {
                    if let IpAddr::V4(ip) = source.ip() {
                        if let Some(services) = parse_mdns_response(&mdns_buffer[..read]) {
                            heard.record_mdns(ip, services);
                        }
                    }
                } else {
                    sleep(Duration::from_millis(10)).await;
                }
            }
            result = recv_announcement(ssdp_socket.as_ref(), &mut ssdp_buffer) => {
                if let Ok((read, source)) = result {
                    if let IpAddr::V4(ip) = source.ip() {
                        if let Some(location) = parse_ssdp_location(&ssdp_buffer[..read], ip) {
                            heard.record_ssdp(ip, location);
                        }
                    }
                } else {
                    sleep(Duration::from_millis(10)).await;
                }
            }
        }
    }

    heard
}

/// Reads the workstation name from a NetBIOS node status response.
pub(crate) fn parse_nbstat_response(data: &[u8]) -> Option<String> {
    if data.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if (flags & 0x8000) == 0 {
        return None;
    }
    let question_count = u16::from_be_bytes([data[4], data[5]]) as usize;
    let answer_count = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..question_count.min(8) {
        let (_, next) = parse_dns_name(data, offset)?;
        offset = next;
        if offset + 4 > data.len() {
            return None;
        }
        offset += 4;
    }

    for _ in 0..answer_count.min(8) {
        if offset >= data.len() {
            break;
        }
        let (_, next) = parse_dns_name(data, offset)?;
        offset = next;
        if offset + 10 > data.len() {
            break;
        }
        let record_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let rdlength = u16::from_be_bytes([data[offset + 8], data[offset + 9]]) as usize;
        offset += 10;
        let end = offset.checked_add(rdlength)?;
        if end > data.len() {
            break;
        }
        if record_type == 0x0021 && rdlength >= 1 {
            let count = (data[offset] as usize).min(32);
            let mut best: Option<String> = None;
            for index in 0..count {
                let entry = offset + 1 + index * 18;
                if entry + 18 > end {
                    break;
                }
                let suffix = data[entry + 15];
                let entry_flags = u16::from_be_bytes([data[entry + 16], data[entry + 17]]);
                if entry_flags & 0x8000 != 0 {
                    continue;
                }
                if suffix != 0x00 && suffix != 0x20 {
                    continue;
                }
                let raw = &data[entry..entry + 15];
                let trimmed = raw
                    .iter()
                    .take_while(|byte| **byte != 0)
                    .copied()
                    .collect::<Vec<u8>>();
                let text = String::from_utf8_lossy(&trimmed);
                let Some(name) = sanitize_device_name(text.trim()) else {
                    continue;
                };
                if name == "*" || name.starts_with("__MSBROWSE") {
                    continue;
                }
                if suffix == 0x00 {
                    return Some(name);
                }
                best.get_or_insert(name);
            }
            if best.is_some() {
                return best;
            }
        }
        offset = end;
    }
    None
}

/// Asks a host for its NetBIOS workstation name (UDP 137, NBSTAT).
pub(crate) async fn query_netbios_name(ip: Ipv4Addr, wait: Duration) -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket
        .connect(SocketAddr::new(IpAddr::V4(ip), 137))
        .await
        .ok()?;
    let query = build_nbstat_query();
    let mut buffer = vec![0u8; 1024];
    // Datagrams get lost: ask a second time when half of the wait is over.
    for _ in 0..2 {
        socket.send(&query).await.ok()?;
        match timeout(wait.min(NETBIOS_TIMEOUT) / 2, socket.recv(&mut buffer)).await {
            Ok(Ok(read)) => return parse_nbstat_response(&buffer[..read]),
            Ok(Err(_)) => return None,
            Err(_) => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_name(packet: &mut Vec<u8>, name: &str) {
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
    }

    fn header(questions: u16, answers: u16, additional: u16) -> Vec<u8> {
        let mut packet = vec![0x00, 0x00, 0x84, 0x00];
        packet.extend_from_slice(&questions.to_be_bytes());
        packet.extend_from_slice(&answers.to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.extend_from_slice(&additional.to_be_bytes());
        packet
    }

    fn txt(entries: &[&str]) -> Vec<u8> {
        let mut data = Vec::new();
        for entry in entries {
            data.push(entry.len() as u8);
            data.extend_from_slice(entry.as_bytes());
        }
        data
    }

    fn record(name: &str, record_type: u16, rdata: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_name(&mut out, name);
        out.extend_from_slice(&record_type.to_be_bytes());
        out.extend_from_slice(&0x8001u16.to_be_bytes());
        out.extend_from_slice(&120u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    #[test]
    fn rejects_an_oversized_question_section_before_reading_answers() {
        let mut packet = header(MAX_MDNS_RECORDS as u16 + 1, 1, 0);
        for _ in 0..=MAX_MDNS_RECORDS {
            encode_name(&mut packet, "_ipp._tcp.local");
            packet.extend_from_slice(&[0, 12, 0, 1]);
        }
        let mut ptr = Vec::new();
        encode_name(&mut ptr, "Office._ipp._tcp.local");
        packet.extend_from_slice(&record("_ipp._tcp.local", 12, &ptr));
        assert!(parse_mdns_response(&packet).is_none());
    }

    #[test]
    fn ptr_does_not_read_an_instance_from_the_next_record() {
        let mut packet = header(0, 2, 0);
        packet.extend_from_slice(&record("_ipp._tcp.local", 12, &[]));
        packet.extend_from_slice(&record("Printer._ipp._tcp.local", 1, &[192, 0, 2, 1]));
        assert!(parse_mdns_response(&packet).unwrap().is_empty());
    }

    #[test]
    fn mdns_skips_repeated_questions_and_reads_ptr_srv_txt() {
        // A legacy unicast reply repeats the questions, like a compliant
        // responder to an ephemeral source port. Only the answer records may
        // count.
        let question = "_ipp._tcp.local";
        let mut packet = header(1, 1, 2);
        encode_name(&mut packet, question);
        packet.extend_from_slice(&12u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());

        let mut ptr_data = Vec::new();
        encode_name(&mut ptr_data, "Office Laser Printer._ipp._tcp.local");
        packet.extend_from_slice(&record(question, 12, &ptr_data));

        let mut srv_data = vec![0, 0, 0, 0];
        srv_data.extend_from_slice(&631u16.to_be_bytes());
        encode_name(&mut srv_data, "printer.local");
        packet.extend_from_slice(&record(
            "Office Laser Printer._ipp._tcp.local",
            33,
            &srv_data,
        ));
        packet.extend_from_slice(&record(
            "Office Laser Printer._ipp._tcp.local",
            16,
            &txt(&["ty=Example Laser 2350", "note=Upstairs"]),
        ));

        let services = parse_mdns_response(&packet).expect("parsed packet");
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].service_type, "_ipp._tcp");
        assert_eq!(
            services[0].service_name.as_deref(),
            Some("Office Laser Printer")
        );
        assert_eq!(services[0].port, Some(631));
        assert_eq!(
            services[0].properties.get("ty").map(String::as_str),
            Some("Example Laser 2350")
        );
        assert_eq!(
            mdns_display_name(&services).as_deref(),
            Some("Office Laser Printer")
        );
        assert_eq!(mdns_model(&services).as_deref(), Some("Example Laser 2350"));
    }

    #[test]
    fn mdns_reads_cast_friendly_name_and_model_from_txt() {
        let mut packet = header(0, 1, 1);
        let mut ptr_data = Vec::new();
        encode_name(&mut ptr_data, "Example-Cast-1f2e3d._googlecast._tcp.local");
        packet.extend_from_slice(&record("_googlecast._tcp.local", 12, &ptr_data));
        packet.extend_from_slice(&record(
            "Example-Cast-1f2e3d._googlecast._tcp.local",
            16,
            &txt(&["fn=Living Room TV", "md=Chromecast"]),
        ));

        let services = parse_mdns_response(&packet).expect("parsed");
        assert_eq!(
            mdns_display_name(&services).as_deref(),
            Some("Living Room TV")
        );
        assert_eq!(mdns_model(&services).as_deref(), Some("Chromecast"));
    }

    #[test]
    fn mdns_maps_apple_model_identifiers() {
        assert_eq!(friendly_model("MacBookPro18,3"), "MacBook Pro");
        assert_eq!(friendly_model("AppleTV14,1"), "Apple TV");
        assert_eq!(friendly_model("iPhone15,2"), "iPhone");
        assert_eq!(friendly_model("Mac16,10"), "Mac (Mac16,10)");
        assert_eq!(friendly_model("RackMac"), "RackMac");
    }

    #[test]
    fn mdns_strips_raop_mac_prefix() {
        assert_eq!(
            instance_label("D0034B102019@Living Room._raop._tcp.local", "_raop._tcp").as_deref(),
            Some("Living Room")
        );
    }

    #[test]
    fn mdns_sanitizes_hostile_instance_names_and_survives_pointer_loops() {
        let mut packet = header(0, 1, 0);
        let mut ptr_data = Vec::new();
        encode_name(
            &mut ptr_data,
            "<img src=x onerror=alert(1)> \u{202E}gnp.exe._http._tcp.local",
        );
        packet.extend_from_slice(&record("_http._tcp.local", 12, &ptr_data));
        let services = parse_mdns_response(&packet).expect("parsed");
        let name = services[0].service_name.as_deref().unwrap();
        assert!(!name.contains('<'));
        assert!(!name.contains('\u{202E}'));
        assert!(!name.contains('\n'));
        assert!(name.chars().count() <= MAX_DEVICE_NAME_CHARS);
        assert_eq!(
            sanitize_device_name("  one\n\ttwo\u{202E}  three  ").as_deref(),
            Some("one two three")
        );

        let mut loop_packet = header(0, 1, 0);
        loop_packet.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0, 0, 0, 120, 0, 2]);
        loop_packet.extend_from_slice(&[0xC0, 0x0C]);
        assert!(parse_mdns_response(&loop_packet).is_none());
    }

    #[test]
    fn extract_service_type_keeps_the_service_label() {
        assert_eq!(
            extract_service_type("_airplay._tcp.local").as_deref(),
            Some("_airplay._tcp")
        );
        assert_eq!(
            extract_service_type("Living Room._airplay._tcp.local").as_deref(),
            Some("_airplay._tcp")
        );
        assert_eq!(
            extract_service_type("_services._dns-sd._udp.local").as_deref(),
            Some("_dns-sd._udp")
        );
    }

    #[test]
    fn service_type_uses_the_rightmost_pair_even_in_mixed_case() {
        for (name, expected) in [
            ("Dr._x._tcp._SSH._TcP.local", Some("_ssh._tcp")),
            ("_universal._sub._ipp._tcp.local", Some("_ipp._tcp")),
            (
                "70-35-60-63.1 Kitchen._sleep-proxy._udp.local",
                Some("_sleep-proxy._udp"),
            ),
            ("laser_tcp.local", None),
            ("_tcp.local", None),
            ("_._tcp.local", None),
        ] {
            assert_eq!(extract_service_type(name).as_deref(), expected, "{name}");
        }
    }

    #[test]
    fn detected_name_precedence_is_mdns_upnp_netbios_dns_then_title() {
        let mdns = Some("Studio Mac".to_string());
        let upnp = Some("Home Router".to_string());
        let netbios = Some("DESK-7Q2".to_string());
        let existing = Some(("desk-7q2.home.arpa".to_string(), "reverse-dns".to_string()));
        let title = Some("Home Assistant".to_string());

        let pick = |m, u, n, e, t| pick_detected_name(m, u, n, e, t);
        assert_eq!(
            pick(
                mdns.clone(),
                upnp.clone(),
                netbios.clone(),
                existing.clone(),
                title.clone()
            ),
            Some(("Studio Mac".to_string(), "mdns".to_string()))
        );
        assert_eq!(
            pick(
                None,
                upnp.clone(),
                netbios.clone(),
                existing.clone(),
                title.clone()
            ),
            Some(("Home Router".to_string(), "upnp".to_string()))
        );
        assert_eq!(
            pick(None, None, netbios.clone(), existing.clone(), title.clone()),
            Some(("DESK-7Q2".to_string(), "netbios".to_string()))
        );
        assert_eq!(
            pick(None, None, None, existing.clone(), title.clone()),
            existing
        );
        assert_eq!(
            pick(None, None, None, None, title.clone()),
            Some(("Home Assistant".to_string(), "http-title".to_string()))
        );
        assert_eq!(pick(None, None, None, None, None), None);
    }

    #[test]
    fn sonos_and_avahi_names_drop_ids_and_brackets() {
        let services = vec![
            DiscoveredService {
                service_type: "_sonos._tcp".to_string(),
                service_name: Some("Sonos-5CAAFD102020@Kitchen".to_string()),
                port: None,
                properties: HashMap::new(),
            },
            DiscoveredService {
                service_type: "_spotify-connect._tcp".to_string(),
                service_name: Some("sonosRINCON_5CAAFD102020".to_string()),
                port: None,
                properties: HashMap::new(),
            },
        ];
        assert_eq!(mdns_display_name(&services).as_deref(), Some("Kitchen"));

        let only_id = vec![DiscoveredService {
            service_type: "_spotify-connect._tcp".to_string(),
            service_name: Some("sonosRINCON_5CAAFD102020".to_string()),
            port: None,
            properties: HashMap::new(),
        }];
        assert_eq!(mdns_display_name(&only_id), None);

        let guid = vec![DiscoveredService {
            service_type: "_spotify-connect._tcp".to_string(),
            service_name: Some("{5CAAFD10-2020-4030-8050-60708090A0B0}".to_string()),
            port: None,
            properties: HashMap::new(),
        }];
        assert_eq!(mdns_display_name(&guid), None);

        let avahi = vec![DiscoveredService {
            service_type: "_workstation._tcp".to_string(),
            service_name: Some("nas [00:11:32:10:20:10]".to_string()),
            port: None,
            properties: HashMap::new(),
        }];
        assert_eq!(mdns_display_name(&avahi).as_deref(), Some("nas"));

        assert!(!looks_like_identifier("Living Room"));
        assert!(looks_like_identifier("00:11:32:10:20:10"));
        assert!(looks_like_identifier("sonosRINCON_5CAAFD102020"));
    }

    #[test]
    fn apple_model_kind_tells_computers_mobiles_and_media_apart() {
        assert_eq!(apple_model_kind("MacBook Pro"), Some("Apple device"));
        assert_eq!(apple_model_kind("Mac (Mac16,10)"), Some("Apple device"));
        assert_eq!(apple_model_kind("iMac"), Some("Apple device"));
        assert_eq!(apple_model_kind("iPhone"), Some("Mobile device"));
        assert_eq!(apple_model_kind("iPad"), Some("Mobile device"));
        assert_eq!(apple_model_kind("Apple TV"), Some("Media device"));
        assert_eq!(apple_model_kind("HomePod"), Some("Media device"));
        assert_eq!(apple_model_kind("RackMac"), None);
    }

    #[test]
    fn common_page_titles_are_not_names() {
        for title in [
            "Login",
            "Sign in!",
            "Sign-In",
            "Home",
            "Index",
            "Welcome",
            "Dashboard",
            "Status",
            "Loading…",
            "Please wait",
            "Redirecting…",
            "Web Interface",
            "Setup",
            "Error",
        ] {
            assert_eq!(
                parse_html_title(&format!("<title>{}</title>", title)),
                None,
                "{title}"
            );
        }
        assert_eq!(
            parse_html_title("<title>Home Assistant</title>").as_deref(),
            Some("Home Assistant")
        );
    }

    #[test]
    fn heard_announcements_remember_at_most_1024_senders() {
        let mut heard = HeardAnnouncements::default();
        let service = |name: &str| DiscoveredService {
            service_type: "_smb._tcp".to_string(),
            service_name: Some(name.to_string()),
            port: Some(445),
            properties: HashMap::new(),
        };
        for index in 0..1_500u32 {
            let ip = Ipv4Addr::from(0x0A00_0001 + index);
            heard.record_mdns(ip, vec![service(&format!("Device {index}"))]);
            heard.record_ssdp(ip, format!("http://{ip}:80/desc.xml"));
        }
        assert_eq!(heard.mdns_services.len(), MAX_ANNOUNCEMENT_SENDERS);
        assert_eq!(heard.ssdp_locations.len(), MAX_ANNOUNCEMENT_SENDERS);
        let last = Ipv4Addr::from(0x0A00_0001 + 1_499);
        assert!(!heard.mdns_services.contains_key(&last));
        assert!(!heard.ssdp_locations.contains_key(&last));
        assert!(heard.senders.len() <= MAX_ANNOUNCEMENT_SENDERS);

        let first = Ipv4Addr::from(0x0A00_0001);
        heard.record_mdns(
            first,
            (0..20)
                .map(|index| service(&format!("Extra {index}")))
                .collect(),
        );
        assert!(heard.mdns_services[&first].len() <= MAX_MDNS_SERVICES_PER_HOST);
    }

    #[tokio::test]
    async fn stopping_listener_ends_its_task_without_waiting() {
        let started = Instant::now();
        let listener = start_announcement_listener(Ipv4Addr::LOCALHOST).expect("listener starts");
        let _heard = tokio::time::timeout(Duration::from_secs(1), listener.stop_now())
            .await
            .expect("listener stops promptly");
        assert!(started.elapsed() < Duration::from_millis(900));
    }

    #[tokio::test]
    async fn dropping_listener_aborts_its_task_and_socket() {
        let listener = start_announcement_listener(Ipv4Addr::LOCALHOST).expect("listener starts");
        let alive = listener.alive.clone();
        drop(listener);
        for _ in 0..100 {
            if alive.strong_count() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(alive.strong_count(), 0, "listener task survived its drop");
    }

    #[tokio::test]
    async fn finishing_listener_listens_at_least_1_3_seconds() {
        let started = Instant::now();
        let listener = start_announcement_listener(Ipv4Addr::LOCALHOST).expect("listener starts");
        let _heard = listener.finish().await;
        assert!(started.elapsed() >= ANNOUNCEMENT_MIN_LISTEN);
    }

    #[test]
    fn login_words_are_cut_from_page_title_edges_before_generic_check() {
        for (title, expected) in [
            ("Router Login", None),
            ("Synology DS920 - Login", Some("Synology DS920")),
            ("Synology (DS920) - Login", Some("Synology (DS920)")),
            (
                "Willkommen bei Müller & Co. | Login",
                Some("Willkommen bei Müller & Co."),
            ),
            ("Login", None),
            ("Login | Synology DS920", Some("Synology DS920")),
            ("Sign in - FRITZ!Box", Some("FRITZ!Box")),
            ("FRITZ!Box Anmeldung", Some("FRITZ!Box")),
            ("Anmeldung: FRITZ!Box", Some("FRITZ!Box")),
            ("Log in - Synology DS920", Some("Synology DS920")),
            ("Router", None),
            ("Gateway", None),
            ("Welcome", None),
            ("Willkommen", None),
        ] {
            assert_eq!(
                parse_html_title(&format!("<title>{}</title>", title)).as_deref(),
                expected,
                "{title}"
            );
        }
    }

    #[test]
    fn response_body_reads_cut_multibyte_pages_and_latin1() {
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>\xe5\x8f\xb0\xe6\x89\x80</title>".to_vec();
        // Cut in the middle of a three-byte character after the title.
        response.extend_from_slice(&[0xE3, 0x81]);
        let body = response_body(&response).expect("lossy body");
        assert_eq!(parse_html_title(&body).as_deref(), Some("\u{53f0}\u{6240}"));

        let latin1 = b"HTTP/1.1 200 OK\r\n\r\n<title>Caf\xe9</title>";
        let body = response_body(latin1).expect("latin-1 body");
        assert!(parse_html_title(&body).is_some());
    }

    #[test]
    fn upnp_switch_needs_network_words() {
        let wemo = UpnpDescription {
            friendly_name: Some("WeMo Switch".to_string()),
            model_name: Some("WeMo Switch".to_string()),
            manufacturer: Some("Belkin".to_string()),
        };
        assert_eq!(kind_from_upnp(&wemo), None);

        for model in ["Managed Ethernet Switch", "Gigabit Switch", "PoE Switch"] {
            let switch = UpnpDescription {
                friendly_name: Some(model.to_string()),
                model_name: Some(model.to_string()),
                manufacturer: None,
            };
            assert_eq!(kind_from_upnp(&switch), Some("Network device"), "{model}");
        }
    }

    #[test]
    fn netbios_query_asks_for_the_wildcard_name_in_first_level_encoding() {
        let query = build_nbstat_query();
        assert_eq!(query.len(), 50);
        assert_eq!(query[2..12], [0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(query[12], 32);
        // "*" and fifteen zero bytes.
        assert_eq!(
            query[13..45],
            *["CK".to_string(), "AA".repeat(15)].concat().as_bytes()
        );
        assert_eq!(query[45..], [0, 0x00, 0x21, 0x00, 0x01]);
    }

    #[test]
    fn netbios_parses_workstation_name_and_skips_groups() {
        let mut response = vec![0x12, 0x34, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        response.extend_from_slice(&[0x20]);
        response.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        response.push(0);
        response.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0]);
        let mut names = Vec::new();
        names.push(3u8);
        for (name, kind, flags) in [
            ("DESK-7Q2", 0x00u8, 0x0400u16),
            ("DESK-7Q2", 0x20u8, 0x0400u16),
            ("HOMEGROUP", 0x00u8, 0x8400u16),
        ] {
            let mut raw = [b' '; 15];
            raw[..name.len()].copy_from_slice(name.as_bytes());
            names.extend_from_slice(&raw);
            names.push(kind);
            names.extend_from_slice(&flags.to_be_bytes());
        }
        response.extend_from_slice(&(names.len() as u16).to_be_bytes());
        response.extend_from_slice(&names);

        assert_eq!(
            parse_nbstat_response(&response).as_deref(),
            Some("DESK-7Q2")
        );
    }

    #[test]
    fn unclosed_upnp_tags_return_quickly() {
        let body = "<friendlyName>".repeat(1_000_000 / "<friendlyName>".len());
        let started = std::time::Instant::now();
        let description = parse_upnp_description(&body);
        assert!(description.friendly_name.is_none());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "unclosed tags took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn upnp_description_extracts_fields_and_refuses_other_hosts() {
        let xml = "<root><device><friendlyName>Home &amp; Router</friendlyName><manufacturer>Example Networks</manufacturer><modelName>Router 7590</modelName></device></root>";
        let description = parse_upnp_description(xml);
        assert_eq!(description.friendly_name.as_deref(), Some("Home & Router"));
        assert_eq!(
            description.manufacturer.as_deref(),
            Some("Example Networks")
        );
        assert_eq!(description.model_name.as_deref(), Some("Router 7590"));
        assert_eq!(kind_from_upnp(&description), Some("Network device"));

        let source = Ipv4Addr::new(10, 77, 0, 1);
        let ssdp = b"HTTP/1.1 200 OK\r\nLOCATION: http://10.77.0.1:49152/desc.xml\r\nST: upnp:rootdevice\r\n\r\n";
        assert_eq!(
            parse_ssdp_location(ssdp, source).as_deref(),
            Some("http://10.77.0.1:49152/desc.xml")
        );
        let foreign = b"HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.9:80/desc.xml\r\n\r\n";
        assert!(parse_ssdp_location(foreign, source).is_none());
    }

    #[test]
    fn html_title_is_sanitized_and_bounded() {
        assert_eq!(
            parse_html_title("<html><head><TITLE> IP &amp; Camera </TITLE></head>").as_deref(),
            Some("IP & Camera")
        );
        assert!(parse_html_title("<html><title>Untitled</title></html>").is_none());
        let hostile = format!("<title>{}</title>", "<b>".repeat(200));
        let title = parse_html_title(&hostile).expect("title");
        assert!(!title.contains('<'));
        assert!(title.chars().count() <= MAX_DEVICE_NAME_CHARS);
    }
}
