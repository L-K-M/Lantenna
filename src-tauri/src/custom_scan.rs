//! User-entered scan targets and ports: one parser for the dialog, the
//! scanner and stored options, so every error names the part at fault.

use crate::models::{Host, ScanResult};
use crate::scanner::normalize_mac;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::net::Ipv4Addr;
use std::str::FromStr;

pub const MAX_CUSTOM_ADDRESSES: usize = 4096;
pub const MAX_CUSTOM_PORTS: usize = 1024;

const OWN_NETWORK: &str = "Lantenna looks at your own network.";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CustomScanInput {
    #[serde(default)]
    pub addresses: Option<String>,
    #[serde(default)]
    pub ports: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CustomScanError {
    /// Which dialog field the message belongs to: "addresses" or "ports".
    pub field: String,
    pub message: String,
}

impl CustomScanError {
    pub fn new(field: &str, error: anyhow::Error) -> Self {
        Self {
            field: field.to_string(),
            message: error.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomScanSummary {
    /// Number of addresses in the range, or None when the interface's
    /// network is used.
    pub addresses: Option<usize>,
    /// Number of ports, or None when the depth's profile is used.
    pub ports: Option<usize>,
    /// Parsed addresses grouped into contiguous inclusive ranges, or
    /// None when the whole interface network is meant.
    #[serde(default)]
    pub ranges: Option<Vec<(Ipv4Addr, Ipv4Addr)>>,
}

/// Groups sorted addresses into contiguous inclusive ranges.
pub fn address_ranges(addresses: &[Ipv4Addr]) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let mut sorted = addresses.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut ranges: Vec<(Ipv4Addr, Ipv4Addr)> = Vec::new();
    for ip in sorted {
        if let Some((_, last)) = ranges.last_mut() {
            if u32::from(*last).checked_add(1) == Some(u32::from(ip)) {
                *last = ip;
                continue;
            }
        }
        ranges.push((ip, ip));
    }
    ranges
}

/// Trimmed text, with an empty field meaning "use the default".
pub fn non_empty(input: Option<&str>) -> Option<&str> {
    input.map(str::trim).filter(|text| !text.is_empty())
}

pub fn parse_address_option(input: Option<&str>) -> Result<Option<Vec<Ipv4Addr>>> {
    match non_empty(input) {
        Some(text) => parse_addresses(text).map(Some),
        None => Ok(None),
    }
}

pub fn parse_port_option(input: Option<&str>) -> Result<Option<Vec<u16>>> {
    match non_empty(input) {
        Some(text) => parse_ports(text).map(Some),
        None => Ok(None),
    }
}

fn host_mac(host: &Host) -> Option<String> {
    let mac = normalize_mac(host.fingerprint.as_ref()?.mac_address.as_deref()?)?;
    let first = u8::from_str_radix(&mac[..2], 16).ok()?;
    (first & 1 == 0 && mac != "00:00:00:00:00:00").then_some(mac)
}

/// The hosts to store after a scan: the newly found hosts plus the hosts
/// of the previous stored scan whose addresses were outside this scan's
/// custom target. Hosts inside the target that were not found are gone.
/// A kept host whose normalised MAC address belongs to a host this scan
/// found has moved and is dropped, unless the previous list already had
/// that MAC address at two or more addresses (one device with several
/// addresses).
pub fn merge_hosts_with_previous_scan(
    scanned: &[Host],
    previous: Option<&ScanResult>,
    target_ips: &[String],
) -> Vec<Host> {
    let Some(previous) = previous else {
        return scanned.to_vec();
    };

    let targets = target_ips
        .iter()
        .map(String::as_str)
        .collect::<HashSet<&str>>();
    let present = scanned
        .iter()
        .map(|host| host.ip.as_str())
        .collect::<HashSet<&str>>();
    let scanned_macs = scanned.iter().filter_map(host_mac).collect::<HashSet<_>>();
    let mut previous_mac_ips: std::collections::HashMap<String, HashSet<&str>> =
        std::collections::HashMap::new();
    for host in &previous.hosts {
        if let Some(mac) = host_mac(host) {
            previous_mac_ips
                .entry(mac)
                .or_default()
                .insert(host.ip.as_str());
        }
    }

    let mut hosts = scanned.to_vec();
    for host in &previous.hosts {
        if targets.contains(host.ip.as_str()) || present.contains(host.ip.as_str()) {
            continue;
        }
        if let Some(mac) = host_mac(host) {
            let multi_address = previous_mac_ips
                .get(&mac)
                .map(|ips| ips.len() >= 2)
                .unwrap_or(false);
            if scanned_macs.contains(&mac) && !multi_address {
                continue;
            }
        }
        hosts.push(host.clone());
    }
    hosts.sort_by_key(|host| {
        Ipv4Addr::from_str(&host.ip)
            .map(u32::from)
            .unwrap_or(u32::MAX)
    });
    hosts
}

/// The private block containing `ip`, if any: Lantenna only looks at these.
fn local_block(ip: Ipv4Addr) -> Option<(u32, u32)> {
    let value = u32::from(ip);
    let block = |prefix: u32| {
        let mask = u32::MAX << (32 - prefix);
        let start = value & mask;
        (start, start | !mask)
    };

    let [a, b, _, _] = ip.octets();
    if a == 10 {
        Some(block(8))
    } else if a == 172 && (16..=31).contains(&b) {
        Some(block(12))
    } else if (a == 192 && b == 168) || (a == 169 && b == 254) {
        Some(block(16))
    } else if a == 100 && (64..=127).contains(&b) {
        Some(block(10))
    } else {
        None
    }
}

/// The private address ranges Lantenna is allowed to look at.
pub fn is_local_network_address(ip: Ipv4Addr) -> bool {
    local_block(ip).is_some()
}

fn parse_ipv4(text: &str) -> Result<Ipv4Addr> {
    text.parse::<Ipv4Addr>()
        .map_err(|_| anyhow::anyhow!("{} is not an address", text))
}

fn u32_of(ip: Ipv4Addr) -> u32 {
    u32::from(ip)
}

fn ip_of(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(raw)
}

fn checked_private(ip: Ipv4Addr, part: &str, range: bool) -> Result<()> {
    if is_local_network_address(ip) {
        return Ok(());
    }

    if range {
        bail!("{} is not a private range. {}", part, OWN_NETWORK);
    }
    bail!("{} is not a private address. {}", part, OWN_NETWORK);
}

fn parse_cidr(part: &str) -> Result<Vec<Ipv4Addr>> {
    let (address_text, prefix_text) = part
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("{} is not an address range", part))?;
    let address = parse_ipv4(address_text)?;
    if prefix_text.is_empty() || !prefix_text.bytes().all(|b| b.is_ascii_digit()) {
        bail!("{} is not an address range", part);
    }
    let prefix: u32 = prefix_text
        .parse()
        .map_err(|_| anyhow::anyhow!("{} is not an address range", part))?;
    if prefix > 32 {
        bail!("{} is not an address range", part);
    }

    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = u32_of(address) & mask;
    let broadcast = network | !mask;

    let (first, last) = match prefix {
        32 => (network, network),
        31 => (network, broadcast),
        _ => (network.saturating_add(1), broadcast.saturating_sub(1)),
    };
    if first > last {
        bail!("No addresses in {}", part);
    }

    checked_private(ip_of(network), part, true)?;
    checked_private(ip_of(broadcast), part, true)?;
    let count = (last - first + 1) as usize;
    if count > MAX_CUSTOM_ADDRESSES {
        bail!(
            "At most {} addresses can be scanned at once",
            MAX_CUSTOM_ADDRESSES
        );
    }

    let mut addresses = Vec::with_capacity(count);
    for raw in first..=last {
        let ip = ip_of(raw);
        checked_private(ip, part, true)?;
        addresses.push(ip);
    }
    Ok(addresses)
}

fn parse_range(part: &str) -> Result<Vec<Ipv4Addr>> {
    let (start_text, end_text) = part
        .split_once('-')
        .ok_or_else(|| anyhow::anyhow!("{} is not an address range", part))?;
    if end_text.contains('-') {
        bail!("{} is not an address range", part);
    }

    let start = parse_ipv4(start_text)?;
    let end = if end_text.contains('.') {
        parse_ipv4(end_text)?
    } else if end_text.bytes().all(|b| b.is_ascii_digit()) {
        let octet: u32 = end_text
            .parse()
            .map_err(|_| anyhow::anyhow!("{} is not an address range", part))?;
        if octet > 255 {
            bail!("{} is not an address range", part);
        }
        let [a, b, c, _] = start.octets();
        Ipv4Addr::new(a, b, c, octet as u8)
    } else {
        bail!("{} is not an address range", part);
    };

    let start_raw = u32_of(start);
    let end_raw = u32_of(end);
    if start_raw > end_raw {
        bail!("{} starts after it ends", part);
    }

    checked_private(start, part, true)?;
    checked_private(end, part, true)?;
    if local_block(start) != local_block(end) {
        bail!("{} is not a private range. {}", part, OWN_NETWORK);
    }
    let count = (end_raw - start_raw + 1) as usize;
    if count > MAX_CUSTOM_ADDRESSES {
        bail!(
            "At most {} addresses can be scanned at once",
            MAX_CUSTOM_ADDRESSES
        );
    }

    let mut addresses = Vec::with_capacity(count);
    for raw in start_raw..=end_raw {
        let ip = ip_of(raw);
        checked_private(ip, part, true)?;
        addresses.push(ip);
    }
    Ok(addresses)
}

fn parse_address_part(part: &str) -> Result<Vec<Ipv4Addr>> {
    if part.contains('/') {
        return parse_cidr(part);
    }
    if part.contains('-') {
        return parse_range(part);
    }

    let ip = parse_ipv4(part)?;
    checked_private(ip, part, false)?;
    Ok(vec![ip])
}

/// Parses comma-separated CIDR blocks, inclusive ranges, and single
/// private IPv4 addresses, deduplicated and in address order.
pub fn parse_addresses(input: &str) -> Result<Vec<Ipv4Addr>> {
    let text = input.trim();
    if text.is_empty() {
        bail!("Enter at least one address or range");
    }

    let mut requested = 0usize;
    let mut unique = BTreeSet::new();
    for raw in text.split(',') {
        let part = raw.trim();
        if part.is_empty() {
            bail!("Enter an address or range between commas");
        }
        let addresses = parse_address_part(part)?;
        requested = requested.saturating_add(addresses.len());
        if requested > MAX_CUSTOM_ADDRESSES {
            bail!(
                "At most {} addresses can be scanned at once",
                MAX_CUSTOM_ADDRESSES
            );
        }
        unique.extend(addresses);
    }

    Ok(unique.into_iter().collect())
}

fn parse_port(token: &str) -> Result<u16> {
    let port: u32 = token
        .parse()
        .map_err(|_| anyhow::anyhow!("{} is not a port", token))?;
    if !(1..=65535).contains(&port) {
        bail!("{} is not a port", token);
    }
    Ok(port as u16)
}

/// Parses comma- or space-separated port numbers and inclusive
/// `first-last` ranges, deduplicated and in port order.
pub fn parse_ports(input: &str) -> Result<Vec<u16>> {
    let text = input.trim();
    if text.is_empty() {
        bail!("Enter at least one port");
    }

    let mut requested = 0usize;
    let mut unique = BTreeSet::new();
    for token in text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|token| !token.is_empty())
    {
        let (first, last) = if let Some((first_text, last_text)) = token.split_once('-') {
            if last_text.contains('-') {
                bail!("{} is not a port range", token);
            }
            (parse_port(first_text)?, parse_port(last_text)?)
        } else {
            let port = parse_port(token)?;
            (port, port)
        };

        if first > last {
            bail!("{} starts after it ends", token);
        }

        let count = (last - first + 1) as usize;
        requested = requested.saturating_add(count);
        if requested > MAX_CUSTOM_PORTS {
            bail!("At most {} ports can be scanned at once", MAX_CUSTOM_PORTS);
        }
        unique.extend(first..=last);
    }

    if unique.is_empty() {
        bail!("Enter at least one port");
    }
    Ok(unique.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addrs(text: &str) -> Vec<Ipv4Addr> {
        parse_addresses(text).unwrap()
    }

    #[test]
    fn parses_all_address_forms_and_sorts_unique_results() {
        assert_eq!(
            addrs("192.168.1.10, 192.168.1.12-14, 192.168.1.20-192.168.1.22, 192.168.1.10"),
            vec![
                "192.168.1.10".parse::<Ipv4Addr>().unwrap(),
                "192.168.1.12".parse::<Ipv4Addr>().unwrap(),
                "192.168.1.13".parse::<Ipv4Addr>().unwrap(),
                "192.168.1.14".parse::<Ipv4Addr>().unwrap(),
                "192.168.1.20".parse::<Ipv4Addr>().unwrap(),
                "192.168.1.21".parse::<Ipv4Addr>().unwrap(),
                "192.168.1.22".parse::<Ipv4Addr>().unwrap(),
            ]
        );
        assert_eq!(addrs("192.168.1.0/30").len(), 2);
        assert_eq!(
            addrs("192.168.1.1/32"),
            vec!["192.168.1.1".parse::<Ipv4Addr>().unwrap()]
        );
        assert_eq!(addrs("192.168.1.0/31").len(), 2);
        assert_eq!(
            addrs("192.168.1.0/30")[0],
            "192.168.1.1".parse::<Ipv4Addr>().unwrap()
        );
    }

    #[test]
    fn accepts_every_own_network_range() {
        for text in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.254",
        ] {
            assert!(parse_addresses(text).is_ok(), "{text}");
        }
    }

    #[test]
    fn rejects_public_addresses_and_ranges_with_a_reason() {
        for text in [
            "8.8.8.8",
            "172.15.0.1",
            "172.32.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "127.0.0.1",
        ] {
            let error = parse_addresses(text).unwrap_err().to_string();
            assert!(error.contains(text), "{error}");
            assert!(error.contains(OWN_NETWORK), "{error}");
        }
        let error = parse_addresses("10.0.0.1-192.168.1.1")
            .unwrap_err()
            .to_string();
        assert!(error.contains(OWN_NETWORK), "{error}");
        let error = parse_addresses("8.8.8.0/30").unwrap_err().to_string();
        assert!(error.contains("8.8.8.0/30"), "{error}");
        assert!(error.contains(OWN_NETWORK), "{error}");
    }

    #[test]
    fn names_the_bad_address_part() {
        let error = parse_addresses("192.168.1.300").unwrap_err().to_string();
        assert_eq!(error, "192.168.1.300 is not an address");
        let error = parse_addresses("192.168.1.10, 192.168.1.300")
            .unwrap_err()
            .to_string();
        assert_eq!(error, "192.168.1.300 is not an address");
        let error = parse_addresses("192.168.1.10-192.168.1.300")
            .unwrap_err()
            .to_string();
        assert!(error.contains("192.168.1.300"), "{error}");
        let error = parse_addresses("192.168.1.10-300").unwrap_err().to_string();
        assert!(error.contains("192.168.1.10-300"), "{error}");
        let error = parse_addresses("192.168.1.10/33").unwrap_err().to_string();
        assert!(error.contains("192.168.1.10/33"), "{error}");
        let error = parse_addresses("192.168.1.50-10").unwrap_err().to_string();
        assert!(error.contains("192.168.1.50-10"), "{error}");
    }

    #[test]
    fn enforces_the_address_limit_on_each_form_and_together() {
        assert_eq!(addrs("10.0.0.0/20").len(), 4094);
        assert!(parse_addresses("10.0.0.0/19")
            .unwrap_err()
            .to_string()
            .contains("4096"));
        assert_eq!(addrs("10.0.0.1-10.0.15.255").len(), 4095);
        assert!(parse_addresses("10.0.0.1-10.0.16.1")
            .unwrap_err()
            .to_string()
            .contains("4096"));
        assert_eq!(
            addrs("10.0.0.1-10.0.7.255, 10.0.8.1-10.0.15.255").len(),
            4094
        );
        let error = parse_addresses("10.0.0.1-10.0.8.0, 10.0.8.1-10.0.16.1")
            .unwrap_err()
            .to_string();
        assert!(error.contains("4096"), "{error}");
    }

    #[test]
    fn parses_port_lists_and_ranges_and_limits_them() {
        assert_eq!(parse_ports("22, 80, 8000-8100").unwrap().len(), 103);
        assert_eq!(parse_ports("80 22 80").unwrap(), vec![22, 80]);
        assert_eq!(parse_ports("1, 65535").unwrap(), vec![1, 65535]);
        assert_eq!(parse_ports("1-1024").unwrap().len(), 1024);
        let error = parse_ports("1-1025").unwrap_err().to_string();
        assert!(error.contains("1024"), "{error}");
        let error = parse_ports("1-1000, 1001-1025").unwrap_err().to_string();
        assert!(error.contains("1024"), "{error}");
    }

    #[test]
    fn port_errors_name_the_part() {
        for (text, part) in [
            ("70000", "70000"),
            ("0", "0"),
            ("22, 80x", "80x"),
            ("8000-7000", "8000-7000"),
            ("8000-70000", "70000"),
            ("8000-8100-9000", "8000-8100-9000"),
        ] {
            let error = parse_ports(text).unwrap_err().to_string();
            assert!(error.contains(part), "{text}: {error}");
        }
    }

    #[test]
    fn options_without_custom_fields_load_as_defaults() {
        let options: crate::models::ScanOptions = serde_json::from_str(
            r#"{
                "interface_name": "en0",
                "subnet": "192.168.1.0/24",
                "port_profile": "standard",
                "discovery_mode": "hybrid",
                "timeout_ms": 450,
                "max_hosts": 254
            }"#,
        )
        .unwrap();
        assert_eq!(options.custom_addresses, None);
        assert_eq!(options.custom_ports, None);

        let result: crate::models::ScanResult = serde_json::from_str(
            r#"{
                "started_at": "2026-01-01T00:00:00Z",
                "completed_at": "2026-01-01T00:01:00Z",
                "hosts": [],
                "options": {
                    "interface_name": "en0",
                    "subnet": "192.168.1.0/24",
                    "port_profile": "standard",
                    "discovery_mode": "hybrid",
                    "timeout_ms": 450,
                    "max_hosts": 254
                }
            }"#,
        )
        .unwrap();
        assert!(result.target_ips.is_empty());
    }

    fn host(ip: &str, name: &str) -> Host {
        Host {
            ip: ip.to_string(),
            name: Some(name.to_string()),
            name_source: None,
            dns_name: None,
            reachable: true,
            open_ports: Vec::new(),
            last_seen: String::new(),
            fingerprint: None,
            discovered_via: None,
            all_ports_checked: true,
        }
    }

    fn scan_result(hosts: Vec<Host>) -> ScanResult {
        ScanResult {
            started_at: String::new(),
            completed_at: None,
            cancelled: false,
            hosts,
            options: crate::models::ScanOptions {
                interface_name: "en0".to_string(),
                subnet: None,
                port_profile: crate::models::PortProfile::Quick,
                discovery_mode: crate::models::DiscoveryMode::Hybrid,
                timeout_ms: None,
                max_hosts: None,
                custom_addresses: Some("192.168.1.10-12".to_string()),
                custom_ports: None,
                online_lookups: true,
            },
            target_ips: vec![
                "192.168.1.10".to_string(),
                "192.168.1.11".to_string(),
                "192.168.1.12".to_string(),
            ],
        }
    }

    #[test]
    fn merging_keeps_only_previous_hosts_outside_the_custom_target() {
        let scanned = vec![host("192.168.1.10", "found-now")];
        let previous = scan_result(vec![
            host("192.168.1.10", "old-name"),
            host("192.168.1.11", "gone-inside"),
            host("192.168.1.57", "outside"),
        ]);

        // No previous stored scan: just the new hosts.
        let without_previous = merge_hosts_with_previous_scan(&scanned, None, &[]);
        assert_eq!(without_previous.len(), 1);
        assert_eq!(without_previous[0].ip, "192.168.1.10");

        let merged =
            merge_hosts_with_previous_scan(&scanned, Some(&previous), &previous.target_ips);
        let summary = merged
            .iter()
            .map(|host| (host.ip.as_str(), host.name.as_deref()))
            .collect::<Vec<_>>();
        assert_eq!(
            summary,
            vec![
                ("192.168.1.10", Some("found-now")),
                ("192.168.1.57", Some("outside")),
            ]
        );
    }

    fn host_with_mac(ip: &str, name: &str, mac: &str) -> Host {
        let mut host = host(ip, name);
        host.fingerprint = Some(crate::models::DeviceFingerprint {
            mac_address: Some(mac.to_string()),
            oui: None,
            vendor: None,
            manufacturer: None,
            model_guess: None,
            device_type: None,
            os_guess: None,
            confidence: 50,
            sources: Vec::new(),
            notes: Vec::new(),
            discovered_services: Vec::new(),
            last_updated: String::new(),
        });
        host
    }

    #[test]
    fn placeholder_macs_do_not_identify_a_moved_device() {
        for mac in [
            "00:00:00:00:00:00",
            "FF:FF:FF:FF:FF:FF",
            "01:00:5E:00:00:01",
        ] {
            let previous = scan_result(vec![host_with_mac("192.168.1.57", "old", mac)]);
            let scanned = [host_with_mac("192.168.1.12", "new", mac)];
            let hosts = merge_hosts_with_previous_scan(&scanned, Some(&previous), &[]);
            assert_eq!(hosts.len(), 2, "{mac}");
        }
    }

    #[test]
    fn merging_drops_a_moved_mac_but_keeps_multi_address_macs_and_unknown_macs() {
        let scanned = vec![host_with_mac(
            "192.168.1.12",
            "phone-now",
            "AA:BB:CC:DD:EE:FF",
        )];

        // Moved: the previous .57 had the same MAC (written differently)
        // and the scanned .12 now has it; drop .57.
        let moved_previous = scan_result(vec![host_with_mac(
            "192.168.1.57",
            "phone-old",
            "aa-bb-cc-dd-ee-ff",
        )]);
        let moved = merge_hosts_with_previous_scan(
            &scanned,
            Some(&moved_previous),
            &moved_previous.target_ips,
        );
        assert_eq!(
            moved
                .iter()
                .map(|host| host.ip.as_str())
                .collect::<Vec<_>>(),
            vec!["192.168.1.12"]
        );

        // Two addresses for one MAC in the previous list: keep both rows.
        let multi_previous = scan_result(vec![
            host_with_mac("192.168.1.57", "repeater-a", "AA:BB:CC:DD:EE:FF"),
            host_with_mac("192.168.1.58", "repeater-b", "AA:BB:CC:DD:EE:FF"),
        ]);
        let multi = merge_hosts_with_previous_scan(
            &scanned,
            Some(&multi_previous),
            &multi_previous.target_ips,
        );
        assert_eq!(
            multi
                .iter()
                .map(|host| host.ip.as_str())
                .collect::<Vec<_>>(),
            vec!["192.168.1.12", "192.168.1.57", "192.168.1.58"]
        );

        // No known MAC: keep the kept host.
        let no_mac_previous = scan_result(vec![host("192.168.1.57", "unknown")]);
        let no_mac = merge_hosts_with_previous_scan(
            &scanned,
            Some(&no_mac_previous),
            &no_mac_previous.target_ips,
        );
        assert_eq!(
            no_mac
                .iter()
                .map(|host| host.ip.as_str())
                .collect::<Vec<_>>(),
            vec!["192.168.1.12", "192.168.1.57"]
        );
    }

    #[test]
    fn ranges_group_contiguous_addresses() {
        let addresses = parse_addresses("192.168.1.10-12, 192.168.1.14, 192.168.1.20-21").unwrap();
        assert_eq!(
            address_ranges(&addresses),
            vec![
                (
                    "192.168.1.10".parse::<Ipv4Addr>().unwrap(),
                    "192.168.1.12".parse::<Ipv4Addr>().unwrap()
                ),
                (
                    "192.168.1.14".parse::<Ipv4Addr>().unwrap(),
                    "192.168.1.14".parse::<Ipv4Addr>().unwrap()
                ),
                (
                    "192.168.1.20".parse::<Ipv4Addr>().unwrap(),
                    "192.168.1.21".parse::<Ipv4Addr>().unwrap()
                ),
            ]
        );
        assert!(address_ranges(&[]).is_empty());
    }

    #[test]
    fn empty_fields_mean_defaults() {
        assert_eq!(parse_address_option(None).unwrap(), None);
        assert_eq!(parse_address_option(Some("  ")).unwrap(), None);
        assert_eq!(parse_port_option(None).unwrap(), None);
        assert_eq!(parse_port_option(Some("")).unwrap(), None);
    }
}
