use crate::announce;
use crate::custom_scan;
use crate::models::{
    DeviceFingerprint, DiscoveryEvidence, DiscoveryMethod, DiscoveryMode, FingerbankResult, Host,
    NetworkInterface, PortInfo, PortProfile, ScanOptions, ScanPhase, ScanProgress, ScanResult,
};
use crate::storage::Storage;
use anyhow::{Context, Result};
use chrono::Utc;
use futures::{stream, StreamExt};
use if_addrs::{get_if_addrs, IfAddr};
use ipnet::Ipv4Net;
use ndb_oui::OuiDb;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(not(target_os = "linux"))]
use std::process::Command as StdCommand;
use std::str::FromStr;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, OnceLock,
};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::process::Command as TokioCommand;
use tokio::sync::{oneshot, Mutex, Semaphore};
use tokio::time::{sleep, timeout, Duration};

mod cancel;
mod icmp;
mod limits;

pub(crate) fn ensure_file_descriptor_limit() -> Option<u64> {
    limits::ensure()
}

/// Ports probed on every target address to find live hosts. A host is live
/// when any of them answers, open or refused. On the local subnet each probe
/// also makes the kernel ARP for the address, so hosts that silently drop the
/// SYNs still turn up in the ARP table read right after the sweep.
const DISCOVERY_PORTS: [u16; 5] = [22, 80, 443, 445, 62078];

/// A short extra-port list joins the discovery sweep, so a device that
/// only answers on one of those ports is still found. A longer list would
/// make sweeping every empty address expensive; it is kept for the port
/// phase on hosts that were found.
const MAX_EXTRA_SWEEP_PORTS: usize = 16;

/// The ports the first sweep probes for `extra_ports` (None means a
/// default scan). Up to 16 extra ports are added to `DISCOVERY_PORTS`;
/// longer lists sweep only `DISCOVERY_PORTS`.
fn discovery_sweep_ports(extra_ports: Option<&[u16]>) -> Vec<u16> {
    let mut ports = DISCOVERY_PORTS.to_vec();
    let Some(extra) = extra_ports else {
        return ports;
    };
    if extra.len() > MAX_EXTRA_SWEEP_PORTS {
        return ports;
    }
    for &port in extra {
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    ports
}

/// The chosen depth's ports plus any extra ports, sorted and unique.
fn scan_ports_for_profile(profile: &PortProfile, extra_ports: Option<&[u16]>) -> Vec<u16> {
    let mut ports = ports_for_profile(profile);
    if let Some(extra) = extra_ports {
        for &port in extra {
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
        ports.sort_unstable();
    }
    ports
}

const HOSTNAME_LOOKUP_TIMEOUT: Duration = Duration::from_millis(250);
const HOSTNAME_LOOKUP_CONCURRENCY: usize = 16;

fn available_workers() -> usize {
    std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(4)
}

fn host_concurrency_for_profile(profile: &PortProfile, workers: usize) -> usize {
    match profile {
        PortProfile::Quick => (workers * 3).clamp(12, 32),
        PortProfile::Standard => (workers * 2).clamp(8, 24),
        PortProfile::Deep => workers.clamp(4, 12),
    }
}

fn port_concurrency_for_profile(profile: &PortProfile, workers: usize) -> usize {
    match profile {
        PortProfile::Quick => 12,
        PortProfile::Standard => (workers * 2).clamp(12, 32),
        PortProfile::Deep => (workers * 4).clamp(24, 64),
    }
}

fn global_connection_limit_for_profile(profile: &PortProfile, workers: usize) -> usize {
    match profile {
        PortProfile::Quick => (workers * 16).clamp(64, 128),
        PortProfile::Standard => (workers * 12).clamp(48, 112),
        PortProfile::Deep => (workers * 8).clamp(32, 96),
    }
}

fn select_interface<'a>(
    interfaces: &'a [NetworkInterface],
    interface_name: &str,
    requested_subnet: Option<&str>,
) -> Result<&'a NetworkInterface> {
    let name_matches = interfaces
        .iter()
        .filter(|iface| iface.name == interface_name)
        .collect::<Vec<&NetworkInterface>>();

    if let Some(subnet) = requested_subnet {
        if let Some(exact_match) = name_matches
            .iter()
            .copied()
            .find(|iface| iface.subnet == subnet)
        {
            return Ok(exact_match);
        }
    }

    if let Some(first_name_match) = name_matches.first() {
        return Ok(*first_name_match);
    }

    if let Some(subnet) = requested_subnet {
        if let Some(subnet_match) = interfaces.iter().find(|iface| iface.subnet == subnet) {
            return Ok(subnet_match);
        }
    }

    anyhow::bail!("Interface '{}' not found", interface_name)
}

/// Spots to scan in a subnet: every usable address but this computer's own,
/// capped at `max_hosts`. `preferred_local_ip` is the address of the chosen
/// interface; when the subnet is wider than a /24 and has to be sampled, its
/// /24 comes first in the target list, in address order, followed by the
/// remaining slots sampled from the rest of the subnet in address order. A
/// /24 or narrower keeps plain address order.
fn build_scan_targets_for(
    network: Ipv4Net,
    excluded: &HashSet<Ipv4Addr>,
    preferred_local_ip: Option<Ipv4Addr>,
    max_hosts: usize,
) -> Vec<Ipv4Addr> {
    if max_hosts == 0 || network.prefix_len() >= 31 {
        return Vec::new();
    }

    let first_host = ipv4_to_u32(network.network()).saturating_add(1);
    let last_host = ipv4_to_u32(network.broadcast()).saturating_sub(1);

    if first_host > last_host {
        return Vec::new();
    }

    let total_hosts = (last_host - first_host + 1) as usize;
    let excluded_raw = sorted_excluded_in_range(first_host, last_host, excluded);
    let available_hosts = total_hosts.saturating_sub(excluded_raw.len());
    let target_count = max_hosts.min(available_hosts);

    if target_count == 0 {
        return Vec::new();
    }

    if target_count >= available_hosts {
        return (first_host..=last_host)
            .filter(|raw_ip| !excluded_raw.binary_search(raw_ip).is_ok())
            .map(Ipv4Addr::from)
            .collect();
    }

    let local_anchor =
        preferred_local_ip.filter(|anchor| network.prefix_len() < 24 && network.contains(anchor));

    if let Some(anchor) = local_anchor {
        let local_24 = Ipv4Addr::from(ipv4_to_u32(anchor) & 0xFFFF_FF00);
        let block_start = ipv4_to_u32(local_24).max(first_host);
        let block_end = ipv4_to_u32(local_24).saturating_add(255).min(last_host);
        let local_block = (block_start..=block_end)
            .filter(|raw_ip| !excluded_raw.binary_search(raw_ip).is_ok())
            .map(Ipv4Addr::from)
            .collect::<Vec<Ipv4Addr>>();

        if local_block.len() >= target_count {
            let mut targets = sample_evenly(&local_block, target_count);
            targets.sort_by_key(|ip| ipv4_to_u32(*ip));
            return targets;
        }

        let mut targets = local_block;
        let remaining = target_count - targets.len();
        let rest_available = available_hosts - targets.len();

        let before = (first_host, block_start.saturating_sub(1));
        let after = (block_end.saturating_add(1), last_host);
        let before_excluded = excluded_in_range(before.0, before.1, &excluded_raw);
        let after_excluded = excluded_in_range(after.0, after.1, &excluded_raw);
        let before_count = usable_count_in_range(before.0, before.1, &before_excluded);
        let mut rest = Vec::with_capacity(remaining);

        for index in 0..remaining {
            let rank = (index as u128 * rest_available as u128 / remaining as u128) as usize;
            let raw = if rank < before_count {
                nth_usable_in_range(before.0, before.1, &before_excluded, rank)
            } else {
                nth_usable_in_range(after.0, after.1, &after_excluded, rank - before_count)
            };
            if let Some(raw_ip) = raw {
                rest.push(Ipv4Addr::from(raw_ip));
            }
        }

        rest.sort_by_key(|ip| ipv4_to_u32(*ip));
        targets.extend(rest);
        return targets;
    }

    let mut targets = Vec::with_capacity(target_count);
    for index in 0..target_count {
        let rank = (index as u128 * available_hosts as u128 / target_count as u128) as usize;
        if let Some(raw_ip) = nth_usable_in_range(first_host, last_host, &excluded_raw, rank) {
            targets.push(Ipv4Addr::from(raw_ip));
        }
    }
    targets.sort_by_key(|ip| ipv4_to_u32(*ip));
    targets
}

fn sorted_excluded_in_range(first: u32, last: u32, excluded: &HashSet<Ipv4Addr>) -> Vec<u32> {
    let mut raw = excluded
        .iter()
        .map(|ip| ipv4_to_u32(*ip))
        .filter(|value| *value >= first && *value <= last)
        .collect::<Vec<u32>>();
    raw.sort_unstable();
    raw
}

fn excluded_in_range(first: u32, last: u32, excluded: &[u32]) -> Vec<u32> {
    if first > last {
        return Vec::new();
    }
    excluded
        .iter()
        .copied()
        .filter(|value| *value >= first && *value <= last)
        .collect()
}

fn usable_count_in_range(first: u32, last: u32, excluded: &[u32]) -> usize {
    if first > last {
        return 0;
    }
    let total = (last - first + 1) as usize;
    let count = excluded
        .iter()
        .filter(|value| **value >= first && **value <= last)
        .count();
    total.saturating_sub(count)
}

/// The `index`-th usable address in `first..=last`, skipping `excluded`.
fn nth_usable_in_range(first: u32, last: u32, excluded: &[u32], index: usize) -> Option<u32> {
    if first > last {
        return None;
    }
    let mut raw = first.checked_add(u32::try_from(index).ok()?)?;
    for skipped in excluded {
        if *skipped < first || *skipped > last {
            continue;
        }
        if *skipped <= raw {
            raw = raw.checked_add(1)?;
        } else {
            break;
        }
    }
    (raw <= last).then_some(raw)
}

/// Picks `count` entries spread evenly through `candidates` in order.
fn sample_evenly(candidates: &[Ipv4Addr], count: usize) -> Vec<Ipv4Addr> {
    if count == 0 || candidates.is_empty() {
        return Vec::new();
    }

    if count >= candidates.len() {
        return candidates.to_vec();
    }

    (0..count)
        .map(|index| candidates[(index * candidates.len()) / count])
        .collect()
}

#[cfg(test)]
fn build_scan_targets(
    network: Ipv4Net,
    local_ip: Option<Ipv4Addr>,
    max_hosts: usize,
) -> Vec<Ipv4Addr> {
    let excluded = local_ip.into_iter().collect::<HashSet<Ipv4Addr>>();
    build_scan_targets_for(network, &excluded, local_ip, max_hosts)
}

enum PortProbeOutcome {
    Open(PortInfo),
    Reachable(u16),
}

fn is_reachable_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
    )
}

fn is_transient_probe_error(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(23 | 24 | 55 | 10024 | 10055))
}

pub fn list_network_interfaces() -> Result<Vec<NetworkInterface>> {
    let mut interfaces = Vec::new();

    for iface in get_if_addrs().context("Failed to list network interfaces")? {
        let IfAddr::V4(v4) = iface.addr else {
            continue;
        };

        if v4.ip.is_loopback() {
            continue;
        }

        let prefix = netmask_to_prefix(v4.netmask);
        if prefix == 0 {
            continue;
        }

        let network = Ipv4Addr::from(ipv4_to_u32(v4.ip) & ipv4_to_u32(v4.netmask));
        let host_count = if prefix >= 31 {
            0
        } else {
            (((1u64 << (32 - prefix)) - 2).min(u32::MAX as u64)) as u32
        };

        interfaces.push(NetworkInterface {
            name: iface.name,
            ip: v4.ip.to_string(),
            cidr: prefix,
            subnet: format!("{}/{}", network, prefix),
            host_count,
            is_default_route: false,
        });
    }

    interfaces.sort_by(|a, b| {
        a.name.cmp(&b.name).then_with(|| {
            ipv4_to_u32(parse_ipv4_or_zero(&a.ip)).cmp(&ipv4_to_u32(parse_ipv4_or_zero(&b.ip)))
        })
    });
    interfaces.dedup_by(|a, b| a.name == b.name && a.ip == b.ip);

    Ok(interfaces)
}

pub async fn run_scan<F, G>(
    mut options: ScanOptions,
    cancel_flag: Arc<AtomicBool>,
    mut on_progress: F,
    mut on_host: G,
) -> Result<ScanResult>
where
    F: FnMut(ScanProgress),
    G: FnMut(Host),
{
    let _ = limits::ensure();
    let started_at = Utc::now().to_rfc3339();

    // Validate the user's text before looking at interfaces or sending a packet.
    let custom_addresses_text =
        custom_scan::non_empty(options.custom_addresses.as_deref()).map(str::to_string);
    let custom_ports_text =
        custom_scan::non_empty(options.custom_ports.as_deref()).map(str::to_string);
    let custom_addresses = custom_scan::parse_address_option(custom_addresses_text.as_deref())?;
    let custom_ports = custom_scan::parse_port_option(custom_ports_text.as_deref())?;
    options.custom_addresses = custom_addresses_text;
    options.custom_ports = custom_ports_text;

    let interfaces = list_network_interfaces()?;
    let selected = select_interface(
        &interfaces,
        &options.interface_name,
        options.subnet.as_deref(),
    )?;

    let local_ip = Ipv4Addr::from_str(&selected.ip).ok();
    let local_ips = interfaces
        .iter()
        .filter_map(|interface| Ipv4Addr::from_str(&interface.ip).ok())
        .collect::<HashSet<Ipv4Addr>>();
    // The interface's own subnet wins over a stale requested one: a
    // requested subnet that matched no interface used to be scanned over an
    // interface that is not on it.
    let subnet = selected.subnet.clone();
    options.subnet = Some(subnet.clone());

    let targets = if let Some(addresses) = custom_addresses {
        let targets = addresses
            .into_iter()
            .filter(|ip| !local_ips.contains(ip))
            .collect::<Vec<_>>();
        if targets.is_empty() {
            anyhow::bail!(
                "No target hosts found in {}",
                options.custom_addresses.as_deref().unwrap_or("the range")
            );
        }
        targets
    } else {
        let network =
            Ipv4Net::from_str(&subnet).with_context(|| format!("Invalid subnet '{}'", subnet))?;
        let max_hosts = options
            .max_hosts
            .unwrap_or(selected.host_count as usize)
            .clamp(1, 4096);
        let targets = build_scan_targets_for(network, &local_ips, local_ip, max_hosts);
        if targets.is_empty() {
            anyhow::bail!("No target hosts found in subnet {}", subnet);
        }
        targets
    };
    let target_ips = targets.iter().map(ToString::to_string).collect::<Vec<_>>();

    let timeout_ms = options.timeout_ms.unwrap_or(350).clamp(50, 5000);
    let timeout_duration = Duration::from_millis(timeout_ms);
    let workers = available_workers();
    let host_concurrency = host_concurrency_for_profile(&options.port_profile, workers);
    let port_concurrency = port_concurrency_for_profile(&options.port_profile, workers);
    let global_connection_limit =
        global_connection_limit_for_profile(&options.port_profile, workers);
    let connection_semaphore = Arc::new(Semaphore::new(global_connection_limit));

    log::info!(
        "scan config: profile={:?} discovery={:?} workers={} hosts={} ports={} max_connections={} timeout_ms={}",
        options.port_profile,
        options.discovery_mode,
        workers,
        host_concurrency,
        port_concurrency,
        global_connection_limit,
        timeout_ms
    );

    let is_cancelled = || cancel_flag.load(Ordering::Relaxed);
    let (cancel, _cancel_watcher) = cancel::watch(cancel_flag.clone());
    let mut throttle = ProgressThrottle::new(PROGRESS_EVENT_INTERVAL);
    let mut report_progress = |progress: ScanProgress| {
        if throttle.should_emit(&progress, Instant::now()) {
            on_progress(progress);
        }
    };

    // Live hosts keyed by numeric address, so results come out in address order.
    let mut hosts: BTreeMap<u32, Host> = BTreeMap::new();
    // Hosts that answered a discovery probe. The others were found through ARP
    // or ICMP and get the discovery ports probed again in the port phase.
    let mut answered = HashSet::new();
    // Measured round-trip time per host, used to adapt its port timeouts.
    let mut rtts: HashMap<u32, Duration> = HashMap::new();
    let mut quiet_targets = Vec::new();
    let total = targets.len();
    let mut scanned = 0usize;
    let sweep_port_list = discovery_sweep_ports(custom_ports.as_deref());

    report_progress(scan_progress(ScanPhase::Discovery, 0, total, 0, true, None));

    // On the interface's own subnet every live IPv4 host answers ARP. Use that
    // to find quiet devices reliably and to reject stale neighbour entries for
    // devices that have gone away, instead of probing five TCP ports on every
    // quiet address. Other targets keep the TCP discovery sweep.
    let selected_ip = Ipv4Addr::from_str(&selected.ip).ok();
    let interface_network =
        selected_ip.and_then(|ip| Ipv4Net::from_str(&format!("{}/{}", ip, selected.cidr)).ok());
    let (on_link, routed): (Vec<Ipv4Addr>, Vec<Ipv4Addr>) = targets.into_iter().partition(|ip| {
        interface_network
            .map(|network| network.contains(ip))
            .unwrap_or(false)
    });
    let can_read_neighbour_table = try_read_arp_table().await.is_some();
    let use_fast_on_link = can_read_neighbour_table && !on_link.is_empty();
    let mut tcp_targets = if use_fast_on_link {
        routed
    } else {
        // In the order of the list: the /24 around this computer comes first.
        let mut all = on_link.clone();
        all.extend(routed);
        all
    };

    // Old complete neighbour entries that have not yet answered anything.
    // They need the later 8.5 s re-check before the result is final.
    let mut unproven: HashSet<Ipv4Addr> = HashSet::new();
    let mut unproven_sent_at: HashMap<Ipv4Addr, Instant> = HashMap::new();

    if use_fast_on_link && !is_cancelled() {
        let fast_started = Instant::now();
        let icmp_socket_available = icmp::socket_available();
        let mut processed = 0usize;
        let mut pending: VecDeque<PendingAddress> = on_link
            .iter()
            .map(|ip| PendingAddress {
                ip: *ip,
                attempts: 0,
            })
            .collect();

        while !pending.is_empty() && !is_cancelled() {
            let (batch_entries, rest) = take_on_link_batch(pending, ON_LINK_BATCH_SIZE);
            pending = rest;
            let batch_targets = batch_entries
                .iter()
                .map(|entry| entry.ip)
                .collect::<Vec<Ipv4Addr>>();
            let batch_started = Instant::now();
            let complete_before = try_read_arp_table()
                .await
                .map(|table| ipv4_set_from_table(&table))
                .unwrap_or_default();

            // A datagram to every address makes the kernel resolve its
            // neighbour entry. Chunks keep this to a few milliseconds.
            let mut poke_handles = Vec::new();
            for chunk in batch_entries.chunks(32) {
                let chunk = chunk
                    .iter()
                    .map(|entry| entry.ip)
                    .collect::<Vec<Ipv4Addr>>();
                poke_handles.push(tokio::task::spawn_blocking(move || {
                    if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") {
                        for ip in chunk {
                            let _ = socket.send_to(&[0u8], SocketAddr::new(IpAddr::V4(ip), 65000));
                        }
                    }
                }));
            }
            for handle in poke_handles {
                let _ = handle.await;
            }

            let mut answered: HashMap<Ipv4Addr, Option<Duration>> = HashMap::new();
            if options.discovery_mode == DiscoveryMode::Hybrid && icmp_socket_available {
                let first = discover_hosts_via_icmp(
                    batch_targets.clone(),
                    ECHO_ATTEMPT_TIMEOUT,
                    cancel.clone(),
                    |_, _| {},
                )
                .await;
                for (ip, rtt) in first {
                    answered.insert(ip, rtt);
                }
                if !is_cancelled() {
                    let unanswered = batch_targets
                        .iter()
                        .copied()
                        .filter(|ip| !answered.contains_key(ip))
                        .collect::<Vec<Ipv4Addr>>();
                    if !unanswered.is_empty() {
                        let second = discover_hosts_via_icmp(
                            unanswered,
                            ECHO_RETRY_TIMEOUT,
                            cancel.clone(),
                            |_, _| {},
                        )
                        .await;
                        for (ip, rtt) in second {
                            answered.insert(ip, rtt);
                        }
                    }
                }
            }

            if !wait_until(batch_started + NEIGHBOUR_TABLE_WAIT, &cancel_flag).await {
                break;
            }

            let complete_after = try_read_arp_table()
                .await
                .map(|table| ipv4_set_from_table(&table))
                .unwrap_or_default();
            let listed_after = try_read_neighbour_addresses().await;

            // Without a ping socket every live address has already shown up
            // in the neighbour table. One round of the ping program over
            // those complete entries is enough; no need to ping every empty
            // address.
            if options.discovery_mode == DiscoveryMode::Hybrid
                && !icmp_socket_available
                && !is_cancelled()
            {
                let ping_targets = batch_targets
                    .iter()
                    .copied()
                    .filter(|ip| complete_after.contains(ip))
                    .collect::<Vec<Ipv4Addr>>();
                if !ping_targets.is_empty() {
                    let replies = discover_hosts_via_icmp(
                        ping_targets,
                        ECHO_ATTEMPT_TIMEOUT,
                        cancel.clone(),
                        |_, _| {},
                    )
                    .await;
                    for (ip, rtt) in replies {
                        answered.insert(ip, rtt);
                    }
                }
            }

            let answered_ips = answered.keys().copied().collect::<HashSet<Ipv4Addr>>();
            let decision = decide_on_link_batch(
                &batch_entries,
                &complete_before,
                &complete_after,
                &answered_ips,
                listed_after.as_ref(),
            );

            log::debug!(
                "on-link batch: {} addresses, {} alive, {} unproven, {} gone, {} retry, {} tcp, {:.0} ms",
                batch_entries.len(),
                decision.alive.len(),
                decision.unproven.len(),
                decision.gone.len(),
                decision.retry.len(),
                decision.tcp_fallback.len(),
                batch_started.elapsed().as_secs_f64() * 1000.0
            );

            for entry in decision.retry {
                pending.push_back(entry);
            }
            tcp_targets.extend(decision.tcp_fallback.iter().copied());
            let finalized = decision.alive.len() + decision.unproven.len() + decision.gone.len();

            let mut batch_found: Vec<(Ipv4Addr, Option<Duration>)> = Vec::new();
            for ip in decision.alive {
                let rtt = answered.get(&ip).copied().flatten();
                batch_found.push((ip, rtt));
            }
            for ip in decision.unproven {
                batch_found.push((ip, None));
                unproven.insert(ip);
                unproven_sent_at.insert(ip, batch_started);
            }
            batch_found.sort_by_key(|(ip, _)| ipv4_to_u32(*ip));
            let rtt_by_ip = batch_found
                .iter()
                .copied()
                .collect::<HashMap<Ipv4Addr, Option<Duration>>>();
            let found_ips = batch_found
                .into_iter()
                .map(|(ip, _)| {
                    let replied = answered.contains_key(&ip);
                    let method = if replied {
                        DiscoveryMethod::Ping
                    } else {
                        DiscoveryMethod::Arp
                    };
                    (ip, method)
                })
                .collect::<Vec<(Ipv4Addr, DiscoveryMethod)>>();
            let mut batch_hosts = hosts_with_names(found_ips).await;
            batch_hosts.sort_by_key(|host| ipv4_to_u32(parse_ipv4_or_zero(&host.ip)));
            for host in batch_hosts {
                let ip = parse_ipv4_or_zero(&host.ip);
                if let Some(Some(rtt)) = rtt_by_ip.get(&ip) {
                    rtts.insert(ipv4_to_u32(ip), *rtt);
                }
                on_host(host.clone());
                hosts.insert(ipv4_to_u32(ip), host);
            }
            processed += finalized;
            report_progress(scan_progress(
                ScanPhase::Discovery,
                processed.min(total),
                total,
                hosts.len(),
                !is_cancelled(),
                None,
            ));
        }

        tcp_targets.sort_by_key(|ip| ipv4_to_u32(*ip));
        scanned = processed;
        log::debug!(
            "on-link discovery finished after {:.0} ms",
            fast_started.elapsed().as_secs_f64() * 1000.0
        );
        report_progress(scan_progress(
            ScanPhase::Discovery,
            scanned.min(total),
            total,
            hosts.len(),
            !is_cancelled(),
            None,
        ));
    }

    // TCP discovery sweep for routed targets, or for every target when the
    // on-link path is unavailable (no readable neighbour table).
    if !is_cancelled() && !tcp_targets.is_empty() {
        let sweep_port_count = sweep_port_list.len();
        let discovery_ports = Arc::new(sweep_port_list.clone());
        let discovery_concurrency = (global_connection_limit / sweep_port_count).max(1) * 2;
        let mut sweep = stream::iter(tcp_targets.into_iter().map(|ip| {
            let discovery_ports = discovery_ports.clone();
            let cancel_flag = cancel_flag.clone();
            let cancel = cancel.clone();
            let connection_semaphore = connection_semaphore.clone();
            async move {
                if cancel_flag.load(Ordering::Relaxed) {
                    return (ip, None);
                }

                let (open_ports, answered_port, first_rtt) = scan_open_ports(
                    PortScanRequest {
                        ip,
                        ports: discovery_ports,
                        timeout_duration,
                        initial_rtt: None,
                        calibrate: false,
                        port_concurrency: sweep_port_count,
                        connection_semaphore,
                        cancel,
                    },
                    |_, _, _| {},
                )
                .await;
                let Some(port) = answered_port else {
                    return (ip, None);
                };

                let name = resolve_hostname_with_timeout(ip, HOSTNAME_LOOKUP_TIMEOUT).await;
                let evidence = DiscoveryEvidence::tcp(port);
                (
                    ip,
                    Some((discovered_host(ip, name, open_ports, evidence), first_rtt)),
                )
            }
        }))
        .buffer_unordered(discovery_concurrency);

        while let Some((ip, maybe_host)) = sweep.next().await {
            scanned += 1;

            match maybe_host {
                Some((host, first_rtt)) => {
                    answered.insert(ip);
                    if let Some(rtt) = first_rtt {
                        rtts.insert(ipv4_to_u32(ip), rtt);
                    }
                    on_host(host.clone());
                    hosts.insert(ipv4_to_u32(ip), host);
                }
                None => quiet_targets.push(ip),
            }

            let cancelled = is_cancelled();
            report_progress(scan_progress(
                ScanPhase::Discovery,
                scanned.min(total),
                total,
                hosts.len(),
                !cancelled,
                Some(ip),
            ));

            if cancelled {
                break;
            }
        }
        drop(sweep);
    }

    // Every probe above made the kernel ARP for its address, so on the local
    // subnet the ARP table now lists live hosts that ignored all the SYNs.
    // Read it right away: entries for hosts that never answered age out fast.
    if !use_fast_on_link && !is_cancelled() && !quiet_targets.is_empty() {
        let arp_ips = read_arp_table()
            .await
            .keys()
            .filter_map(|ip| Ipv4Addr::from_str(ip).ok())
            .collect::<HashSet<Ipv4Addr>>();

        let (seen_in_arp, still_quiet): (Vec<Ipv4Addr>, Vec<Ipv4Addr>) = quiet_targets
            .into_iter()
            .partition(|ip| arp_ips.contains(ip));
        quiet_targets = still_quiet;

        let seen_in_arp = seen_in_arp
            .into_iter()
            .map(|ip| (ip, DiscoveryMethod::Arp))
            .collect();
        for host in hosts_with_names(seen_in_arp).await {
            on_host(host.clone());
            hosts.insert(ipv4_to_u32(parse_ipv4_or_zero(&host.ip)), host);
        }
    }

    if options.discovery_mode == DiscoveryMode::Hybrid
        && !is_cancelled()
        && !quiet_targets.is_empty()
    {
        let quiet_total = quiet_targets.len();
        let found_before_ping = hosts.len();
        let icmp_timeout = icmp_probe_timeout(timeout_ms);

        report_progress(scan_progress(
            ScanPhase::Ping,
            0,
            quiet_total,
            found_before_ping,
            true,
            None,
        ));

        let replies = discover_hosts_via_icmp(
            quiet_targets,
            icmp_timeout,
            cancel.clone(),
            |checked, replied| {
                report_progress(scan_progress(
                    ScanPhase::Ping,
                    checked,
                    quiet_total,
                    found_before_ping + replied,
                    !is_cancelled(),
                    None,
                ));
            },
        )
        .await;

        let rtt_by_ip = replies
            .into_iter()
            .collect::<HashMap<Ipv4Addr, Option<Duration>>>();
        let mut reply_ips = rtt_by_ip.keys().copied().collect::<Vec<Ipv4Addr>>();
        reply_ips.sort_by_key(|ip| ipv4_to_u32(*ip));
        let reply_ips = reply_ips
            .into_iter()
            .map(|ip| (ip, DiscoveryMethod::Ping))
            .collect();
        for host in hosts_with_names(reply_ips).await {
            let ip = parse_ipv4_or_zero(&host.ip);
            if let Some(Some(rtt)) = rtt_by_ip.get(&ip) {
                rtts.insert(ipv4_to_u32(ip), *rtt);
            }
            on_host(host.clone());
            hosts.insert(ipv4_to_u32(ip), host);
        }
    }

    // Phase 2: run the chosen profile against live hosts only.
    let live_total = hosts.len();
    if !is_cancelled() && live_total > 0 {
        let profile_ports = scan_ports_for_profile(&options.port_profile, custom_ports.as_deref());
        let unprobed_ports = Arc::new(
            profile_ports
                .iter()
                .copied()
                .filter(|port| !sweep_port_list.contains(port))
                .collect::<Vec<u16>>(),
        );
        let all_profile_ports = Arc::new(profile_ports);
        let live_ips = hosts
            .keys()
            .map(|raw_ip| Ipv4Addr::from(*raw_ip))
            .collect::<Vec<Ipv4Addr>>();
        let mut probed = 0usize;

        report_progress(scan_progress(
            ScanPhase::Ports,
            0,
            live_total,
            live_total,
            true,
            None,
        ));

        let mut probes = stream::iter(live_ips.into_iter().map(|ip| {
            // Hosts found via ARP or ping did not answer the discovery ports
            // either; probe those again too, as a retry for devices that were
            // slow to wake from power saving during the sweep.
            let ports = if answered.contains(&ip) {
                unprobed_ports.clone()
            } else {
                all_profile_ports.clone()
            };
            let initial_rtt = rtts.get(&ipv4_to_u32(ip)).copied();
            let cancel_flag = cancel_flag.clone();
            let cancel = cancel.clone();
            let connection_semaphore = connection_semaphore.clone();
            async move {
                if cancel_flag.load(Ordering::Relaxed) {
                    return (ip, Vec::new(), None);
                }

                let (open_ports, answered_port, _) = scan_open_ports(
                    PortScanRequest {
                        ip,
                        ports,
                        timeout_duration,
                        initial_rtt,
                        calibrate: true,
                        port_concurrency,
                        connection_semaphore,
                        cancel: cancel.clone(),
                    },
                    |_, _, _| {},
                )
                .await;
                (ip, open_ports, answered_port)
            }
        }))
        .buffer_unordered(host_concurrency);

        while let Some((ip, open_ports, answered_port)) = probes.next().await {
            probed += 1;
            if answered_port.is_some() {
                unproven.remove(&ip);
            }

            if let Some(host) = hosts.get_mut(&ipv4_to_u32(ip)) {
                host.all_ports_checked = !is_cancelled();
                let has_new_ports = !open_ports.is_empty();
                if has_new_ports {
                    merge_open_ports(&mut host.open_ports, open_ports);
                    host.last_seen = Utc::now().to_rfc3339();
                }
                // A port that answers says more than a ping or the neighbour
                // table, which found the host first.
                let known_by_port = host
                    .discovered_via
                    .is_some_and(|evidence| evidence.method == DiscoveryMethod::Tcp);
                let new_evidence = answered_port.filter(|_| !known_by_port);
                if let Some(port) = new_evidence {
                    host.discovered_via = Some(DiscoveryEvidence::tcp(port));
                }
                if has_new_ports || new_evidence.is_some() {
                    on_host(host.clone());
                }
            }

            let cancelled = is_cancelled();
            report_progress(scan_progress(
                ScanPhase::Ports,
                probed,
                live_total,
                live_total,
                !cancelled,
                Some(ip),
            ));

            if cancelled {
                break;
            }
        }
    }

    // An old neighbour entry that gave no answer of its own is only trusted
    // after Linux has had time to re-check it (about 8.5 s after the
    // datagrams). An entry that failed the check is dropped from the final
    // result; an entry still complete belongs to a host that answered the
    // kernel's probe. A device heard from within the last 45 s stays
    // REACHABLE and cannot be told apart this way; macOS cache lifetime for a
    // departed device is unmeasured here.
    if !is_cancelled() && !unproven.is_empty() {
        let latest = unproven
            .iter()
            .filter_map(|ip| unproven_sent_at.get(ip))
            .max()
            .copied()
            .unwrap_or_else(Instant::now);
        if wait_until(latest + NEIGHBOUR_RECHECK_WAIT, &cancel_flag).await && !is_cancelled() {
            if let Some(table) = try_read_arp_table().await {
                let complete_after_wait = ipv4_set_from_table(&table);
                let (_kept, dropped) = split_unproven(&unproven, &complete_after_wait);
                for ip in dropped {
                    log::debug!(
                        "dropping unproven host {}: neighbour entry did not survive the re-check",
                        ip
                    );
                    hosts.remove(&ipv4_to_u32(ip));
                }
            } else {
                log::warn!("could not re-check unproven neighbours: neighbour table unreadable");
            }
        }
    }

    // Enrichment reads the kernel neighbour table right after this returns.
    // A long scan (deep, or a crowded network) can outlive an early host's
    // neighbour entry, so refresh the on-link entries that went missing.
    if !is_cancelled() {
        let host_ips = hosts
            .keys()
            .map(|raw_ip| Ipv4Addr::from(*raw_ip))
            .collect::<Vec<Ipv4Addr>>();
        refresh_neighbour_entries(interface_network, &host_ips, &cancel_flag).await;
    }

    let cancelled = is_cancelled();

    // Enrichment runs after this returns; tell the UI what it is waiting for.
    report_progress(scan_progress(
        ScanPhase::Fingerprint,
        0,
        hosts.len(),
        hosts.len(),
        !cancelled,
        None,
    ));

    Ok(ScanResult {
        started_at,
        completed_at: Some(Utc::now().to_rfc3339()),
        cancelled,
        hosts: hosts.into_values().collect(),
        options,
        target_ips,
    })
}

/// Makes sure on-link hosts still have a complete kernel neighbour entry
/// when enrichment asks for their MAC addresses. A host whose probes finished
/// long ago can age out of the table during a long scan; a datagram makes the
/// kernel resolve it again.
async fn refresh_neighbour_entries(
    network: Option<Ipv4Net>,
    host_ips: &[Ipv4Addr],
    cancel_flag: &AtomicBool,
) {
    let Some(network) = network else {
        return;
    };
    let on_link = host_ips
        .iter()
        .copied()
        .filter(|ip| network.contains(ip))
        .collect::<Vec<Ipv4Addr>>();
    if on_link.is_empty() {
        return;
    }

    let read_present =
        |table: &HashMap<String, String>, ip: Ipv4Addr| table.contains_key(&ip.to_string());
    let table = try_read_arp_table().await.unwrap_or_default();
    let mut missing = on_link
        .into_iter()
        .filter(|ip| !read_present(&table, *ip))
        .collect::<Vec<Ipv4Addr>>();
    if missing.is_empty() {
        return;
    }

    let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await else {
        return;
    };
    let mut last_sent = Instant::now();
    let send_missing = |socket: &UdpSocket, missing: &[Ipv4Addr]| {
        for ip in missing {
            let _ = socket.try_send_to(&[0u8], SocketAddr::new(IpAddr::V4(*ip), 65000));
        }
    };
    send_missing(&socket, &missing);

    let deadline = Instant::now() + Duration::from_millis(800);
    loop {
        if Instant::now() >= deadline || cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        sleep(Duration::from_millis(75)).await;
        let table = try_read_arp_table().await.unwrap_or_default();
        missing.retain(|ip| !read_present(&table, *ip));
        if missing.is_empty() {
            break;
        }
        if last_sent.elapsed() >= Duration::from_millis(250) {
            send_missing(&socket, &missing);
            last_sent = Instant::now();
        }
    }
}

/// What the neighbour tables and the answers say about a batch of on-link
/// targets. `alive` answered an echo (or a port, added by the caller) or has
/// a complete entry that was not complete before our datagrams; `unproven`
/// kept an old complete entry but gave no answer and needs the later re-check;
/// `gone` has no evidence at all.
#[derive(Debug, Default, PartialEq, Eq)]
struct NeighbourDecision {
    alive: Vec<Ipv4Addr>,
    unproven: Vec<Ipv4Addr>,
    gone: Vec<Ipv4Addr>,
}

fn decide_neighbours(
    targets: &[Ipv4Addr],
    complete_before: &HashSet<Ipv4Addr>,
    complete_after: &HashSet<Ipv4Addr>,
    answered: &HashSet<Ipv4Addr>,
) -> NeighbourDecision {
    let mut decision = NeighbourDecision::default();
    let mut sorted_targets = targets.to_vec();
    sorted_targets.sort_by_key(|ip| ipv4_to_u32(*ip));

    for ip in sorted_targets {
        let was_complete = complete_before.contains(&ip);
        let is_complete = complete_after.contains(&ip);
        if answered.contains(&ip) || (is_complete && !was_complete) {
            decision.alive.push(ip);
        } else if was_complete && is_complete {
            decision.unproven.push(ip);
        } else {
            decision.gone.push(ip);
        }
    }

    decision
}

/// An address waiting for on-link discovery, with how many batches it has
/// already been in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingAddress {
    ip: Ipv4Addr,
    attempts: u8,
}

/// Takes the next batch from the front of the queue and counts the attempt.
/// The remaining queue keeps its order, nearest addresses first.
fn take_on_link_batch(
    mut queue: VecDeque<PendingAddress>,
    batch_size: usize,
) -> (Vec<PendingAddress>, VecDeque<PendingAddress>) {
    let count = batch_size.min(queue.len());
    let mut batch = Vec::with_capacity(count);
    for _ in 0..count {
        let mut entry = queue.pop_front().expect("count is bounded by queue length");
        entry.attempts = entry.attempts.saturating_add(1);
        batch.push(entry);
    }
    (batch, queue)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct BatchDecision {
    alive: Vec<Ipv4Addr>,
    unproven: Vec<Ipv4Addr>,
    gone: Vec<Ipv4Addr>,
    /// Never asked and still under the attempt limit: put at the back of the
    /// queue for a later batch.
    retry: Vec<PendingAddress>,
    /// Never asked after all attempts: hand to the TCP discovery sweep.
    tcp_fallback: Vec<Ipv4Addr>,
}

/// Decides one on-link batch. `table_lines` is the set of addresses that had
/// any line in `/proc/net/arp` after the wait, complete or flags 0x0. On
/// systems where incomplete lines cannot be read it is `None`, and every
/// target counts as asked (macOS `arp` omits unresolved entries, so absence
/// there proves nothing).
fn decide_on_link_batch(
    batch: &[PendingAddress],
    complete_before: &HashSet<Ipv4Addr>,
    complete_after: &HashSet<Ipv4Addr>,
    answered: &HashSet<Ipv4Addr>,
    table_lines: Option<&HashSet<Ipv4Addr>>,
) -> BatchDecision {
    let targets = batch
        .iter()
        .map(|entry| entry.ip)
        .collect::<Vec<Ipv4Addr>>();
    let base = decide_neighbours(&targets, complete_before, complete_after, answered);
    let attempts = batch
        .iter()
        .map(|entry| (entry.ip, entry.attempts))
        .collect::<HashMap<Ipv4Addr, u8>>();
    let mut decision = BatchDecision {
        alive: base.alive,
        unproven: base.unproven,
        ..BatchDecision::default()
    };

    for ip in base.gone {
        let never_asked = table_lines.is_some_and(|lines| !lines.contains(&ip));
        if !never_asked {
            decision.gone.push(ip);
            continue;
        }

        let attempts = attempts.get(&ip).copied().unwrap_or(0);
        if attempts < MAX_ON_LINK_ATTEMPTS {
            decision.retry.push(PendingAddress { ip, attempts });
        } else {
            decision.tcp_fallback.push(ip);
        }
    }

    decision
}

/// After the later wait, an unproven host stays only if its neighbour entry
/// is still complete; a failed re-check means the kernel proved it gone.
fn split_unproven(
    unproven: &HashSet<Ipv4Addr>,
    complete_after_wait: &HashSet<Ipv4Addr>,
) -> (Vec<Ipv4Addr>, Vec<Ipv4Addr>) {
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    let mut sorted = unproven.iter().copied().collect::<Vec<Ipv4Addr>>();
    sorted.sort_by_key(|ip| ipv4_to_u32(*ip));
    for ip in sorted {
        if complete_after_wait.contains(&ip) {
            kept.push(ip);
        } else {
            dropped.push(ip);
        }
    }
    (kept, dropped)
}

fn ipv4_set_from_table(table: &HashMap<String, String>) -> HashSet<Ipv4Addr> {
    table
        .keys()
        .filter_map(|ip| Ipv4Addr::from_str(ip).ok())
        .collect()
}

/// Sleeps until `deadline`, waking early (and returning false) on cancel.
async fn wait_until(deadline: Instant, cancel_flag: &AtomicBool) -> bool {
    loop {
        if cancel_flag.load(Ordering::Relaxed) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        sleep((deadline - now).min(Duration::from_millis(50))).await;
    }
}

fn scan_progress(
    phase: ScanPhase,
    scanned: usize,
    total: usize,
    found: usize,
    running: bool,
    current_ip: Option<Ipv4Addr>,
) -> ScanProgress {
    ScanProgress {
        phase,
        scanned,
        total,
        found,
        running,
        current_ip: current_ip.map(|ip| ip.to_string()),
    }
}

/// Minimum spacing between progress events within a phase. The UI redraws on
/// every event, and one event per address made large scans stutter.
const PROGRESS_EVENT_INTERVAL: Duration = Duration::from_millis(80);

/// Rate-limits progress events. The first and last event of each phase, and
/// any event of a stopped scan, always go through so the UI never shows a
/// stale phase or count.
struct ProgressThrottle {
    interval: Duration,
    last_emit: Option<Instant>,
    last_phase: Option<ScanPhase>,
}

impl ProgressThrottle {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_emit: None,
            last_phase: None,
        }
    }

    fn should_emit(&mut self, progress: &ScanProgress, now: Instant) -> bool {
        let phase_changed = self.last_phase != Some(progress.phase);
        let boundary =
            progress.scanned == 0 || progress.scanned >= progress.total || !progress.running;
        let due = self
            .last_emit
            .is_none_or(|last| now.duration_since(last) >= self.interval);

        if !(phase_changed || boundary || due) {
            return false;
        }

        self.last_emit = Some(now);
        self.last_phase = Some(progress.phase);
        true
    }
}

/// Adds newly found open ports to a host's list, keeping it sorted and free of
/// duplicates.
pub(crate) fn merge_open_ports(existing: &mut Vec<PortInfo>, found: Vec<PortInfo>) {
    for port in found {
        if !existing.iter().any(|known| known.port == port.port) {
            existing.push(port);
        }
    }
    existing.sort_by_key(|port| port.port);
}

/// Builds hosts for addresses that never answered TCP but showed up in ARP or
/// replied to ping, resolving their names concurrently.
async fn hosts_with_names(found: Vec<(Ipv4Addr, DiscoveryMethod)>) -> Vec<Host> {
    stream::iter(found.into_iter().map(|(ip, method)| async move {
        let name = resolve_hostname_with_timeout(ip, HOSTNAME_LOOKUP_TIMEOUT).await;
        discovered_host(
            ip,
            name,
            Vec::new(),
            DiscoveryEvidence { method, port: None },
        )
    }))
    .buffer_unordered(HOSTNAME_LOOKUP_CONCURRENCY)
    .collect()
    .await
}

/// Scans one host's ports for a profile. The caller's cancel flag stops the
/// probe promptly: port probes and their open connections are dropped as soon
/// as it is set, and a cancelled scan keeps the ports it found so far without
/// resolving a host name.
pub async fn scan_single_host_with_cancel<F>(
    ip: String,
    profile: PortProfile,
    timeout_ms: u64,
    cancel_flag: Arc<AtomicBool>,
    on_progress: F,
) -> Result<Host>
where
    F: FnMut(usize, usize, usize),
{
    let parsed_ip =
        Ipv4Addr::from_str(&ip).with_context(|| format!("Invalid IPv4 address '{}'", ip))?;
    let ports = Arc::new(ports_for_profile(&profile));
    let timeout_duration = Duration::from_millis(timeout_ms.clamp(50, 5000));
    let workers = available_workers();
    let port_concurrency = port_concurrency_for_profile(&profile, workers);
    let connection_semaphore = Arc::new(Semaphore::new(global_connection_limit_for_profile(
        &profile, workers,
    )));
    let (cancel, _cancel_watcher) = cancel::watch(cancel_flag.clone());

    let (open_ports, answered_port, _) = scan_open_ports(
        PortScanRequest {
            ip: parsed_ip,
            ports,
            timeout_duration,
            initial_rtt: None,
            calibrate: true,
            port_concurrency,
            connection_semaphore,
            cancel,
        },
        on_progress,
    )
    .await;
    let name = if cancel_flag.load(Ordering::Relaxed) {
        None
    } else {
        resolve_hostname_with_timeout(parsed_ip, HOSTNAME_LOOKUP_TIMEOUT).await
    };
    let name_source = name.as_ref().map(|_| "reverse-dns".to_string());
    let dns_name = name.clone();

    Ok(Host {
        ip,
        name,
        name_source,
        dns_name,
        reachable: answered_port.is_some(),
        open_ports,
        last_seen: Utc::now().to_rfc3339(),
        fingerprint: None,
        all_ports_checked: true,
        discovered_via: answered_port.map(DiscoveryEvidence::tcp),
    })
}

fn discovered_host(
    ip: Ipv4Addr,
    name: Option<String>,
    open_ports: Vec<PortInfo>,
    evidence: DiscoveryEvidence,
) -> Host {
    let name_source = name.as_ref().map(|_| "reverse-dns".to_string());
    let dns_name = name.clone();
    Host {
        ip: ip.to_string(),
        name,
        name_source,
        dns_name,
        reachable: true,
        open_ports,
        last_seen: Utc::now().to_rfc3339(),
        fingerprint: None,
        all_ports_checked: false,
        discovered_via: Some(evidence),
    }
}

/// Timeout floor and ceiling for a host whose round-trip time is known.
/// Wi-Fi devices may sleep up to about 300 ms between beacons, so even a
/// host that answered quickly once gets 300 ms for its remaining ports.
/// Every slower answer raises the timeout; a faster one never lowers it.
const ADAPTIVE_TIMEOUT_MIN: Duration = Duration::from_millis(300);
const ADAPTIVE_TIMEOUT_MAX: Duration = Duration::from_millis(5000);
/// A host found only through ARP has no round-trip time yet. Its first few
/// ports are probed with a longer timeout to measure one before the full
/// sweep uses the base timeout.
const CALIBRATION_PORT_COUNT: usize = 4;
const CALIBRATION_TIMEOUT_MIN: Duration = Duration::from_millis(800);

/// On-link discovery works in batches so Linux's bounded neighbour table
/// (about 1,024 entries) is not flooded; each batch gets its own table
/// snapshot, wait and retry. Three batches of 300 fit beside the entries a
/// home network already has.
const ON_LINK_BATCH_SIZE: usize = 300;
/// An address that was never asked is requeued this many times in total
/// before the TCP discovery sweep takes it over.
const MAX_ON_LINK_ATTEMPTS: u8 = 4;
const ECHO_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(700);
const ECHO_RETRY_TIMEOUT: Duration = Duration::from_millis(750);
const NEIGHBOUR_TABLE_WAIT: Duration = Duration::from_millis(1400);
/// An old neighbour entry is retried by the kernel after about five seconds
/// and three probes a second apart; read the table again after 8.5 s.
const NEIGHBOUR_RECHECK_WAIT: Duration = Duration::from_millis(8500);

fn adaptive_timeout_for_rtt(rtt: Duration) -> Duration {
    let milliseconds = (rtt.as_millis() as u64).saturating_mul(8);
    let clamped = milliseconds.clamp(
        ADAPTIVE_TIMEOUT_MIN.as_millis() as u64,
        ADAPTIVE_TIMEOUT_MAX.as_millis() as u64,
    );
    Duration::from_millis(clamped)
}

struct AdaptiveTimeout {
    current_ms: AtomicU64,
}

impl AdaptiveTimeout {
    fn new(base: Duration, initial_rtt: Option<Duration>) -> Self {
        let current = match initial_rtt {
            Some(rtt) => adaptive_timeout_for_rtt(rtt),
            None => base.max(ADAPTIVE_TIMEOUT_MIN),
        };
        Self {
            current_ms: AtomicU64::new(current.as_millis().max(1) as u64),
        }
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.current_ms.load(Ordering::Relaxed).max(1))
    }

    fn observe(&self, rtt: Duration) {
        let adapted = adaptive_timeout_for_rtt(rtt).as_millis() as u64;
        self.current_ms.fetch_max(adapted, Ordering::Relaxed);
    }
}

fn icmp_probe_timeout(timeout_ms: u64) -> Duration {
    Duration::from_millis(timeout_ms.clamp(200, 1200)).max(Duration::from_millis(600))
}

fn icmp_probe_concurrency(target_count: usize) -> usize {
    let soft_limit = limits::ensure().unwrap_or(256) as usize;
    (soft_limit / 2).clamp(32, 512).min(target_count.max(1))
}

/// Most `ping` programs run at once when datagram ICMP sockets are refused.
const PING_PROGRAM_CONCURRENCY: usize = 48;

/// Pings `targets` and returns those that replied with the measured round-trip
/// time where the ICMP socket supplied one. `on_progress` receives the number
/// of addresses checked and the number that replied so far.
async fn discover_hosts_via_icmp<F>(
    targets: Vec<Ipv4Addr>,
    probe_timeout: Duration,
    cancel: cancel::Token,
    mut on_progress: F,
) -> Vec<(Ipv4Addr, Option<Duration>)>
where
    F: FnMut(usize, usize),
{
    if targets.is_empty() {
        return Vec::new();
    }

    // Decide once whether this system lets us open datagram ICMP sockets.
    // A refusal for one address later is just "no answer" for that address,
    // never a switch to hundreds of ping processes half-way through.
    let use_socket = icmp::socket_available();
    let concurrency = if use_socket {
        icmp_probe_concurrency(targets.len())
    } else {
        PING_PROGRAM_CONCURRENCY.min(targets.len())
    };
    let mut discovered = Vec::new();

    let mut stream = stream::iter(targets.into_iter().map(|ip| {
        let mut probe_cancel = cancel.clone();
        async move {
            if probe_cancel.is_cancelled() {
                return None;
            }

            let ping = async {
                if use_socket {
                    match icmp::echo(ip, probe_timeout).await {
                        Ok(Some(rtt)) => Some((ip, Some(rtt))),
                        Ok(None) => None,
                        Err(error) => {
                            log::debug!("icmp probe failed for {}: {}", ip, error);
                            None
                        }
                    }
                } else {
                    ping_host_with_program(ip, probe_timeout)
                        .await
                        .then_some((ip, None))
                }
            };
            tokio::select! {
                biased;
                _ = probe_cancel.cancelled() => None,
                answer = ping => answer,
            }
        }
    }))
    .buffer_unordered(concurrency);

    let mut checked = 0usize;
    while let Some(result) = stream.next().await {
        if cancel.is_cancelled() {
            break;
        }

        checked += 1;
        if let Some(entry) = result {
            discovered.push(entry);
        }
        on_progress(checked, discovered.len());
    }

    discovered.sort_by_key(|(ip, _)| ipv4_to_u32(*ip));
    discovered
}

async fn ping_host_with_program(ip: Ipv4Addr, timeout_duration: Duration) -> bool {
    let ip_text = ip.to_string();
    let mut command = TokioCommand::new("ping");

    #[cfg(target_os = "windows")]
    {
        command
            .arg("-n")
            .arg("1")
            .arg("-w")
            .arg(timeout_duration.as_millis().to_string())
            .arg(&ip_text);
    }

    #[cfg(target_os = "macos")]
    {
        command
            .arg("-c")
            .arg("1")
            .arg("-W")
            .arg(timeout_duration.as_millis().to_string())
            .arg(&ip_text);
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let seconds = timeout_duration.as_secs().clamp(1, 5);
        command
            .arg("-c")
            .arg("1")
            .arg("-W")
            .arg(seconds.to_string())
            .arg(&ip_text);
    }

    command.kill_on_drop(true);

    match timeout(
        timeout_duration + Duration::from_millis(300),
        command.status(),
    )
    .await
    {
        Ok(Ok(status)) => status.success(),
        Ok(Err(error)) => {
            log::debug!("icmp probe failed for {}: {}", ip, error);
            false
        }
        Err(_) => false,
    }
}

struct ProbeResult {
    outcome: Option<PortProbeOutcome>,
    rtt: Option<Duration>,
}

struct PortScanRequest {
    ip: Ipv4Addr,
    ports: Arc<Vec<u16>>,
    timeout_duration: Duration,
    initial_rtt: Option<Duration>,
    calibrate: bool,
    port_concurrency: usize,
    connection_semaphore: Arc<Semaphore>,
    cancel: cancel::Token,
}

/// Probes the ports of one host. Returns the open ones, the first port that
/// answered at all (none: the host stayed silent) and the first round-trip time.
async fn scan_open_ports<F>(
    request: PortScanRequest,
    mut on_progress: F,
) -> (Vec<PortInfo>, Option<u16>, Option<Duration>)
where
    F: FnMut(usize, usize, usize),
{
    let PortScanRequest {
        ip,
        ports,
        timeout_duration,
        initial_rtt,
        calibrate,
        port_concurrency,
        connection_semaphore,
        cancel,
    } = request;
    let concurrency = port_concurrency.clamp(1, 1024).min(ports.len().max(1));
    let adaptive = Arc::new(AdaptiveTimeout::new(timeout_duration, initial_rtt));
    let total_ports = ports.len();
    let mut open_ports = Vec::new();
    let mut answered_port = None;
    let mut scanned_ports = 0usize;
    let mut found_open_ports = 0usize;
    let mut first_rtt = initial_rtt;

    on_progress(scanned_ports, total_ports, found_open_ports);

    let record = |result: ProbeResult,
                  open_ports: &mut Vec<PortInfo>,
                  answered_port: &mut Option<u16>,
                  scanned_ports: &mut usize,
                  found_open_ports: &mut usize,
                  first_rtt: &mut Option<Duration>| {
        *scanned_ports += 1;
        if let Some(rtt) = result.rtt {
            if first_rtt.is_none() {
                *first_rtt = Some(rtt);
            }
            adaptive.observe(rtt);
        }
        match result.outcome {
            Some(PortProbeOutcome::Open(port)) => {
                answered_port.get_or_insert(port.port);
                open_ports.push(port);
                *found_open_ports += 1;
            }
            Some(PortProbeOutcome::Reachable(port)) => {
                answered_port.get_or_insert(port);
            }
            None => {}
        }
    };

    let (calibration_ports, remaining_ports) = if calibrate && initial_rtt.is_none() {
        let split = CALIBRATION_PORT_COUNT.min(ports.len());
        (ports[..split].to_vec(), ports[split..].to_vec())
    } else {
        (Vec::new(), ports.as_ref().clone())
    };

    if !calibration_ports.is_empty() && !cancel.is_cancelled() {
        let calibration_timeout = timeout_duration
            .saturating_mul(2)
            .max(CALIBRATION_TIMEOUT_MIN)
            .min(ADAPTIVE_TIMEOUT_MAX);
        let calibration_count = calibration_ports.len();
        let mut stream = stream::iter(calibration_ports.into_iter().map(|port| {
            let mut probe_cancel = cancel.clone();
            let connection_semaphore = connection_semaphore.clone();
            async move {
                if probe_cancel.is_cancelled() {
                    return None;
                }
                let probe = probe_port_timed(
                    ip,
                    port,
                    banner_kind_for_port(port),
                    calibration_timeout,
                    connection_semaphore,
                );
                tokio::select! {
                    biased;
                    _ = probe_cancel.cancelled() => None,
                    result = probe => Some(result),
                }
            }
        }))
        .buffer_unordered(calibration_count.max(1));

        while let Some(item) = stream.next().await {
            if cancel.is_cancelled() {
                break;
            }
            if let Some(result) = item {
                record(
                    result,
                    &mut open_ports,
                    &mut answered_port,
                    &mut scanned_ports,
                    &mut found_open_ports,
                    &mut first_rtt,
                );
                on_progress(scanned_ports, total_ports, found_open_ports);
            }
        }
    }

    if !remaining_ports.is_empty() && !cancel.is_cancelled() {
        let remaining_ports = Arc::new(remaining_ports);
        let mut stream = stream::iter(remaining_ports.iter().copied().map(|port| {
            let mut probe_cancel = cancel.clone();
            let connection_semaphore = connection_semaphore.clone();
            let adaptive = adaptive.clone();
            async move {
                if probe_cancel.is_cancelled() {
                    return None;
                }
                let timeout_duration = adaptive.timeout();
                let probe = probe_port_timed(
                    ip,
                    port,
                    banner_kind_for_port(port),
                    timeout_duration,
                    connection_semaphore,
                );
                tokio::select! {
                    biased;
                    _ = probe_cancel.cancelled() => None,
                    result = probe => Some(result),
                }
            }
        }))
        .buffer_unordered(concurrency);

        while let Some(item) = stream.next().await {
            if cancel.is_cancelled() {
                break;
            }
            if let Some(result) = item {
                record(
                    result,
                    &mut open_ports,
                    &mut answered_port,
                    &mut scanned_ports,
                    &mut found_open_ports,
                    &mut first_rtt,
                );
                on_progress(scanned_ports, total_ports, found_open_ports);
            }
        }
    }

    open_ports.sort_by_key(|item| item.port);
    (open_ports, answered_port, first_rtt)
}

async fn probe_port_timed(
    ip: Ipv4Addr,
    port: u16,
    banner_kind: BannerKind,
    timeout_duration: Duration,
    connection_semaphore: Arc<Semaphore>,
) -> ProbeResult {
    const MAX_CONNECT_ATTEMPTS: usize = 2;

    let socket = SocketAddr::new(IpAddr::V4(ip), port);
    let _permit = match connection_semaphore.acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => {
            return ProbeResult {
                outcome: None,
                rtt: None,
            }
        }
    };

    for attempt in 1..=MAX_CONNECT_ATTEMPTS {
        let connect_started = Instant::now();
        match timeout(timeout_duration, TcpStream::connect(socket)).await {
            Ok(Ok(mut stream)) => {
                let connect_rtt = connect_started.elapsed();
                // Read the banner on this connection rather than opening a
                // second one: that doubled the sockets per open port.
                let banner = read_banner(&mut stream, ip, banner_kind).await;
                if let Err(error) = stream.shutdown().await {
                    log::debug!(
                        "graceful TCP shutdown failed for {}:{}: {}",
                        ip,
                        port,
                        error
                    );
                }

                return ProbeResult {
                    outcome: Some(PortProbeOutcome::Open(PortInfo {
                        port,
                        state: "open".to_string(),
                        service: service_name(port).map(ToString::to_string),
                        banner,
                    })),
                    rtt: Some(connect_rtt),
                };
            }
            Ok(Err(error)) if is_reachable_error(&error) => {
                return ProbeResult {
                    outcome: Some(PortProbeOutcome::Reachable(port)),
                    rtt: Some(connect_started.elapsed()),
                };
            }
            Ok(Err(error))
                if is_transient_probe_error(&error) && attempt < MAX_CONNECT_ATTEMPTS =>
            {
                log::warn!(
                    "transient TCP probe error for {}:{} on attempt {}/{}: {}; retrying",
                    ip,
                    port,
                    attempt,
                    MAX_CONNECT_ATTEMPTS,
                    error
                );
                sleep(Duration::from_millis(20)).await;
            }
            Ok(Err(error)) => {
                if is_transient_probe_error(&error) {
                    log::warn!(
                        "transient TCP probe error for {}:{} after {} attempts: {}",
                        ip,
                        port,
                        MAX_CONNECT_ATTEMPTS,
                        error
                    );
                } else {
                    log::debug!(
                        "unexpected TCP probe error for {}:{} kind={:?} os={:?} message={}",
                        ip,
                        port,
                        error.kind(),
                        error.raw_os_error(),
                        error
                    );
                }
                return ProbeResult {
                    outcome: None,
                    rtt: None,
                };
            }
            Err(_) => {
                return ProbeResult {
                    outcome: None,
                    rtt: None,
                }
            }
        }
    }

    ProbeResult {
        outcome: None,
        rtt: None,
    }
}

#[cfg(test)]
async fn probe_port(
    ip: Ipv4Addr,
    port: u16,
    banner_kind: BannerKind,
    timeout_duration: Duration,
    connection_semaphore: Arc<Semaphore>,
) -> Option<PortProbeOutcome> {
    probe_port_timed(
        ip,
        port,
        banner_kind,
        timeout_duration,
        connection_semaphore,
    )
    .await
    .outcome
}

/// Reverse DNS uses blocking `getnameinfo` calls. A 250 ms timeout drops the
/// async future, not the lookup, so bound how many blocking lookups can exist
/// at once: a dead resolver would otherwise leave one thread per host behind.
/// Sixteen slots match the names resolved concurrently; a slow server
/// (around 90 ms) still answers within the 250 ms wait.
const MAX_CONCURRENT_HOSTNAME_LOOKUPS: usize = 16;

fn hostname_lookup_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_HOSTNAME_LOOKUPS)))
}

async fn bounded_blocking<T, F>(semaphore: Arc<Semaphore>, job: F) -> Option<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = semaphore.acquire_owned().await.ok()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
    .ok()
}

async fn resolve_hostname(ip: Ipv4Addr) -> Option<String> {
    bounded_blocking(hostname_lookup_semaphore().clone(), move || {
        dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok()
    })
    .await
    .flatten()
    .and_then(|name| announce::sanitize_device_name(name.trim_end_matches('.')))
}

async fn resolve_hostname_with_timeout(ip: Ipv4Addr, max_wait: Duration) -> Option<String> {
    timeout(max_wait, resolve_hostname(ip)).await.ok().flatten()
}

#[derive(Default)]
struct PendingVendorLookups {
    vendors: HashMap<String, String>,
    misses: HashSet<String>,
    /// OUIs another host is already asking about in this scan, with the
    /// hosts waiting for that answer.
    in_flight: HashMap<String, Vec<oneshot::Sender<VendorLookup>>>,
}

type SharedVendorCache = Arc<Mutex<PendingVendorLookups>>;

enum VendorClaim {
    Done(VendorLookup),
    Wait(oneshot::Receiver<VendorLookup>),
    Claimed,
}

/// Returns the remembered answer for `oui`, joins an in-flight lookup, or
/// claims it so exactly one request leaves the machine per OUI per scan.
async fn claim_vendor_lookup(pending: &SharedVendorCache, oui: &str) -> VendorClaim {
    let mut cache = pending.lock().await;
    if let Some(vendor) = cache.vendors.get(oui) {
        return VendorClaim::Done(VendorLookup::Found(vendor.clone()));
    }
    if cache.misses.contains(oui) {
        return VendorClaim::Done(VendorLookup::NoMatch);
    }
    if let Some(waiters) = cache.in_flight.get_mut(oui) {
        let (sender, receiver) = oneshot::channel();
        waiters.push(sender);
        return VendorClaim::Wait(receiver);
    }
    cache.in_flight.insert(oui.to_string(), Vec::new());
    VendorClaim::Claimed
}

async fn finish_vendor_lookup(pending: &SharedVendorCache, oui: &str, result: VendorLookup) {
    let waiters = {
        let mut cache = pending.lock().await;
        let waiters = cache.in_flight.remove(oui).unwrap_or_default();
        match &result {
            VendorLookup::Found(vendor) => {
                cache.vendors.insert(oui.to_string(), vendor.clone());
            }
            VendorLookup::NoMatch => {
                cache.misses.insert(oui.to_string());
            }
            VendorLookup::Unavailable => {}
        }
        waiters
    };

    for sender in waiters {
        let _ = sender.send(result.clone());
    }
}

fn enrichment_concurrency() -> usize {
    available_workers().clamp(2, 12)
}

async fn snapshot_pending_vendors(
    pending_vendor_cache: &SharedVendorCache,
) -> (Vec<(String, String)>, Vec<String>) {
    let cache = pending_vendor_cache.lock().await;
    let vendors = cache
        .vendors
        .iter()
        .map(|(oui, vendor)| (oui.clone(), vendor.clone()))
        .collect();
    let misses = cache.misses.iter().cloned().collect();
    (vendors, misses)
}

/// The local interface address whose subnet contains the given addresses.
/// When networks overlap, the longest prefix wins. `None` for a routed
/// network or only loopback addresses, so the announcement question uses the
/// system default.
fn select_announcement_address_for_ips(
    ips: &[Ipv4Addr],
    interfaces: &[NetworkInterface],
) -> Option<Ipv4Addr> {
    let host_ips = ips
        .iter()
        .copied()
        .filter(|ip| !ip.is_loopback())
        .collect::<Vec<_>>();
    if host_ips.is_empty() {
        return None;
    }

    let mut best: Option<(usize, u8, Ipv4Addr)> = None;
    for interface in interfaces {
        let Ok(local_ip) = Ipv4Addr::from_str(&interface.ip) else {
            continue;
        };
        let Ok(network) = Ipv4Net::from_str(&interface.subnet) else {
            continue;
        };
        let matched = host_ips.iter().filter(|ip| network.contains(*ip)).count();
        if matched == 0 {
            continue;
        }
        let prefix = network.prefix_len();
        let replace = match best {
            None => true,
            Some((best_matched, best_prefix, _)) => {
                matched > best_matched || (matched == best_matched && prefix > best_prefix)
            }
        };
        if replace {
            best = Some((matched, prefix, local_ip));
        }
    }
    best.map(|(_, _, address)| address)
}

fn select_announcement_address(
    hosts: &[Host],
    interfaces: &[NetworkInterface],
) -> Option<Ipv4Addr> {
    let ips = hosts
        .iter()
        .filter_map(|host| Ipv4Addr::from_str(&host.ip).ok())
        .collect::<Vec<_>>();
    select_announcement_address_for_ips(&ips, interfaces)
}

/// The interface address for a scan's announcement listener, chosen from the
/// ends of the scanned network rather than from the hosts the scan later finds.
pub fn announcement_address_for_scan(options: &ScanOptions) -> Option<Ipv4Addr> {
    let interfaces = list_network_interfaces().ok()?;
    // A custom range may lie on another of this computer's networks than the
    // selected one.
    if let Ok(Some(addresses)) =
        custom_scan::parse_address_option(options.custom_addresses.as_deref())
    {
        return select_announcement_address_for_ips(&addresses, &interfaces);
    }
    let selected = select_interface(
        &interfaces,
        &options.interface_name,
        options.subnet.as_deref(),
    )
    .ok()?;
    let subnet = options
        .subnet
        .clone()
        .unwrap_or_else(|| selected.subnet.clone());
    let network = Ipv4Net::from_str(&subnet).ok()?;
    announcement_address_for_network(network)
}

pub fn announcement_address_for_network(network: Ipv4Net) -> Option<Ipv4Addr> {
    let interfaces = list_network_interfaces().ok()?;
    announcement_address_for_network_with(network, &interfaces)
}

fn announcement_address_for_network_with(
    network: Ipv4Net,
    interfaces: &[NetworkInterface],
) -> Option<Ipv4Addr> {
    let network_start = ipv4_to_u32(network.network());
    let broadcast = ipv4_to_u32(network.broadcast());
    let (first, last) = if network.prefix_len() >= 31 {
        (network.network(), network.broadcast())
    } else {
        (
            Ipv4Addr::from(network_start + 1),
            Ipv4Addr::from(broadcast - 1),
        )
    };
    select_announcement_address_for_ips(&[first, last], interfaces)
}

/// The interface address whose subnet contains one host being scanned alone.
pub fn announcement_address_for_host(ip: &str) -> Option<Ipv4Addr> {
    let ip = Ipv4Addr::from_str(ip).ok()?;
    if ip.is_loopback() {
        return None;
    }
    let interfaces = list_network_interfaces().ok()?;
    select_announcement_address_for_ips(&[ip], &interfaces)
}

async fn apply_announcements(
    mut host: Host,
    mdns_services: &[DiscoveredService],
    ssdp_locations: &HashMap<Ipv4Addr, String>,
) -> (Host, Option<announce::UpnpDescription>) {
    let Ok(ip) = Ipv4Addr::from_str(&host.ip) else {
        return (host, None);
    };
    let mdns_name = if mdns_services.is_empty() {
        None
    } else {
        announce::mdns_display_name(mdns_services)
    };
    let upnp = if ip.is_loopback() {
        None
    } else if let Some(location) = ssdp_locations.get(&ip) {
        announce::fetch_upnp_description(ip, location).await
    } else {
        None
    };
    let upnp_name = upnp
        .as_ref()
        .and_then(|description| description.friendly_name.clone());
    let has_smb_ports = host
        .open_ports
        .iter()
        .any(|port| matches!(port.port, 135 | 139 | 445));
    let netbios_name =
        if !ip.is_loopback() && mdns_name.is_none() && upnp_name.is_none() && has_smb_ports {
            announce::query_netbios_name(ip, Duration::from_millis(600)).await
        } else {
            None
        };

    if host.dns_name.is_none() && matches!(host.name_source.as_deref(), Some("reverse-dns") | None)
    {
        host.dns_name = host.name.clone();
    }
    let existing = host.name.clone().map(|name| {
        (
            name,
            host.name_source
                .clone()
                .unwrap_or_else(|| "reverse-dns".to_string()),
        )
    });
    let title = if mdns_name.is_none()
        && upnp_name.is_none()
        && netbios_name.is_none()
        && existing.is_none()
        && !ip.is_loopback()
    {
        announce::fetch_http_title(ip, &host).await
    } else {
        None
    };

    if let Some((name, source)) =
        announce::pick_detected_name(mdns_name, upnp_name, netbios_name, existing, title)
    {
        host.name = Some(name);
        host.name_source = Some(source);
    }
    (host, upnp)
}

pub async fn enrich_hosts_with_cache(
    hosts: Vec<Host>,
    storage: Arc<Storage>,
    online_lookups: bool,
) -> Vec<Host> {
    let probe_announcements = hosts.iter().any(|host| !host.ip.starts_with("127."));
    let heard = if probe_announcements {
        let announcement_address = list_network_interfaces()
            .ok()
            .and_then(|interfaces| select_announcement_address(&hosts, &interfaces));
        let (mdns, ssdp) = tokio::join!(
            sweep_mdns_services(announcement_address),
            announce::sweep_ssdp_locations(announcement_address)
        );
        announce::HeardAnnouncements::from_sweeps(mdns, ssdp)
    } else {
        announce::HeardAnnouncements::default()
    };
    enrich_hosts_with_announcements(hosts, storage, online_lookups, heard).await
}

/// Enriches hosts with announcements already heard by a background listener,
/// without waiting for another mDNS/SSDP sweep.
pub async fn enrich_hosts_with_announcements(
    hosts: Vec<Host>,
    storage: Arc<Storage>,
    online_lookups: bool,
    heard: announce::HeardAnnouncements,
) -> Vec<Host> {
    let arp_table = Arc::new(read_arp_table().await);
    let mdns_services_by_host = Arc::new(heard.mdns_services);
    let ssdp_locations_by_host = Arc::new(heard.ssdp_locations);
    let pending_vendor_cache: SharedVendorCache =
        Arc::new(Mutex::new(PendingVendorLookups::default()));
    let concurrency = enrichment_concurrency().min(hosts.len().max(1));

    let mut indexed_hosts = Vec::with_capacity(hosts.len());
    let mut new_fingerbank_results = Vec::new();

    let mut stream = stream::iter(hosts.into_iter().enumerate().map(|(index, host)| {
        let storage = storage.clone();
        let arp_table = arp_table.clone();
        let mdns_services_by_host = mdns_services_by_host.clone();
        let ssdp_locations_by_host = ssdp_locations_by_host.clone();
        let pending_vendor_cache = pending_vendor_cache.clone();
        async move {
            let mac = arp_table.get(&host.ip).cloned();
            let ip = Ipv4Addr::from_str(&host.ip).ok();
            let mdns_services = ip
                .and_then(|ip| mdns_services_by_host.get(&ip))
                .map(|services| services.as_slice())
                .unwrap_or_default();
            let (mut host, upnp) =
                apply_announcements(host, mdns_services, &ssdp_locations_by_host).await;
            let (fingerprint, fingerbank_result) = build_fingerprint(
                &host,
                mac,
                mdns_services,
                upnp.as_ref(),
                &storage,
                pending_vendor_cache,
                online_lookups.then(http_client),
            )
            .await;
            host.fingerprint = Some(fingerprint);
            (index, host, fingerbank_result)
        }
    }))
    .buffer_unordered(concurrency);

    while let Some((index, enriched_host, fingerbank_result)) = stream.next().await {
        indexed_hosts.push((index, enriched_host));

        if let Some(entry) = fingerbank_result {
            new_fingerbank_results.push(entry);
        }
    }

    indexed_hosts.sort_by_key(|(index, _)| *index);
    let enriched_hosts = indexed_hosts
        .into_iter()
        .map(|(_, host)| host)
        .collect::<Vec<Host>>();

    let (new_vendors, new_vendor_misses) = snapshot_pending_vendors(&pending_vendor_cache).await;

    if let Err(error) = storage.record_vendor_lookups(new_vendors, new_vendor_misses) {
        log::warn!("Failed to persist OUI vendor cache: {}", error);
    }

    if let Err(error) = storage.cache_fingerbank_results(new_fingerbank_results) {
        log::warn!("Failed to persist Fingerbank cache: {}", error);
    }

    enriched_hosts
}

pub async fn enrich_host_with_cache(
    host: Host,
    storage: Arc<Storage>,
    online_lookups: bool,
) -> Host {
    let ip = Ipv4Addr::from_str(&host.ip).ok();
    let probe_announcements = ip.is_some_and(|ip| !ip.is_loopback());
    let heard = if probe_announcements {
        let announcement_address = list_network_interfaces().ok().and_then(|interfaces| {
            select_announcement_address(std::slice::from_ref(&host), &interfaces)
        });
        let (mdns, ssdp) = tokio::join!(
            sweep_mdns_services(announcement_address),
            announce::sweep_ssdp_locations(announcement_address)
        );
        announce::HeardAnnouncements::from_sweeps(mdns, ssdp)
    } else {
        announce::HeardAnnouncements::default()
    };
    enrich_host_with_announcements(host, storage, online_lookups, heard).await
}

/// Single-host enrichment using announcements already heard by a background
/// listener, without running another sweep.
pub async fn enrich_host_with_announcements(
    host: Host,
    storage: Arc<Storage>,
    online_lookups: bool,
    heard: announce::HeardAnnouncements,
) -> Host {
    let arp_table = read_arp_table().await;
    let mac = arp_table.get(&host.ip).cloned();
    let ip = Ipv4Addr::from_str(&host.ip).ok();
    let mdns_services_by_host = heard.mdns_services;
    let ssdp_locations_by_host = heard.ssdp_locations;
    let mdns_services = ip
        .and_then(|ip| mdns_services_by_host.get(&ip))
        .map(|services| services.as_slice())
        .unwrap_or_default();
    let pending_vendor_cache: SharedVendorCache =
        Arc::new(Mutex::new(PendingVendorLookups::default()));

    let (mut host, upnp) = apply_announcements(host, mdns_services, &ssdp_locations_by_host).await;
    let (fingerprint, fingerbank_result) = build_fingerprint(
        &host,
        mac,
        mdns_services,
        upnp.as_ref(),
        &storage,
        pending_vendor_cache.clone(),
        online_lookups.then(http_client),
    )
    .await;
    host.fingerprint = Some(fingerprint);

    if let Some(entry) = fingerbank_result {
        if let Err(error) = storage.cache_fingerbank_results(vec![entry]) {
            log::warn!("Failed to persist Fingerbank cache: {}", error);
        }
    }

    let (new_vendors, new_vendor_misses) = snapshot_pending_vendors(&pending_vendor_cache).await;

    if let Err(error) = storage.record_vendor_lookups(new_vendors, new_vendor_misses) {
        log::warn!("Failed to persist OUI vendor cache: {}", error);
    }

    host
}

/// Fingerbank accepts a host name, so send only a network name (reverse DNS
/// or NetBIOS), never a display name announced by a device or scraped from a
/// web page.
fn fingerbank_hostname(host: &Host) -> Option<&str> {
    match host.name_source.as_deref() {
        Some("reverse-dns") | Some("netbios") | None => host.name.as_deref(),
        _ => None,
    }
}

/// Builds a host's fingerprint from what the latest scan saw. Everything is
/// recomputed each time so types, OS guesses and notes follow the current
/// ports; only network lookups (OUI vendor, Fingerbank) come from caches.
/// Returns a new Fingerbank answer to cache, if one was fetched. `online` is
/// the client for the online services, or `None` when nothing may be asked.
async fn build_fingerprint(
    host: &Host,
    mac_address: Option<String>,
    mdns_services: &[DiscoveredService],
    upnp: Option<&announce::UpnpDescription>,
    storage: &Arc<Storage>,
    pending_vendor_cache: SharedVendorCache,
    online: Option<&reqwest::Client>,
) -> (DeviceFingerprint, Option<(String, FingerbankResult)>) {
    let mut sources = Vec::new();
    let mut notes = Vec::new();
    let mut discovered_services = Vec::new();

    if mac_address.is_some() {
        sources.push("arp-table".to_string());
    }

    let oui = mac_address.as_deref().and_then(oui_from_mac);
    // Randomized "private" addresses (phones, tablets, VMs, containers) have
    // no registered vendor, so online lookups would only leak an identifier.
    let private_mac = mac_address
        .as_deref()
        .is_some_and(is_locally_administered_mac);

    let mut vendor = None;
    if let Some(ref oui_value) = oui {
        if let Some(cached_vendor) = {
            let cache = pending_vendor_cache.lock().await;
            cache.vendors.get(oui_value).cloned()
        } {
            vendor = Some(cached_vendor.clone());
            sources.push("oui-cache".to_string());
        }

        if vendor.is_none() {
            if let Ok(Some(value)) = storage.get_cached_vendor(oui_value) {
                vendor = Some(value);
                sources.push("oui-cache".to_string());
            }
        }

        if vendor.is_none() {
            if let Some(mac) = mac_address.as_deref() {
                if let Some(local_vendor) = local_oui_vendor(mac) {
                    {
                        let mut cache = pending_vendor_cache.lock().await;
                        cache
                            .vendors
                            .insert(oui_value.clone(), local_vendor.clone());
                    }
                    vendor = Some(local_vendor);
                    sources.push("oui-local".to_string());
                }
            }
        }
    }

    if vendor.is_none() && !private_mac {
        if let (Some(oui_value), Some(http)) = (oui.as_ref(), online) {
            let recently_unknown = match storage.is_known_unknown_vendor(oui_value) {
                Ok(known) => known,
                Err(error) => {
                    log::warn!("Failed to read OUI miss cache for {}: {}", oui_value, error);
                    false
                }
            };

            if !recently_unknown {
                let lookup = match claim_vendor_lookup(&pending_vendor_cache, oui_value).await {
                    VendorClaim::Done(result) => result,
                    VendorClaim::Wait(receiver) => {
                        receiver.await.unwrap_or(VendorLookup::Unavailable)
                    }
                    VendorClaim::Claimed => {
                        let result = lookup_vendor_via_maclookup(oui_value, http).await;
                        finish_vendor_lookup(&pending_vendor_cache, oui_value, result.clone())
                            .await;
                        result
                    }
                };

                if let VendorLookup::Found(lookup_vendor) = lookup {
                    vendor = Some(lookup_vendor);
                    sources.push("maclookup-app".to_string());
                }
            }
        }
    }

    if private_mac && vendor.is_none() {
        notes
            .push("private (randomized) MAC address, so there is no vendor to look up".to_string());
    }

    let mut manufacturer = vendor.clone();
    let mut model_guess = None;
    let mut device_type = None;
    let mut os_guess = None;
    let mut confidence = 10u8;

    let mut fingerbank_to_cache = None;
    if let Some(mac) = mac_address.as_deref().filter(|_| !private_mac) {
        let cached = match storage.get_cached_fingerbank(mac) {
            Ok(cached) => cached,
            Err(error) => {
                log::warn!("Failed to read Fingerbank cache for {}: {}", mac, error);
                None
            }
        };
        let from_cache = cached.is_some();

        let fingerbank = match cached {
            Some(result) => Some(result),
            None => {
                let answer = match online {
                    Some(http) => lookup_fingerbank(mac, fingerbank_hostname(host), http).await,
                    None => FingerbankLookup::Unavailable,
                };
                match answer {
                    FingerbankLookup::Found(result) => {
                        fingerbank_to_cache = Some((mac.to_string(), result.clone()));
                        Some(result)
                    }
                    FingerbankLookup::NoMatch => {
                        let no_match = FingerbankResult::no_match(Utc::now().to_rfc3339());
                        fingerbank_to_cache = Some((mac.to_string(), no_match));
                        None
                    }
                    FingerbankLookup::Unavailable => None,
                }
            }
        }
        .filter(|result| !result.is_no_match());

        if let Some(fingerbank) = fingerbank {
            sources.push(
                if from_cache {
                    "fingerbank-cache"
                } else {
                    "fingerbank"
                }
                .to_string(),
            );

            if manufacturer.is_none() {
                manufacturer = fingerbank.vendor.clone();
            }
            if vendor.is_none() {
                vendor = fingerbank.vendor.clone();
            }

            model_guess = fingerbank.model.or(model_guess);
            device_type = fingerbank.device_type.or(device_type);
            os_guess = fingerbank.os_guess.or(os_guess);

            if let Some(score) = fingerbank.confidence {
                confidence = confidence.max(score);
            } else {
                confidence = confidence.max(75);
            }
        }
    }

    let banner_os = extract_os_from_banners(&host.open_ports);
    if let Some((software, os)) = &banner_os {
        sources.push("banner-grab".to_string());
        if let Some(s) = software {
            notes.push(format!("detected software: {}", s));
        }
        if os_guess.is_none() {
            if let Some(o) = os {
                os_guess = Some(o.clone());
            }
        }
    }

    if let Some(description) = upnp {
        if !description.is_empty() {
            sources.push("upnp".to_string());
            if let Some(name) = &description.friendly_name {
                notes.push(format!("UPnP name: {}", name));
            }
            if let Some(upnp_manufacturer) = &description.manufacturer {
                notes.push(format!("UPnP manufacturer: {}", upnp_manufacturer));
                if manufacturer.is_none() {
                    manufacturer = Some(upnp_manufacturer.clone());
                }
            }
            if let Some(model) = &description.model_name {
                notes.push(format!("UPnP model: {}", model));
            }
        }
    }

    let (heuristic_type, heuristic_os, heuristic_model, heuristic_notes, heuristic_boost) =
        infer_device_profile(host, vendor.as_deref(), manufacturer.as_deref());

    let announced_model = if mdns_services.is_empty() {
        None
    } else {
        announce::mdns_model(mdns_services)
    };
    if !mdns_services.is_empty() {
        sources.push("mdns".to_string());
        let mut seen_services = HashSet::new();
        for service in mdns_services {
            if seen_services.insert(service.service_type.clone()) {
                discovered_services.push(service.service_type.clone());
                notes.push(format!("mDNS service: {}", service.service_type));
            }
        }
        if let Some(model) = &announced_model {
            notes.push(format!("mDNS model: {}", model));
        }
        confidence = confidence.saturating_add(10);
    }
    let (mdns_type, mdns_os, mdns_model, mdns_notes) = if !mdns_services.is_empty() {
        infer_device_from_mdns(
            mdns_services,
            heuristic_type.as_deref(),
            host.name.as_deref(),
        )
    } else {
        (None, None, None, Vec::new())
    };
    let announced_kind = announced_model
        .as_deref()
        .and_then(announce::apple_model_kind);
    if let Some(kind) = announced_kind {
        device_type = Some(kind.to_string());
    } else if device_type.is_none() {
        device_type = mdns_type.clone().or_else(|| heuristic_type.clone());
    } else if matches!(device_type.as_deref(), Some("Apple device")) {
        if let Some(kind) = mdns_type.as_deref().filter(|kind| *kind != "Apple device") {
            device_type = Some(kind.to_string());
        }
    }
    if device_type.is_none() {
        if let Some(kind) = upnp.and_then(announce::kind_from_upnp) {
            device_type = Some(kind.to_string());
        }
    }
    if os_guess.is_none() {
        os_guess = heuristic_os.or(mdns_os);
    }
    if model_guess.is_none() {
        model_guess = heuristic_model
            .or_else(|| announced_model.clone())
            .or(mdns_model);
    }
    if let Some(model) = model_guess.as_deref() {
        if !service_model_fits_device_type(model, device_type.as_deref()) {
            model_guess = None;
        }
    }
    if let Some(description) = upnp {
        if let Some(upnp_model) = description.model_or_name() {
            let generic = matches!(
                model_guess.as_deref(),
                Some(
                    "Apple AirPlay device"
                        | "Google Cast device"
                        | "Spotify Connect speaker"
                        | "Apple HomeKit device"
                )
            );
            if model_guess.is_none() || generic {
                model_guess = Some(upnp_model);
            }
        }
    }

    notes.extend(mdns_notes);
    notes.extend(heuristic_notes);

    if mac_address.is_some() {
        confidence = confidence.saturating_add(20);
    }
    if vendor.is_some() {
        confidence = confidence.saturating_add(15);
    }
    if host.name.is_some() {
        confidence = confidence.saturating_add(8);
        if let Some(name) = host.name.as_ref() {
            let source = host.name_source.as_deref().unwrap_or("reverse-dns");
            sources.push(source.to_string());
            let label = match source {
                "mdns" => "mDNS name",
                "upnp" => "UPnP name",
                "netbios" => "NetBIOS name",
                "http-title" => "web page title",
                _ => "reverse DNS name",
            };
            notes.push(format!("{}: {}", label, name));
        }
    }

    confidence = confidence.saturating_add(heuristic_boost);
    confidence = confidence.clamp(5, 99);

    if !host.open_ports.is_empty() {
        let preview = host
            .open_ports
            .iter()
            .take(6)
            .map(|port| {
                if let Some(service) = &port.service {
                    format!("{}:{}", port.port, service)
                } else {
                    port.port.to_string()
                }
            })
            .collect::<Vec<String>>()
            .join(", ");
        notes.push(format!("open services: {}", preview));
    }

    dedup_strings(&mut sources);
    dedup_strings(&mut notes);
    dedup_strings(&mut discovered_services);

    let fingerprint = DeviceFingerprint {
        mac_address,
        oui,
        vendor,
        manufacturer,
        model_guess,
        device_type,
        os_guess,
        confidence,
        sources,
        notes,
        discovered_services,
        last_updated: Utc::now().to_rfc3339(),
    };

    (fingerprint, fingerbank_to_cache)
}

fn extract_os_from_banners(ports: &[PortInfo]) -> Option<(Option<String>, Option<String>)> {
    for port in ports {
        if let Some(banner) = &port.banner {
            if banner.starts_with("SSH-") {
                if let Some((software, os)) = parse_ssh_banner(banner) {
                    return Some((software, os));
                }
            } else if banner_kind_for_port(port.port) == BannerKind::HttpServerHeader {
                if let Some((software, os)) = parse_http_server_banner(banner) {
                    return Some((software, os));
                }
            }
        }
    }
    None
}

fn host_name_is_apple_media(name: Option<&str>) -> bool {
    let mut normalized = normalize_hint_text(name.unwrap_or_default());
    normalized.retain(|ch| !ch.is_whitespace());
    normalized.contains("appletv") || normalized.contains("homepod")
}

/// True when a model guessed from an mDNS service agrees with the device kind
/// that was finally chosen.
fn service_model_fits_device_type(model: &str, device_type: Option<&str>) -> bool {
    match model {
        "Apple AirPlay device"
        | "Google Cast device"
        | "Spotify Connect speaker"
        | "Apple iTunes/Home Sharing device" => device_type == Some("Media device"),
        "Apple HomeKit device" => device_type == Some("IoT device"),
        "Apple Mac/iOS device" => device_type == Some("Apple device"),
        "Apple mobile device" => device_type == Some("Mobile device"),
        _ => true,
    }
}

fn infer_device_from_mdns(
    services: &[DiscoveredService],
    from_ports: Option<&str>,
    host_name: Option<&str>,
) -> (Option<String>, Option<String>, Option<String>, Vec<String>) {
    let mut device_type = None;
    let mut os_guess = None;
    let mut model_guess = None;
    let mut notes = Vec::new();
    let announced_model = announce::mdns_model(services);
    let announced_kind = announced_model
        .as_deref()
        .and_then(announce::apple_model_kind);
    let has = |service_type: &str| {
        services
            .iter()
            .any(|service| service.service_type == service_type)
    };

    let companion_link = has("_companion-link._tcp");
    let sleep_proxy = has("_sleep-proxy._udp");
    let airplay = has("_airplay._tcp") || has("_raop._tcp");
    let printer = has("_ipp._tcp") || has("_printer._tcp") || has("_pdl-datastream._tcp");
    let cast = has("_googlecast._tcp");
    let homekit = has("_hap._tcp") || has("_homekit._tcp");
    let spotify = has("_spotify-connect._tcp");
    let apple_media = has("_daap._tcp") || has("_dacp._tcp");
    let file_sharing = has("_smb._tcp") || has("_afpovertcp._tcp");

    if printer {
        notes.push("Printer service detected via mDNS".to_string());
    }
    if airplay {
        notes.push("AirPlay service detected via mDNS".to_string());
    }
    if cast {
        notes.push("Google Cast service detected via mDNS".to_string());
    }
    if spotify {
        notes.push("Spotify Connect service detected via mDNS".to_string());
    }
    if apple_media {
        notes.push("Apple media sharing detected via mDNS".to_string());
    }
    if homekit {
        notes.push("HomeKit service detected via mDNS".to_string());
    }
    if file_sharing {
        notes.push("File sharing service detected via mDNS".to_string());
    }
    if companion_link {
        notes.push("Apple Companion Link detected via mDNS".to_string());
    }

    // 1. An announced Apple model decides first.
    if let Some(kind) = announced_kind {
        match kind {
            "Apple device" => {
                set_if_none(&mut device_type, "Apple device");
                set_if_none(&mut os_guess, "Apple OS family");
            }
            "Mobile device" => {
                set_if_none(&mut device_type, "Mobile device");
                set_if_none(&mut os_guess, "Apple iOS/iPadOS family");
            }
            "Media device" => {
                set_if_none(&mut device_type, "Media device");
            }
            _ => {}
        }
        if model_guess.is_none() {
            model_guess = announced_model;
        }
        return (device_type, os_guess, model_guess, notes);
    }

    // 2. Names with Apple TV or HomePod are media devices, regardless of the
    //    maker hint their name also contains.
    if host_name_is_apple_media(host_name) {
        set_if_none(&mut device_type, "Media device");
        if airplay {
            set_if_none(&mut model_guess, "Apple AirPlay device");
        } else if cast {
            set_if_none(&mut model_guess, "Google Cast device");
        }
        if model_guess.is_none() {
            model_guess = announced_model;
        }
        return (device_type, os_guess, model_guess, notes);
    }

    // 3. Companion Link without a sleep proxy marks a Mac or an iPhone/iPad.
    if companion_link && !sleep_proxy {
        if from_ports == Some("Mobile device") {
            set_if_none(&mut device_type, "Mobile device");
            set_if_none(&mut os_guess, "Apple iOS/iPadOS family");
            set_if_none(&mut model_guess, "Apple mobile device");
        } else {
            set_if_none(&mut device_type, "Apple device");
            set_if_none(&mut os_guess, "Apple OS family");
            set_if_none(&mut model_guess, "Apple Mac/iOS device");
        }
        return (device_type, os_guess, model_guess, notes);
    }

    // Apple TVs and HomePods are sleep proxies and stay media devices.
    if companion_link && sleep_proxy {
        set_if_none(&mut device_type, "Media device");
        set_if_none(&mut os_guess, "Apple OS family");
        if airplay {
            set_if_none(&mut model_guess, "Apple AirPlay device");
        }
        return (device_type, os_guess, model_guess, notes);
    }

    // 4. When maker or name already say Apple device and there is no sleep
    //    proxy, AirPlay, printer and file sharing services do not change it.
    if from_ports == Some("Apple device") && !sleep_proxy {
        set_if_none(&mut device_type, "Apple device");
        set_if_none(&mut os_guess, "Apple OS family");
        return (device_type, os_guess, model_guess, notes);
    }

    // 5. AirPlay/RAOP, Google Cast and printer services decide for others.
    if printer {
        set_if_none(&mut device_type, "Printer");
    }
    if airplay {
        set_if_none(&mut device_type, "Media device");
        set_if_none(&mut model_guess, "Apple AirPlay device");
    }
    if cast {
        set_if_none(&mut device_type, "Media device");
        set_if_none(&mut model_guess, "Google Cast device");
    }

    // 6. HomeKit, Spotify Connect, iTunes sharing and file sharing also run
    //    on ordinary computers, NAS boxes, home servers and cameras, so they
    //    only decide when ports and name have not. File sharing may still
    //    refine a plain Workstation/Server.
    if from_ports.is_none() {
        if device_type.is_none() && homekit {
            set_if_none(&mut device_type, "IoT device");
            set_if_none(&mut model_guess, "Apple HomeKit device");
        }
        if device_type.is_none() && spotify {
            set_if_none(&mut device_type, "Media device");
            set_if_none(&mut model_guess, "Spotify Connect speaker");
        }
        if device_type.is_none() && apple_media {
            set_if_none(&mut device_type, "Media device");
            set_if_none(&mut model_guess, "Apple iTunes/Home Sharing device");
        }
        if device_type.is_none() && file_sharing {
            set_if_none(&mut device_type, "File server");
        }
    } else if file_sharing && from_ports == Some("Workstation/Server") {
        set_if_none(&mut device_type, "File server");
    }

    if model_guess.is_none() {
        model_guess = announced_model;
    }

    (device_type, os_guess, model_guess, notes)
}

fn dedup_strings(values: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    values.retain(|item| seen.insert(item.to_ascii_lowercase()));
}

/// True for locally administered MACs (bit 0x02 of the first octet): the
/// randomized "private" addresses of phones and tablets, plus VMs and
/// containers. They have no registered vendor.
fn is_locally_administered_mac(mac: &str) -> bool {
    normalize_mac(mac)
        .and_then(|normalized| u8::from_str_radix(&normalized[..2], 16).ok())
        .is_some_and(|first_octet| first_octet & 0x02 != 0)
}

fn oui_from_mac(mac: &str) -> Option<String> {
    let normalized = normalize_mac(mac)?;
    let segments: Vec<&str> = normalized.split(':').collect();
    if segments.len() == 6 {
        Some(format!("{}:{}:{}", segments[0], segments[1], segments[2]))
    } else {
        None
    }
}

pub(crate) fn normalize_mac(mac: &str) -> Option<String> {
    let compact = mac.trim().replace('-', ":").to_ascii_uppercase();
    let parts: Vec<&str> = compact.split(':').collect();
    if parts.len() != 6 {
        return None;
    }

    let mut normalized_parts = Vec::new();
    for part in parts {
        if part.is_empty() || part.len() > 2 || !part.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return None;
        }

        if part.len() == 1 {
            normalized_parts.push(format!("0{}", part));
        } else {
            normalized_parts.push(part.to_string());
        }
    }

    Some(normalized_parts.join(":"))
}

#[cfg(any(not(target_os = "linux"), test))]
fn extract_ipv4_from_arp_line(line: &str) -> Option<Ipv4Addr> {
    line.split_whitespace().find_map(|token| {
        let candidate = token.trim_matches(|ch: char| !(ch.is_ascii_digit() || ch == '.'));
        if candidate.is_empty() {
            return None;
        }

        Ipv4Addr::from_str(candidate).ok()
    })
}

#[cfg(any(not(target_os = "linux"), test))]
fn extract_mac_from_arp_line(line: &str) -> Option<String> {
    line.split_whitespace().find_map(|token| {
        if token.to_ascii_lowercase().contains("incomplete") {
            return None;
        }

        let candidate =
            token.trim_matches(|ch: char| !(ch.is_ascii_hexdigit() || ch == ':' || ch == '-'));
        if candidate.is_empty() {
            return None;
        }

        normalize_mac(candidate)
    })
}

/// Reads the kernel's neighbour table: MAC addresses by IPv4 address. Losing it
/// costs every MAC, and with it vendor lookup, device-type inference and Wake
/// on LAN, so a failure is a warning.
///
/// Linux has the table as a file, so no package needs a program for it. That
/// matters most for the Flatpak, whose sandbox has neither `ip` nor `arp`.
#[cfg(target_os = "linux")]
async fn try_read_arp_table() -> Option<HashMap<String, String>> {
    const TABLE: &str = "/proc/net/arp";

    match tokio::fs::read_to_string(TABLE).await {
        Ok(table) => Some(parse_proc_net_arp(&table)),
        Err(error) => {
            log::warn!("no neighbour table: {TABLE}: {error}");
            None
        }
    }
}

/// Parses `/proc/net/arp`. An address that never answered is listed too, with
/// zeros for its MAC and without the "complete" flag.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_net_arp(table: &str) -> HashMap<String, String> {
    const ATF_COM: u32 = 0x2;

    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<&str>>();
            let ip = Ipv4Addr::from_str(fields.first()?).ok()?;
            let flags = u32::from_str_radix(fields.get(2)?.strip_prefix("0x")?, 16).ok()?;
            let mac = normalize_mac(fields.get(3)?)?;

            (flags & ATF_COM != 0).then(|| (ip.to_string(), mac))
        })
        .collect()
}

/// Every address that has a line in `/proc/net/arp`, complete or not. An
/// address the kernel was asked to resolve stays listed as incomplete
/// (flags 0x0) for about three seconds, which proves the request was made.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_net_arp_listed(table: &str) -> HashSet<Ipv4Addr> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<&str>>();
            let ip = Ipv4Addr::from_str(fields.first()?).ok()?;
            u32::from_str_radix(fields.get(2)?.strip_prefix("0x")?, 16).ok()?;
            Some(ip)
        })
        .collect()
}

#[cfg(target_os = "linux")]
async fn try_read_neighbour_addresses() -> Option<HashSet<Ipv4Addr>> {
    const TABLE: &str = "/proc/net/arp";

    match tokio::fs::read_to_string(TABLE).await {
        Ok(table) => Some(parse_proc_net_arp_listed(&table)),
        Err(error) => {
            log::warn!("no neighbour table: {TABLE}: {error}");
            None
        }
    }
}

/// macOS and Windows `arp` output omitted unresolved entries, so absence from
/// it is not proof that an address was never asked; callers treat every
/// target as asked there.
#[cfg(not(target_os = "linux"))]
async fn try_read_neighbour_addresses() -> Option<HashSet<Ipv4Addr>> {
    None
}

/// Reads the kernel's neighbour table: MAC addresses by IPv4 address. Losing it
/// costs every MAC, and with it vendor lookup, device-type inference and Wake
/// on LAN, so a failure is a warning.
#[cfg(not(target_os = "linux"))]
async fn try_read_arp_table() -> Option<HashMap<String, String>> {
    #[cfg(target_os = "windows")]
    const ARGUMENT: &str = "-a";
    #[cfg(not(target_os = "windows"))]
    const ARGUMENT: &str = "-an";

    tokio::task::spawn_blocking(move || {
        let mut table = HashMap::new();

        let output = match StdCommand::new("arp").arg(ARGUMENT).output() {
            Ok(output) if output.status.success() => output,
            Ok(output) => {
                log::warn!(
                    "no neighbour table: `arp {ARGUMENT}` exited with {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
                return None;
            }
            // A missing binary surfaces here rather than as a status.
            Err(error) => {
                log::warn!("no neighbour table: `arp {ARGUMENT}` did not run: {error}");
                return None;
            }
        };

        let content = String::from_utf8_lossy(&output.stdout);
        for line in content.lines() {
            let Some(ip) = extract_ipv4_from_arp_line(line) else {
                continue;
            };

            if ip.is_unspecified() {
                continue;
            }

            let Some(mac) = extract_mac_from_arp_line(line) else {
                continue;
            };

            table.insert(ip.to_string(), mac);
        }

        Some(table)
    })
    .await
    .ok()
    .flatten()
}

async fn read_arp_table() -> HashMap<String, String> {
    try_read_arp_table().await.unwrap_or_default()
}

fn local_oui_database() -> &'static OuiDb {
    static DB: OnceLock<OuiDb> = OnceLock::new();
    DB.get_or_init(OuiDb::bundled)
}

fn local_oui_vendor(mac: &str) -> Option<String> {
    let normalized_mac = normalize_mac(mac)?;
    let entry = local_oui_database().lookup(&normalized_mac)?;

    first_non_empty(vec![
        entry.vendor_detail.clone(),
        Some(entry.vendor.clone()),
    ])
}

const HTTP_USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

fn http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(2))
            .user_agent(HTTP_USER_AGENT)
            .build()
            .expect("failed to build HTTP client")
    })
}

/// Vendor lookups need only the OUI (the first three octets), so that is all
/// that leaves the machine. The API accepts `AA:BB:CC`. Vendors on MA-M and
/// MA-S blocks (28- and 36-bit prefixes) resolve to the block owner, but the
/// bundled local database, consulted first, covers most of those.
fn maclookup_url(oui: &str) -> String {
    format!("https://api.maclookup.app/v2/macs/{}", oui)
}

#[derive(Clone)]
enum VendorLookup {
    Found(String),
    /// The service answered definitively that the OUI has no vendor.
    NoMatch,
    /// Network or server problem; ask again next time.
    Unavailable,
}

fn vendor_from_maclookup_value(value: &Value) -> VendorLookup {
    if let Some(vendor) = first_non_empty(vec![
        string_at_path(value, &["company"]),
        string_at_path(value, &["vendor"]),
        string_at_path(value, &["organization"]),
        string_at_path(value, &["vendorDetails", "companyName"]),
        string_at_path(value, &["vendorDetails", "company"]),
        string_at_path(value, &["vendorDetails", "organizationName"]),
        string_at_path(value, &["blockDetails", "organizationName"]),
    ]) {
        return VendorLookup::Found(vendor);
    }

    if value.get("found").and_then(Value::as_bool) == Some(false) {
        return VendorLookup::NoMatch;
    }

    VendorLookup::Unavailable
}

async fn lookup_vendor_via_maclookup(oui: &str, http: &reqwest::Client) -> VendorLookup {
    let response = match http
        .get(maclookup_url(oui))
        .timeout(std::time::Duration::from_secs(2))
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => return VendorLookup::Unavailable,
    };

    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return VendorLookup::NoMatch;
    }
    if !response.status().is_success() {
        return VendorLookup::Unavailable;
    }

    match response.json::<Value>().await {
        Ok(value) => vendor_from_maclookup_value(&value),
        Err(_) => VendorLookup::Unavailable,
    }
}

struct FingerbankQueryParams<'a> {
    mac: &'a str,
    hostname: Option<&'a str>,
    dhcp_fingerprint: Option<&'a str>,
    dhcp_vendor: Option<&'a str>,
    user_agents: Option<Vec<&'a str>>,
    fqdn: Option<&'a str>,
}

/// Outcome of a Fingerbank query. Only `Found` and `NoMatch` are cached;
/// `Unavailable` (no API key, network or server error) is retried next scan.
enum FingerbankLookup {
    Found(FingerbankResult),
    NoMatch,
    Unavailable,
}

async fn lookup_fingerbank_with_params(
    params: FingerbankQueryParams<'_>,
    http: &reqwest::Client,
) -> FingerbankLookup {
    lookup_fingerbank_response(params, http)
        .await
        .unwrap_or(FingerbankLookup::Unavailable)
}

async fn lookup_fingerbank_response(
    params: FingerbankQueryParams<'_>,
    http: &reqwest::Client,
) -> Option<FingerbankLookup> {
    let api_key = std::env::var("FINGERBANK_API_KEY").ok()?;

    let mut request = http
        .get("https://api.fingerbank.org/api/v2/combinations/interrogate")
        .query(&[("key", api_key.as_str()), ("mac", params.mac)]);

    if let Some(hostname) = params.hostname {
        request = request.query(&[("hostname", hostname)]);
    }

    if let Some(dhcp_fingerprint) = params.dhcp_fingerprint {
        request = request.query(&[("dhcp_fingerprint", dhcp_fingerprint)]);
    }

    if let Some(dhcp_vendor) = params.dhcp_vendor {
        request = request.query(&[("dhcp_vendor", dhcp_vendor)]);
    }

    if let Some(fqdn) = params.fqdn {
        request = request.query(&[("fqdn", fqdn)]);
    }

    if let Some(user_agents) = &params.user_agents {
        for ua in user_agents {
            request = request.query(&[("user_agents[]", ua)]);
        }
    }

    let response = request
        .timeout(std::time::Duration::from_secs(3))
        .send()
        .await
        .ok()?;

    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Some(FingerbankLookup::NoMatch);
    }

    if !response.status().is_success() {
        return None;
    }

    let value: Value = response.json().await.ok()?;

    let confidence = number_at_paths(
        &value,
        vec![
            vec!["score"],
            vec!["confidence"],
            vec!["device", "score"],
            vec!["device", "confidence"],
        ],
    )
    .map(|score| score.clamp(0.0, 100.0).round() as u8);

    let vendor = first_non_empty(vec![
        string_at_path(&value, &["device", "manufacturer", "name"]),
        string_at_path(&value, &["manufacturer", "name"]),
        string_at_path(&value, &["manufacturer"]),
        string_at_path(&value, &["vendor"]),
    ]);

    let model = first_non_empty(vec![
        string_at_path(&value, &["device", "name"]),
        string_at_path(&value, &["device", "model"]),
        string_at_path(&value, &["device", "version"]),
    ]);

    let os_guess = first_non_empty(vec![
        string_at_path(&value, &["os", "name"]),
        string_at_path(&value, &["operating_system", "name"]),
        string_at_path(&value, &["device", "os_name"]),
    ]);

    let device_type = first_non_empty(vec![
        string_at_path(&value, &["device", "type_name"]),
        string_at_path(&value, &["device", "type"]),
        string_at_path(&value, &["device", "device_type"]),
    ]);

    Some(FingerbankLookup::Found(FingerbankResult {
        vendor,
        model,
        device_type,
        os_guess,
        confidence,
        fetched_at: Utc::now().to_rfc3339(),
    }))
}

async fn lookup_fingerbank(
    mac: &str,
    hostname: Option<&str>,
    http: &reqwest::Client,
) -> FingerbankLookup {
    lookup_fingerbank_with_params(
        FingerbankQueryParams {
            mac,
            hostname,
            dhcp_fingerprint: None,
            dhcp_vendor: None,
            user_agents: None,
            fqdn: None,
        },
        http,
    )
    .await
}

/// A Fast scan asks for these 29 ports; a host with this many of them open
/// accepts nearly everything and its port signatures are not evidence.
const EVERY_PORT_TRAP_MIN_FAST_PORTS: usize = 26;

/// True when the host accepted almost every port a Fast scan asks for. A real
/// home server can have many services (SMB, Plex, database, MQTT, streams,
/// metrics) but not most of this fixed set.
fn accepts_almost_every_port(ports: &HashSet<u16>) -> bool {
    let open_fast_ports = SIGNATURE_PORTS
        .iter()
        .chain(QUICK_EXTRA_PORTS.iter())
        .filter(|port| ports.contains(port))
        .count();
    open_fast_ports >= EVERY_PORT_TRAP_MIN_FAST_PORTS
}

fn infer_device_profile(
    host: &Host,
    vendor_hint: Option<&str>,
    manufacturer_hint: Option<&str>,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Vec<String>,
    u8,
) {
    let ports = host
        .open_ports
        .iter()
        .map(|item| item.port)
        .collect::<HashSet<u16>>();
    let mut notes = Vec::new();
    let mut confidence_boost = 0u8;
    let mut inferred_type = None;
    let mut inferred_os = None;
    let mut inferred_model = None;

    let host_hints = normalize_hint_text(host.name.as_deref().unwrap_or_default());
    let vendor_hints = normalize_hint_text(vendor_hint.unwrap_or_default());
    let manufacturer_hints = normalize_hint_text(manufacturer_hint.unwrap_or_default());
    let hint_text = format!("{} {} {}", host_hints, vendor_hints, manufacturer_hints);
    let banner_hints = host
        .open_ports
        .iter()
        .filter_map(|port| port.banner.as_deref())
        .take(8)
        .collect::<Vec<_>>()
        .join(" ");
    let banner_hints = normalize_hint_text(&banner_hints);
    let banner_has = |needle: &str| banner_hints.contains(needle);

    let contains_hint = |needles: &[&str]| contains_any_hint(&hint_text, needles);
    // Name hints with no port evidence behind them must match whole words:
    // "pineapple" is not Apple, and "ipadmin" is not an iPad.
    let contains_word_hint = |needles: &[&str]| contains_any_word_hint(&hint_text, needles);

    let ignore_ports = accepts_almost_every_port(&ports);
    if ignore_ports {
        notes
            .push("answers on almost every probed port; port-based signatures ignored".to_string());
    }
    let has = |port: u16| !ignore_ports && ports.contains(&port);
    let has_any = |group: &[u16]| !ignore_ports && group.iter().any(|port| ports.contains(port));
    let port_5000_is_airplay = has(5000)
        && (has(7000)
            || host.open_ports.iter().any(|port| {
                port.port == 5000
                    && port
                        .banner
                        .as_deref()
                        .is_some_and(|banner| banner.to_ascii_lowercase().contains("airtunes"))
            }));
    let has_nas_management = has(5001) || (has(5000) && !port_5000_is_airplay);
    let apple_hint = contains_word_hint(&[
        "apple",
        "macbook",
        "macbookpro",
        "macbookair",
        "imac",
        "mac mini",
        "mac studio",
    ]);

    if has_any(&[9100, 515, 631])
        || contains_hint(&[
            "printer",
            "laserjet",
            "deskjet",
            "officejet",
            "epson",
            "brother",
            "canon",
            "xerox",
        ])
    {
        set_if_none(&mut inferred_type, "Printer");
        confidence_boost = confidence_boost.saturating_add(24);
        notes.push("printer signature detected (IPP/LPD/JetDirect)".to_string());
    }

    if has_any(&[37777, 37778]) || contains_word_hint(&["dvr", "nvr", "surveillance"]) {
        set_if_none(&mut inferred_type, "Camera/NVR");
        if has_any(&[37777, 37778]) || contains_word_hint(&["dahua", "amcrest"]) {
            set_if_none(&mut inferred_model, "Dahua/Amcrest-style DVR/NVR");
        }
        confidence_boost = confidence_boost.saturating_add(24);
        notes.push("DVR/NVR signature detected (ports 37777/37778 or name)".to_string());
    }

    if has_any(&[554, 8554])
        || contains_word_hint(&[
            "camera",
            "ipcam",
            "onvif",
            "webcam",
            "reolink",
            "axis",
            "hikvision",
            "dahua",
        ])
    {
        set_if_none(&mut inferred_type, "Camera");
        confidence_boost = confidence_boost.saturating_add(16);
        if has_any(&[554, 8554]) {
            notes.push("RTSP/ONVIF port suggests camera device".to_string());
        } else {
            notes.push("camera name or vendor hint detected".to_string());
        }
    }

    if has(623) || contains_word_hint(&["kvm", "pikvm", "ipkvm", "ipmi", "idrac", "ilo", "bmc"]) {
        set_if_none(&mut inferred_type, "KVM device");
        confidence_boost = confidence_boost.saturating_add(18);
        notes.push("KVM/IPMI port or name hint detected".to_string());
    }

    if has_any(&[8291, 8728, 8729]) || contains_hint(&["mikrotik", "routeros", "winbox"]) {
        set_if_none(&mut inferred_type, "Network appliance");
        set_if_none(&mut inferred_model, "MikroTik RouterOS device");
        confidence_boost = confidence_boost.saturating_add(24);
        notes.push("MikroTik signature detected (Winbox/API ports)".to_string());
    }

    if has(32400) || contains_hint(&["plex media server", "plex"]) {
        set_if_none(&mut inferred_type, "Media server");
        set_if_none(&mut inferred_model, "Plex Media Server");
        confidence_boost = confidence_boost.saturating_add(20);
        notes.push("Plex signature detected (port 32400)".to_string());
    }

    if has(8009) || (has(8008) && contains_word_hint(&["google", "chromecast", "cast"])) {
        set_if_none(&mut inferred_type, "Media device");
        confidence_boost = confidence_boost.saturating_add(16);
        notes.push("Google Cast port detected (8008/8009)".to_string());
    }

    if has(62078) || contains_word_hint(&["iphone", "ipad", "apple watch"]) {
        set_if_none(&mut inferred_type, "Mobile device");
        set_if_none(&mut inferred_os, "Apple iOS/iPadOS family");
        set_if_none(&mut inferred_model, "Apple mobile device");
        confidence_boost = confidence_boost.saturating_add(24);
        notes.push("Apple mobile sync port (62078) or device name detected".to_string());
    }

    if has(5000) && has(7000) && apple_hint && !has_any(&[22, 445, 548, 5900]) {
        if has(3689) {
            set_if_none(&mut inferred_type, "Media device");
            set_if_none(&mut inferred_model, "Apple TV");
            confidence_boost = confidence_boost.saturating_add(16);
            notes.push("AirPlay receiver with Home Sharing suggests an Apple TV".to_string());
        } else {
            set_if_none(&mut inferred_type, "Apple device");
            confidence_boost = confidence_boost.saturating_add(12);
            notes.push("AirPlay receiver: a Mac, an Apple TV or a HomePod".to_string());
        }
    }

    if (has_nas_management && contains_hint(&["synology", "diskstation", "dsm", "nas"]))
        || (has_nas_management && has_any(&[445, 139]))
    {
        set_if_none(&mut inferred_type, "NAS/Storage");
        if contains_hint(&["synology", "diskstation", "dsm"]) {
            set_if_none(&mut inferred_model, "Synology NAS (DSM)");
        }
        confidence_boost = confidence_boost.saturating_add(18);
        notes.push("NAS management + file sharing signature detected".to_string());
    }

    // Apple before the SMB/SSH rules below: a Mac with file sharing or remote
    // login enabled used to come out as "Windows-like" or "Linux". Only the
    // vendor or name implies Apple: AFP and DAAP are also served by netatalk,
    // older NAS firmware, owntone and iTunes for Windows.
    if contains_word_hint(&[
        "apple",
        "macbook",
        "macbookpro",
        "macbookair",
        "imac",
        "mac mini",
        "mac studio",
    ]) {
        set_if_none(&mut inferred_type, "Apple device");
        set_if_none(&mut inferred_os, "Apple OS family");
        confidence_boost = confidence_boost.saturating_add(16);
        notes.push("Apple vendor or device name detected".to_string());
    } else if has_any(&[548, 3689]) {
        confidence_boost = confidence_boost.saturating_add(6);
        notes.push("AFP/DAAP file or media sharing detected".to_string());
    }

    if has_any(&[6443, 2375]) {
        set_if_none(&mut inferred_type, "Server/Container host");
        if has(6443) {
            set_if_none(&mut inferred_model, "Kubernetes-capable host");
        }
        confidence_boost = confidence_boost.saturating_add(12);
        notes.push("container/orchestration management ports detected".to_string());
    }

    if has_any(&[3306, 5432, 27017, 6379, 9200]) {
        set_if_none(&mut inferred_type, "Server/Database host");
        confidence_boost = confidence_boost.saturating_add(10);
        notes.push("database/search service ports detected".to_string());
    }

    if contains_hint(&["raspberrypi", "raspberry pi", "raspi", "rpi"]) {
        set_if_none(&mut inferred_type, "Single-board computer");
        set_if_none(&mut inferred_os, "Linux-like");
        set_if_none(&mut inferred_model, "Raspberry Pi");
        confidence_boost = confidence_boost.saturating_add(18);
        notes.push("hostname/vendor hints indicate Raspberry Pi".to_string());
    }

    if contains_hint(&[
        "fritzbox",
        "openwrt",
        "dd wrt",
        "router",
        "gateway",
        "access point",
    ]) || (has_any(&[53, 67, 68, 1900]) && has_any(&[80, 443, 8080, 8443, 5000, 5001]))
    {
        set_if_none(&mut inferred_type, "Network device");
        confidence_boost = confidence_boost.saturating_add(14);
        notes.push("gateway/router service profile detected".to_string());
    }

    if contains_hint(&[
        "vmware",
        "virtualbox",
        "hyper v",
        "qemu",
        "xen",
        "parallels",
    ]) {
        set_if_none(&mut inferred_type, "Virtual machine");
        confidence_boost = confidence_boost.saturating_add(14);
        notes.push("virtualization vendor signature detected".to_string());
    }

    // SMB alone says nothing about the OS: Macs, NAS boxes and Samba servers
    // all serve it. MS-RPC and RDP are the Windows-specific signals.
    if has_any(&[135, 3389]) {
        set_if_none(&mut inferred_type, "Workstation/Server");
        set_if_none(&mut inferred_os, "Windows-like");
        confidence_boost = confidence_boost.saturating_add(16);
        notes.push("MS-RPC/RDP ports suggest a Windows host".to_string());
    } else if has_any(&[445, 139]) {
        set_if_none(&mut inferred_type, "Workstation/Server");
        confidence_boost = confidence_boost.saturating_add(8);
        notes.push("SMB file sharing detected".to_string());
    }

    if has(22) && !has_any(&[135, 3389]) {
        set_if_none(&mut inferred_type, "Workstation/Server");
        set_if_none(&mut inferred_os, "Linux/Unix-like");
        confidence_boost = confidence_boost.saturating_add(12);
        notes.push("SSH-first profile suggests Linux/Unix".to_string());
    }

    if has_any(&[1883, 8883, 6053])
        || banner_has("esphome")
        || banner_has("tasmota")
        || banner_has("shelly")
        || contains_word_hint(&[
            "esphome",
            "tasmota",
            "shelly",
            "zigbee",
            "zwave",
            "plug",
            "sensor",
            "thermostat",
            "bulb",
        ])
    {
        set_if_none(&mut inferred_type, "IoT device");
        confidence_boost = confidence_boost.saturating_add(12);
        notes.push("IoT/messaging profile detected (MQTT, ESPHome or IoT naming)".to_string());
    }

    (
        inferred_type,
        inferred_os,
        inferred_model,
        notes,
        confidence_boost,
    )
}

fn set_if_none(slot: &mut Option<String>, value: &str) {
    if slot.is_none() {
        *slot = Some(value.to_string());
    }
}

fn normalize_hint_text(value: &str) -> String {
    let lowered = value.to_lowercase().replace(['-', '_', '.'], " ");

    lowered
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == ' ' {
                ch
            } else {
                ' '
            }
        })
        .collect::<String>()
}

fn contains_any_hint(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

/// Like `contains_any_hint`, but a needle only matches whole words of the
/// `normalize_hint_text` output. The needle's last word may carry a digit
/// suffix ("iphone13", "imac27"), and a multi-word needle also matches its
/// space-less compound, with the same suffix ("applewatch", "applewatch5").
/// "ipadmin01" still isn't an iPad.
fn contains_any_word_hint(haystack: &str, needles: &[&str]) -> bool {
    let words: Vec<&str> = haystack.split_whitespace().collect();

    needles.iter().any(|needle| {
        let parts: Vec<&str> = needle.split_whitespace().collect();
        if parts.is_empty() {
            return false;
        }

        let joined = parts.concat();
        let matches_part = |index: usize, word: &str| {
            let part = parts[index];
            word == part
                || (index + 1 == parts.len()
                    && word
                        .strip_prefix(part)
                        .is_some_and(|rest| rest.chars().all(|ch| ch.is_ascii_digit())))
        };

        words.windows(parts.len()).any(|window| {
            window
                .iter()
                .enumerate()
                .all(|(index, word)| matches_part(index, word))
        }) || words.iter().any(|word| {
            word.strip_prefix(joined.as_str())
                .is_some_and(|rest| rest.chars().all(|ch| ch.is_ascii_digit()))
        })
    })
}

fn first_non_empty(values: Vec<Option<String>>) -> Option<String> {
    values
        .into_iter()
        .flatten()
        .map(|item| item.trim().to_string())
        .find(|item| !item.is_empty())
}

fn string_at_path(value: &Value, path: &[&str]) -> Option<String> {
    let mut current = value;
    for segment in path {
        current = current.get(*segment)?;
    }

    current.as_str().map(ToString::to_string)
}

fn number_at_paths(value: &Value, paths: Vec<Vec<&str>>) -> Option<f64> {
    for path in paths {
        let mut current = value;
        let mut found = true;

        for segment in path {
            if let Some(next) = current.get(segment) {
                current = next;
            } else {
                found = false;
                break;
            }
        }

        if !found {
            continue;
        }

        if let Some(score) = current.as_f64() {
            return Some(score);
        }

        if let Some(score) = current.as_u64() {
            return Some(score as f64);
        }
    }

    None
}

/// Ports every profile probes because the device heuristics and icons key
/// off them: web UIs, SSH, SMB, RDP, printers (IPP, JetDirect), cameras
/// (RTSP), Apple (AFP, AirPlay, iOS sync), Google Cast, Plex, NAS admin,
/// MQTT and Home Assistant.
const SIGNATURE_PORTS: [u16; 19] = [
    22, 80, 443, 445, 548, 554, 631, 1883, 3389, 5000, 5001, 7000, 8009, 8080, 8123, 8443, 9100,
    32400, 62078,
];

/// Common services added by Quick on top of the signature ports.
const QUICK_EXTRA_PORTS: [u16; 10] = [21, 23, 53, 110, 135, 139, 143, 515, 5900, 8000];

/// Services added by Standard (and Deep) on top of Quick. TCP only: UDP-only
/// services such as DHCP, NTP, SNMP, SSDP and mDNS can't answer a TCP probe.
const STANDARD_EXTRA_PORTS: [u16; 42] = [
    25, 88, 111, 119, 389, 465, 587, 636, 873, 993, 995, 1080, 1194, 1433, 1521, 1723, 2049, 2375,
    3000, 3306, 3689, 5060, 5432, 5672, 6053, 6379, 6443, 7001, 8008, 8081, 8291, 8554, 8728, 8729,
    8883, 8888, 9000, 9090, 9200, 27017, 37777, 37778,
];

/// Deep scans every port up to this one, plus the Standard ports above it.
const DEEP_RANGE_END: u16 = 2048;

/// Port list for a profile. Each profile probes everything the lighter ones
/// do, so a deeper scan never loses a service a lighter one found.
pub(crate) fn ports_for_profile(profile: &PortProfile) -> Vec<u16> {
    let mut ports = SIGNATURE_PORTS.to_vec();
    ports.extend_from_slice(&QUICK_EXTRA_PORTS);

    if matches!(profile, PortProfile::Standard | PortProfile::Deep) {
        ports.extend_from_slice(&STANDARD_EXTRA_PORTS);
    }

    if matches!(profile, PortProfile::Deep) {
        ports.extend(1..=DEEP_RANGE_END);
    }

    ports.sort_unstable();
    ports.dedup();
    ports
}

fn service_name(port: u16) -> Option<&'static str> {
    match port {
        20 => Some("ftp-data"),
        88 => Some("kerberos"),
        119 => Some("nntp"),
        873 => Some("rsync"),
        1080 => Some("socks"),
        1194 => Some("openvpn"),
        1883 => Some("mqtt"),
        3689 => Some("daap"),
        6053 => Some("esphome"),
        7000 => Some("airplay"),
        8008 => Some("http-alt"),
        8009 => Some("cast"),
        8081 => Some("http-alt"),
        8123 => Some("home-assistant"),
        8883 => Some("mqtt-tls"),
        8888 => Some("http-alt"),
        9100 => Some("jetdirect"),
        21 => Some("ftp"),
        22 => Some("ssh"),
        23 => Some("telnet"),
        25 => Some("smtp"),
        53 => Some("dns"),
        67 | 68 => Some("dhcp"),
        80 => Some("http"),
        110 => Some("pop3"),
        111 => Some("rpcbind"),
        123 => Some("ntp"),
        135 => Some("msrpc"),
        139 => Some("netbios-ssn"),
        143 => Some("imap"),
        161 => Some("snmp"),
        389 => Some("ldap"),
        443 => Some("https"),
        445 => Some("smb"),
        465 => Some("smtps"),
        500 => Some("isakmp"),
        515 => Some("printer"),
        548 => Some("afp"),
        554 => Some("rtsp"),
        587 => Some("smtp-submission"),
        631 => Some("ipp"),
        636 => Some("ldaps"),
        993 => Some("imaps"),
        995 => Some("pop3s"),
        1433 => Some("mssql"),
        1521 => Some("oracle"),
        1723 => Some("pptp"),
        1900 => Some("upnp"),
        2049 => Some("nfs"),
        2375 => Some("docker"),
        3000 => Some("dev-http"),
        32400 => Some("plex"),
        3306 => Some("mysql"),
        3389 => Some("rdp"),
        37777 => Some("dvr-command"),
        37778 => Some("dvr-media"),
        5000 => Some("upnp/http"),
        5001 => Some("management-https"),
        5060 => Some("sip"),
        5353 => Some("mdns"),
        5432 => Some("postgres"),
        5672 => Some("amqp"),
        5900 => Some("vnc"),
        62078 => Some("iphone-sync"),
        6379 => Some("redis"),
        6443 => Some("k8s-api"),
        7001 => Some("weblogic"),
        8000 => Some("http-alt"),
        8080 => Some("http-proxy"),
        8291 => Some("mikrotik-winbox"),
        8728 => Some("mikrotik-api"),
        8729 => Some("mikrotik-api-ssl"),
        8443 => Some("https-alt"),
        8554 => Some("rtsp-alt"),
        9000 => Some("app"),
        9090 => Some("metrics"),
        9200 => Some("elasticsearch"),
        27017 => Some("mongodb"),
        _ => None,
    }
}

fn netmask_to_prefix(mask: Ipv4Addr) -> u8 {
    ipv4_to_u32(mask).count_ones() as u8
}

fn ipv4_to_u32(ip: Ipv4Addr) -> u32 {
    u32::from_be_bytes(ip.octets())
}

fn parse_ipv4_or_zero(value: &str) -> Ipv4Addr {
    Ipv4Addr::from_str(value).unwrap_or(Ipv4Addr::new(0, 0, 0, 0))
}

const MDNS_MULTICAST_ADDR: &str = "224.0.0.251";
const MDNS_PORT: u16 = 5353;
const MDNS_WAIT: Duration = Duration::from_millis(900);

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct DiscoveredService {
    pub service_type: String,
    pub service_name: Option<String>,
    pub port: Option<u16>,
    pub properties: HashMap<String, String>,
}

/// What to read from a port right after it accepts the probe connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BannerKind {
    /// The server speaks first (SSH, FTP): read its greeting line.
    ServerGreeting,
    /// Send a plain-HTTP `HEAD` and read the `Server` header.
    HttpServerHeader,
    /// Nothing to read. This includes TLS ports, where a plaintext request
    /// only burns the read timeout.
    None,
}

/// Plain-HTTP ports whose `Server` header is worth reading. TLS ports (443,
/// 5001, 8443, ...) are deliberately absent.
const HTTP_BANNER_PORTS: [u16; 11] = [
    80, 631, 3000, 5000, 8000, 8008, 8080, 8081, 8123, 8888, 9000,
];

const GREETING_READ_TIMEOUT: Duration = Duration::from_millis(500);
const HTTP_READ_TIMEOUT: Duration = Duration::from_millis(1000);
const MAX_BANNER_READ_BYTES: usize = 8 * 1024;
const MAX_BANNER_CHARS: usize = 200;

fn banner_kind_for_port(port: u16) -> BannerKind {
    match port {
        21 | 22 | 25 | 587 => BannerKind::ServerGreeting,
        port if HTTP_BANNER_PORTS.contains(&port) => BannerKind::HttpServerHeader,
        _ => BannerKind::None,
    }
}

async fn read_banner(stream: &mut TcpStream, ip: Ipv4Addr, kind: BannerKind) -> Option<String> {
    match kind {
        BannerKind::None => None,
        BannerKind::ServerGreeting => {
            let data =
                read_until(stream, GREETING_READ_TIMEOUT, |data| data.contains(&b'\n')).await;
            let text = String::from_utf8_lossy(&data);
            let line = text.lines().next()?.trim();
            // SSH identification string, or an FTP/SMTP-style "220" greeting.
            if line.starts_with("SSH-") || line.starts_with("220") {
                sanitize_banner(line)
            } else {
                None
            }
        }
        BannerKind::HttpServerHeader => {
            let request = format!(
                "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                ip
            );
            stream.write_all(request.as_bytes()).await.ok()?;
            let data = read_until(stream, HTTP_READ_TIMEOUT, |data| {
                data.windows(4).any(|window| window == b"\r\n\r\n")
            })
            .await;
            parse_http_server_header(&String::from_utf8_lossy(&data))
                .and_then(|server| sanitize_banner(&server))
        }
    }
}

/// Reads from `stream` until `done` says the data is complete, the peer
/// closes, `MAX_BANNER_READ_BYTES` arrive, or `budget` runs out, and returns
/// whatever arrived.
async fn read_until(
    stream: &mut TcpStream,
    budget: Duration,
    done: impl Fn(&[u8]) -> bool,
) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + budget;
    let mut data = Vec::new();
    let mut chunk = [0u8; 1024];

    while data.len() < MAX_BANNER_READ_BYTES && !done(&data) {
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(read)) if read > 0 => data.extend_from_slice(&chunk[..read]),
            _ => break,
        }
    }

    data
}

/// Extracts the `Server` header from an HTTP response head. Header names are
/// case-insensitive, and some servers omit the space after the colon.
fn parse_http_server_header(response: &str) -> Option<String> {
    response
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("server"))
        .map(|(_, value)| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Banners come from arbitrary devices: drop control characters and cap the
/// length before they reach the UI and the cache.
fn sanitize_banner(raw: &str) -> Option<String> {
    let cleaned = raw
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_BANNER_CHARS)
        .collect::<String>();
    let trimmed = cleaned.trim();

    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn parse_ssh_banner(banner: &str) -> Option<(Option<String>, Option<String>)> {
    // Banner format: "SSH-<protoversion>-<software> [comment]",
    // e.g. "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13".
    let first_token = banner.split_whitespace().next()?;
    let mut pieces = first_token.splitn(3, '-');
    pieces.next()?;
    pieces.next()?;
    let software = pieces
        .next()
        .map(|value| value.to_string())
        .filter(|value| !value.is_empty());

    let lowered = banner.to_ascii_lowercase();
    let os_guess = if lowered.contains("ubuntu") {
        Some("Ubuntu Linux".to_string())
    } else if lowered.contains("debian") || lowered.contains("raspbian") {
        Some("Debian Linux".to_string())
    } else if lowered.contains("centos") || lowered.contains("rhel") || lowered.contains("red hat")
    {
        Some("CentOS/RHEL Linux".to_string())
    } else if lowered.contains("freebsd") {
        Some("FreeBSD".to_string())
    } else if lowered.contains("openbsd") {
        Some("OpenBSD".to_string())
    } else {
        None
    };

    if software.is_none() && os_guess.is_none() {
        return None;
    }

    Some((software, os_guess))
}

fn parse_http_server_banner(banner: &str) -> Option<(Option<String>, Option<String>)> {
    let lowered = banner.to_lowercase();
    let os_guess = if lowered.contains("ubuntu") {
        Some("Ubuntu Linux".to_string())
    } else if lowered.contains("debian") {
        Some("Debian Linux".to_string())
    } else if lowered.contains("centos") {
        Some("CentOS Linux".to_string())
    } else if lowered.contains("windows") || lowered.contains("iis") {
        Some("Windows Server".to_string())
    } else {
        None
    };
    let software = Some(banner.to_string());
    Some((software, os_guess))
}

/// Sends a single multicast mDNS query and groups the responses by the address
/// that sent them, so services are only ever attributed to the host that
/// actually advertised them.
async fn sweep_mdns_services(
    local_address: Option<Ipv4Addr>,
) -> HashMap<Ipv4Addr, Vec<DiscoveredService>> {
    let mut services_by_host: HashMap<Ipv4Addr, Vec<DiscoveredService>> = HashMap::new();
    let Some(socket) = announce::bind_announcement_socket(local_address) else {
        return services_by_host;
    };
    let dns_packet = mdns_query_packet();
    let multicast_addr: SocketAddr = format!("{}:{}", MDNS_MULTICAST_ADDR, MDNS_PORT)
        .parse()
        .unwrap();
    if socket.send_to(&dns_packet, multicast_addr).await.is_err() {
        return services_by_host;
    }
    let started = tokio::time::Instant::now();
    let deadline = started + MDNS_WAIT;
    let second_send = started + MDNS_WAIT / 2;
    let mut second_sent = false;
    let mut buf = vec![0u8; 4096];
    loop {
        let now = tokio::time::Instant::now();
        let recv_timeout = deadline.saturating_duration_since(now);
        if recv_timeout.is_zero() {
            break;
        }
        if !second_sent && now >= second_send {
            let _ = socket.send_to(&dns_packet, multicast_addr).await;
            second_sent = true;
        }
        let wait_until = if second_sent {
            deadline
        } else {
            deadline.min(second_send)
        };
        let wait = wait_until
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(1));
        match timeout(wait, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                let IpAddr::V4(src_ip) = src.ip() else {
                    continue;
                };
                if let Some(parsed) = parse_mdns_response(&buf[..n]) {
                    if services_by_host.contains_key(&src_ip)
                        || services_by_host.len() < announce::MAX_ANNOUNCEMENT_SENDERS
                    {
                        let services = services_by_host.entry(src_ip).or_default();
                        announce::merge_services(services, parsed);
                    }
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {}
        }
    }
    services_by_host
}

/// The DNS-SD PTR query packet for all services Lantenna reads.
pub(crate) fn mdns_query_packet() -> Vec<u8> {
    build_mdns_query(&[
        "_airplay._tcp.local",
        "_raop._tcp.local",
        "_googlecast._tcp.local",
        "_spotify-connect._tcp.local",
        "_sonos._tcp.local",
        "_hap._tcp.local",
        "_homekit._tcp.local",
        "_printer._tcp.local",
        "_ipp._tcp.local",
        "_pdl-datastream._tcp.local",
        "_smb._tcp.local",
        "_afpovertcp._tcp.local",
        "_nfs._tcp.local",
        "_ssh._tcp.local",
        "_sftp-ssh._tcp.local",
        "_companion-link._tcp.local",
        "_daap._tcp.local",
        "_dacp._tcp.local",
        "_eppc._tcp.local",
        "_net-assistant._tcp.local",
        "_rfb._tcp.local",
        "_workstation._tcp.local",
        "_device-info._tcp.local",
        "_home-assistant._tcp.local",
        "_esphomelib._tcp.local",
        "_sleep-proxy._udp.local",
    ])
}

fn build_mdns_query(services: &[&str]) -> Vec<u8> {
    let mut packet = Vec::new();
    // RFC 6762 section 18.1: multicast queries use transaction id 0 and ask
    // for PTR records.
    packet.extend_from_slice(&0x0000u16.to_be_bytes());
    packet.extend_from_slice(&0x0000u16.to_be_bytes());
    packet.extend_from_slice(&(services.len() as u16).to_be_bytes());
    packet.extend_from_slice(&0x0000u16.to_be_bytes());
    packet.extend_from_slice(&0x0000u16.to_be_bytes());
    packet.extend_from_slice(&0x0000u16.to_be_bytes());
    for service in services {
        encode_dns_name(&mut packet, service);
        packet.extend_from_slice(&0x000Cu16.to_be_bytes());
        packet.extend_from_slice(&0x0001u16.to_be_bytes());
    }
    packet
}

fn encode_dns_name(packet: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        let label_bytes = label.as_bytes();
        packet.push(label_bytes.len() as u8);
        packet.extend_from_slice(label_bytes);
    }
    packet.push(0);
}

fn parse_mdns_response(data: &[u8]) -> Option<Vec<DiscoveredService>> {
    announce::parse_mdns_response(data)
}

/// Longest domain name allowed on the wire (RFC 1035, section 2.3.4).
const MAX_DNS_NAME_WIRE_LEN: usize = 255;

/// Compression pointers followed before a name is rejected. Real responders
/// nest at most a few levels; the cap guarantees termination on pointer cycles.
const MAX_DNS_COMPRESSION_JUMPS: usize = 16;

/// Decodes a (possibly compressed) DNS name starting at `start` and returns it
/// with the offset just past the name in the original record.
///
/// mDNS replies come from any device on the LAN, so the packet is untrusted:
/// truncated labels, reserved label types, pointer cycles and overlong names
/// all return `None` instead of looping or producing a partial name.
pub(crate) fn parse_dns_name(data: &[u8], start: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut offset = start;
    let mut end_of_name = None;
    let mut jumps = 0usize;
    let mut wire_len = 0usize;

    loop {
        let len = *data.get(offset)? as usize;

        if len == 0 {
            return Some((name, end_of_name.unwrap_or(offset + 1)));
        }

        match len & 0xC0 {
            0xC0 => {
                let low = *data.get(offset + 1)? as usize;
                jumps += 1;
                if jumps > MAX_DNS_COMPRESSION_JUMPS {
                    return None;
                }

                end_of_name.get_or_insert(offset + 2);
                offset = ((len & 0x3F) << 8) | low;
            }
            0x00 => {
                let label = data.get(offset + 1..offset + 1 + len)?;
                wire_len += len + 1;
                // +1 for the terminating root label.
                if wire_len + 1 > MAX_DNS_NAME_WIRE_LEN {
                    return None;
                }

                // DNS-SD forbids ASCII control characters in names (RFC 6763,
                // section 4.1.1); a label carrying them is malformed.
                if label.iter().any(|byte| byte.is_ascii_control()) {
                    return None;
                }

                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(label));
                offset += len + 1;
            }
            // 0x40 and 0x80 are reserved/obsolete label types.
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, ip: &str, subnet: &str) -> NetworkInterface {
        NetworkInterface {
            name: name.to_string(),
            ip: ip.to_string(),
            cidr: 24,
            subnet: subnet.to_string(),
            host_count: 254,
            is_default_route: false,
        }
    }

    fn host(ip: &str, name: Option<&str>, ports: &[u16]) -> Host {
        let name = name.map(|value| value.to_string());
        let name_source = name.as_ref().map(|_| "reverse-dns".to_string());
        let dns_name = name.clone();
        Host {
            ip: ip.to_string(),
            name,
            name_source,
            dns_name,
            reachable: true,
            open_ports: ports
                .iter()
                .map(|port| PortInfo {
                    port: *port,
                    state: "open".to_string(),
                    service: service_name(*port).map(|value| value.to_string()),
                    banner: None,
                })
                .collect(),
            last_seen: Utc::now().to_rfc3339(),
            fingerprint: None,
            all_ports_checked: true,
            discovered_via: None,
        }
    }

    #[tokio::test]
    async fn blocking_hostname_lookups_are_bounded_and_timed_out_waiters_do_not_start() {
        use std::sync::atomic::AtomicUsize;

        let semaphore = Arc::new(Semaphore::new(2));
        let started = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let mut jobs = Vec::new();
        for _ in 0..6 {
            let semaphore = semaphore.clone();
            let started = started.clone();
            let active = active.clone();
            let peak = peak.clone();
            jobs.push(tokio::spawn(async move {
                bounded_blocking(semaphore, move || {
                    started.fetch_add(1, Ordering::SeqCst);
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(80));
                    active.fetch_sub(1, Ordering::SeqCst);
                })
                .await
            }));
        }

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(started.load(Ordering::SeqCst), 2);
        assert_eq!(peak.load(Ordering::SeqCst), 2);

        let started_for_waiter = started.clone();
        let timed_out = timeout(
            Duration::from_millis(10),
            bounded_blocking(semaphore.clone(), move || {
                started_for_waiter.fetch_add(1, Ordering::SeqCst);
            }),
        )
        .await;
        assert!(
            timed_out.is_err(),
            "a waiter should time out while the slots are busy"
        );
        assert_eq!(
            started.load(Ordering::SeqCst),
            2,
            "a waiter that timed out must not start its blocking job"
        );

        for job in jobs {
            job.await.expect("lookup task");
        }
        assert_eq!(started.load(Ordering::SeqCst), 6);
        assert!(peak.load(Ordering::SeqCst) <= 2);
    }

    #[test]
    fn build_scan_targets_excludes_local_address() {
        let network = Ipv4Net::from_str("192.168.10.0/29").expect("valid CIDR");
        let local_ip = Some(Ipv4Addr::new(192, 168, 10, 3));

        let targets = build_scan_targets(network, local_ip, 16);

        assert_eq!(targets.len(), 5);
        assert!(!targets.contains(&Ipv4Addr::new(192, 168, 10, 3)));
        assert_eq!(
            targets.first().copied(),
            Some(Ipv4Addr::new(192, 168, 10, 1))
        );
        assert_eq!(
            targets.last().copied(),
            Some(Ipv4Addr::new(192, 168, 10, 6))
        );
    }

    #[test]
    fn build_scan_targets_respects_max_hosts() {
        let network = Ipv4Net::from_str("10.0.0.0/24").expect("valid CIDR");

        let targets = build_scan_targets(network, None, 10);

        assert_eq!(targets.len(), 10);
        assert!(targets.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn build_scan_targets_excludes_every_local_address() {
        let network = Ipv4Net::from_str("192.168.10.0/29").expect("valid CIDR");
        let excluded = [
            Ipv4Addr::new(192, 168, 10, 3),
            Ipv4Addr::new(192, 168, 10, 4),
        ]
        .into_iter()
        .collect::<HashSet<_>>();

        let targets = build_scan_targets_for(network, &excluded, None, 16);

        assert_eq!(
            targets,
            vec![
                Ipv4Addr::new(192, 168, 10, 1),
                Ipv4Addr::new(192, 168, 10, 2),
                Ipv4Addr::new(192, 168, 10, 5),
                Ipv4Addr::new(192, 168, 10, 6),
            ]
        );
    }

    #[test]
    fn build_scan_targets_scans_the_local_slash_24_before_sampling_the_rest() {
        let network = Ipv4Net::from_str("10.77.0.0/16").expect("valid CIDR");
        let local_ip = Ipv4Addr::new(10, 77, 0, 100);
        let excluded = [local_ip].into_iter().collect::<HashSet<_>>();

        let targets = build_scan_targets_for(network, &excluded, Some(local_ip), 4096);

        assert_eq!(targets.len(), 4096);
        assert!(targets.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(!targets.contains(&local_ip));
        for host in 1..=254u8 {
            if host == 100 {
                continue;
            }
            assert!(
                targets.contains(&Ipv4Addr::new(10, 77, 0, host)),
                "local /24 address 10.77.0.{host} should be scanned"
            );
        }
    }

    #[test]
    fn build_scan_targets_puts_a_middle_local_slash_24_first() {
        let network = Ipv4Net::from_str("10.77.0.0/16").expect("valid CIDR");
        let local_ip = Ipv4Addr::new(10, 77, 5, 100);
        let excluded = [
            local_ip,
            Ipv4Addr::new(10, 77, 5, 23),
            Ipv4Addr::new(10, 77, 2, 50),
        ]
        .into_iter()
        .collect::<HashSet<_>>();

        let targets = build_scan_targets_for(network, &excluded, Some(local_ip), 4096);

        assert_eq!(targets.len(), 4096);
        assert!(!targets.contains(&local_ip));
        assert!(!targets.contains(&Ipv4Addr::new(10, 77, 5, 23)));
        assert!(!targets.contains(&Ipv4Addr::new(10, 77, 2, 50)));

        let expected_local = (0..=255u16)
            .filter(|host| *host != 23 && *host != 100)
            .map(|host| Ipv4Addr::new(10, 77, 5, host as u8))
            .collect::<Vec<_>>();
        assert_eq!(&targets[..expected_local.len()], &expected_local[..]);
        assert_eq!(
            expected_local.len(),
            254,
            "the middle /24 has ordinary .0 and .255 addresses"
        );

        let rest = &targets[expected_local.len()..];
        assert!(!rest.is_empty());
        assert!(rest.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(rest.iter().all(|ip| !excluded.contains(ip)));
        assert!(rest.iter().all(|ip| ip.octets()[2] != 5));
        assert_eq!(
            targets.iter().copied().collect::<HashSet<_>>().len(),
            targets.len()
        );
    }

    #[test]
    fn build_scan_targets_leaves_a_slash_24_unchanged() {
        let network = Ipv4Net::from_str("10.77.0.0/24").expect("valid CIDR");
        let local_ip = Ipv4Addr::new(10, 77, 0, 100);
        let excluded = [local_ip].into_iter().collect::<HashSet<_>>();

        let anchored = build_scan_targets_for(network, &excluded, Some(local_ip), 10);
        let plain = build_scan_targets_for(network, &excluded, None, 10);

        assert_eq!(anchored, plain);
        assert_eq!(anchored.len(), 10);
        assert!(anchored.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(!anchored.contains(&local_ip));

        let full = build_scan_targets_for(network, &excluded, Some(local_ip), 4096);
        assert_eq!(full.len(), 253);
        assert_eq!(full.first().copied(), Some(Ipv4Addr::new(10, 77, 0, 1)));
        assert_eq!(full.last().copied(), Some(Ipv4Addr::new(10, 77, 0, 254)));
        assert!(full.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn build_scan_targets_caps_a_sampled_local_slash_24() {
        let network = Ipv4Net::from_str("10.77.0.0/16").expect("valid CIDR");
        let local_ip = Ipv4Addr::new(10, 77, 0, 100);
        let excluded = [local_ip].into_iter().collect::<HashSet<_>>();

        let targets = build_scan_targets_for(network, &excluded, Some(local_ip), 10);

        assert_eq!(targets.len(), 10);
        assert!(targets.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(targets
            .iter()
            .all(|ip| ip.octets()[0] == 10 && ip.octets()[1] == 77 && ip.octets()[2] == 0));
    }

    fn progress_at(phase: ScanPhase, scanned: usize, total: usize) -> ScanProgress {
        scan_progress(phase, scanned, total, 0, true, None)
    }

    #[test]
    fn progress_throttle_limits_events_within_a_phase() {
        let mut throttle = ProgressThrottle::new(Duration::from_secs(3600));
        let start = Instant::now();

        assert!(throttle.should_emit(&progress_at(ScanPhase::Discovery, 0, 254), start));
        assert!(!throttle.should_emit(&progress_at(ScanPhase::Discovery, 1, 254), start));
        assert!(!throttle.should_emit(&progress_at(ScanPhase::Discovery, 200, 254), start));
        assert!(
            throttle.should_emit(&progress_at(ScanPhase::Discovery, 254, 254), start),
            "the last event of a phase always goes through"
        );
    }

    #[test]
    fn progress_throttle_passes_phase_changes_stops_and_due_events() {
        let mut throttle = ProgressThrottle::new(Duration::from_millis(80));
        let start = Instant::now();

        assert!(throttle.should_emit(&progress_at(ScanPhase::Discovery, 3, 254), start));
        assert!(throttle.should_emit(&progress_at(ScanPhase::Ports, 1, 20), start));

        let stopped = scan_progress(ScanPhase::Ports, 2, 20, 0, false, None);
        assert!(throttle.should_emit(&stopped, start));

        assert!(!throttle.should_emit(&progress_at(ScanPhase::Ports, 3, 20), start));
        let later = start + Duration::from_millis(81);
        assert!(throttle.should_emit(&progress_at(ScanPhase::Ports, 4, 20), later));
    }

    #[test]
    fn adaptive_timeout_scales_with_measured_round_trip() {
        assert_eq!(
            adaptive_timeout_for_rtt(Duration::from_millis(1)),
            Duration::from_millis(300)
        );
        assert_eq!(
            adaptive_timeout_for_rtt(Duration::from_millis(50)),
            Duration::from_millis(400)
        );
        assert_eq!(
            adaptive_timeout_for_rtt(Duration::from_millis(420)),
            Duration::from_millis(3360)
        );
        assert_eq!(
            adaptive_timeout_for_rtt(Duration::from_secs(2)),
            ADAPTIVE_TIMEOUT_MAX
        );
    }

    #[test]
    fn adaptive_timeout_has_a_300ms_floor() {
        let without_rtt = AdaptiveTimeout::new(Duration::from_millis(220), None);
        assert_eq!(without_rtt.timeout(), Duration::from_millis(300));

        let fast_rtt =
            AdaptiveTimeout::new(Duration::from_millis(350), Some(Duration::from_millis(6)));
        assert_eq!(fast_rtt.timeout(), Duration::from_millis(300));
    }

    #[test]
    fn adaptive_timeout_raises_on_slower_answers_and_never_lowers() {
        let adaptive = AdaptiveTimeout::new(Duration::from_millis(350), None);
        assert_eq!(adaptive.timeout(), Duration::from_millis(350));

        adaptive.observe(Duration::from_millis(420));
        assert_eq!(adaptive.timeout(), Duration::from_millis(3360));

        adaptive.observe(Duration::from_millis(1));
        assert_eq!(
            adaptive.timeout(),
            Duration::from_millis(3360),
            "a faster answer does not lower the timeout"
        );

        let sleeping =
            AdaptiveTimeout::new(Duration::from_millis(350), Some(Duration::from_millis(6)));
        assert_eq!(sleeping.timeout(), Duration::from_millis(300));
        sleeping.observe(Duration::from_millis(300));
        assert_eq!(sleeping.timeout(), Duration::from_millis(2400));
        sleeping.observe(Duration::from_millis(6));
        assert_eq!(sleeping.timeout(), Duration::from_millis(2400));
    }

    #[test]
    fn neighbour_decision_separates_new_answers_old_entries_and_gone() {
        let target = |last: u8| Ipv4Addr::new(10, 77, 0, last);
        let targets = [
            target(1),
            target(2),
            target(3),
            target(4),
            target(5),
            target(6),
        ];
        let complete_before = [target(2), target(3), target(4)]
            .into_iter()
            .collect::<HashSet<_>>();
        let complete_after = [target(1), target(2), target(3)]
            .into_iter()
            .collect::<HashSet<_>>();
        let answered = [target(2), target(5)].into_iter().collect::<HashSet<_>>();

        let decision = decide_neighbours(&targets, &complete_before, &complete_after, &answered);

        assert_eq!(
            decision,
            NeighbourDecision {
                alive: vec![target(1), target(2), target(5)],
                unproven: vec![target(3)],
                gone: vec![target(4), target(6)],
            }
        );
    }

    #[test]
    fn unproven_hosts_are_kept_only_while_the_entry_stays_complete() {
        let target = |last: u8| Ipv4Addr::new(10, 77, 0, last);
        let unproven = [target(3), target(4), target(5)]
            .into_iter()
            .collect::<HashSet<_>>();
        let complete_after_wait = [target(3), target(5)].into_iter().collect::<HashSet<_>>();

        let (kept, dropped) = split_unproven(&unproven, &complete_after_wait);

        assert_eq!(kept, vec![target(3), target(5)]);
        assert_eq!(dropped, vec![target(4)]);
    }

    #[test]
    fn no_table_line_requeues_an_address_then_hands_it_to_tcp_after_four_tries() {
        let ip = Ipv4Addr::new(10, 77, 1, 20);
        let empty = HashSet::new();
        let lines = HashSet::new();

        let first = PendingAddress { ip, attempts: 1 };
        let decision = decide_on_link_batch(&[first], &empty, &empty, &empty, Some(&lines));
        assert_eq!(decision.retry, vec![first]);
        assert!(decision.gone.is_empty());
        assert!(decision.tcp_fallback.is_empty());

        let last = PendingAddress {
            ip,
            attempts: MAX_ON_LINK_ATTEMPTS,
        };
        let decision = decide_on_link_batch(&[last], &empty, &empty, &empty, Some(&lines));
        assert_eq!(decision.tcp_fallback, vec![ip]);
        assert!(decision.retry.is_empty());
        assert!(decision.gone.is_empty());
    }

    #[test]
    fn complete_before_but_no_line_afterwards_is_asked_again() {
        let ip = Ipv4Addr::new(10, 77, 1, 23);
        let complete_before = [ip].into_iter().collect::<HashSet<_>>();
        let empty = HashSet::new();
        let lines = HashSet::new();
        let entry = PendingAddress { ip, attempts: 1 };

        let decision =
            decide_on_link_batch(&[entry], &complete_before, &empty, &empty, Some(&lines));

        assert_eq!(decision.retry, vec![entry]);
        assert!(decision.gone.is_empty());
        assert!(decision.unproven.is_empty());
        assert!(decision.tcp_fallback.is_empty());
    }

    #[test]
    fn incomplete_table_line_means_the_address_is_gone() {
        let ip = Ipv4Addr::new(10, 77, 1, 21);
        let lines = [ip].into_iter().collect::<HashSet<_>>();
        let empty = HashSet::new();

        let decision = decide_on_link_batch(
            &[PendingAddress { ip, attempts: 1 }],
            &empty,
            &empty,
            &empty,
            Some(&lines),
        );

        assert_eq!(decision.gone, vec![ip]);
        assert!(decision.retry.is_empty());
        assert!(decision.tcp_fallback.is_empty());
    }

    #[test]
    fn answered_without_a_line_is_alive() {
        let ip = Ipv4Addr::new(10, 77, 1, 22);
        let answered = [ip].into_iter().collect::<HashSet<_>>();
        let empty = HashSet::new();
        let lines = HashSet::new();

        let decision = decide_on_link_batch(
            &[PendingAddress { ip, attempts: 1 }],
            &empty,
            &empty,
            &answered,
            Some(&lines),
        );

        assert_eq!(decision.alive, vec![ip]);
        assert!(decision.retry.is_empty());
        assert!(decision.gone.is_empty());
    }

    #[test]
    fn batch_queue_keeps_near_addresses_first_and_retries_at_the_back() {
        let ip = |last: u8| Ipv4Addr::new(10, 77, 0, last);
        let queue = (1..=5)
            .map(|last| PendingAddress {
                ip: ip(last),
                attempts: 0,
            })
            .collect::<VecDeque<_>>();

        let (batch, rest) = take_on_link_batch(queue, 2);
        assert_eq!(
            batch.iter().map(|entry| entry.ip).collect::<Vec<_>>(),
            vec![ip(1), ip(2)]
        );
        assert_eq!(
            batch.iter().map(|entry| entry.attempts).collect::<Vec<_>>(),
            vec![1, 1]
        );
        assert_eq!(
            rest.iter().map(|entry| entry.ip).collect::<Vec<_>>(),
            vec![ip(3), ip(4), ip(5)]
        );

        let mut after_retry = rest;
        after_retry.push_back(PendingAddress {
            ip: batch[1].ip,
            attempts: batch[1].attempts,
        });
        let (next, _) = take_on_link_batch(after_retry, 2);
        assert_eq!(
            next.iter().map(|entry| entry.ip).collect::<Vec<_>>(),
            vec![ip(3), ip(4)]
        );
    }

    #[test]
    fn parse_neighbour_lines_includes_incomplete_entries() {
        let table = "IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         02:fc:00:00:00:05     *        eth0
192.0.2.55       0x1         0x0         00:00:00:00:00:00     *        eth0
not-an-ip        0x1         0x0         00:00:00:00:00:00     *        eth0
";

        let listed = parse_proc_net_arp_listed(table);

        assert!(listed.contains(&Ipv4Addr::new(192, 0, 2, 1)));
        assert!(listed.contains(&Ipv4Addr::new(192, 0, 2, 55)));
        assert_eq!(listed.len(), 2);
    }

    #[test]
    fn merge_open_ports_keeps_ports_sorted_and_unique() {
        let open = |port: u16| PortInfo {
            port,
            state: "open".to_string(),
            service: service_name(port).map(ToString::to_string),
            banner: None,
        };
        let mut known = vec![open(22), open(443)];

        merge_open_ports(&mut known, vec![open(8080), open(22), open(80)]);

        let ports = known.iter().map(|port| port.port).collect::<Vec<u16>>();
        assert_eq!(ports, vec![22, 80, 443, 8080]);
    }

    #[test]
    fn discovery_ports_are_probed_by_every_profile() {
        for profile in [PortProfile::Quick, PortProfile::Standard, PortProfile::Deep] {
            let ports = ports_for_profile(&profile);
            for port in DISCOVERY_PORTS {
                assert!(
                    ports.contains(&port),
                    "{:?} should include discovery port {}",
                    profile,
                    port
                );
            }
        }
    }

    #[test]
    fn build_scan_targets_does_not_materialize_a_slash_8() {
        let network = Ipv4Net::from_str("10.0.0.0/8").expect("valid CIDR");
        let local_ip = Ipv4Addr::new(10, 0, 0, 100);
        let excluded = [local_ip].into_iter().collect::<HashSet<_>>();
        let started = std::time::Instant::now();

        let targets = build_scan_targets_for(network, &excluded, Some(local_ip), 4096);
        let elapsed = started.elapsed();

        assert_eq!(targets.len(), 4096);
        assert!(targets.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(!targets.contains(&local_ip));
        assert_eq!(
            targets
                .iter()
                .filter(|ip| ip.octets()[1] == 0 && ip.octets()[2] == 0)
                .count(),
            254,
            "the local /24 is included in full"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "sampling a /8 took {elapsed:?}"
        );
    }

    #[test]
    fn sweep_ports_add_short_custom_lists_and_keep_long_ones_for_the_port_phase() {
        assert_eq!(discovery_sweep_ports(None), DISCOVERY_PORTS.to_vec());
        assert_eq!(
            discovery_sweep_ports(Some(&[8000])),
            vec![22, 80, 443, 445, 62078, 8000]
        );
        assert_eq!(
            discovery_sweep_ports(Some(&[8000, 80])),
            vec![22, 80, 443, 445, 62078, 8000]
        );

        let sixteen = (8000..8016).collect::<Vec<u16>>();
        assert_eq!(discovery_sweep_ports(Some(&sixteen)).len(), 5 + 16);
        assert!(discovery_sweep_ports(Some(&sixteen)).ends_with(&[8015]));

        let seventeen = (8000..8017).collect::<Vec<u16>>();
        assert_eq!(
            discovery_sweep_ports(Some(&seventeen)),
            DISCOVERY_PORTS.to_vec()
        );
    }

    #[test]
    fn extra_ports_are_added_to_the_chosen_depth() {
        let quick = ports_for_profile(&PortProfile::Quick);
        let extra = [quick[0], 65000, 65001];
        let with_extra = scan_ports_for_profile(&PortProfile::Quick, Some(&extra));
        assert!(with_extra.contains(&65000));
        assert!(with_extra.contains(&65001));
        assert_eq!(with_extra.len(), quick.len() + 2);
        assert!(with_extra.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn select_interface_prefers_exact_subnet_match() {
        let interfaces = vec![
            iface("en0", "192.168.1.5", "192.168.1.0/24"),
            iface("en0", "10.0.0.8", "10.0.0.0/24"),
            iface("en1", "172.16.0.2", "172.16.0.0/24"),
        ];

        let selected =
            select_interface(&interfaces, "en0", Some("10.0.0.0/24")).expect("interface exists");

        assert_eq!(selected.ip, "10.0.0.8");
    }

    #[test]
    fn select_interface_ignores_a_stale_subnet_the_interface_is_not_on() {
        let interfaces = vec![
            iface("en0", "192.168.1.5", "192.168.1.0/24"),
            iface("en1", "172.16.0.2", "172.16.0.0/24"),
        ];

        let selected =
            select_interface(&interfaces, "en0", Some("10.99.0.0/24")).expect("interface exists");

        assert_eq!(selected.name, "en0");
        assert_eq!(selected.subnet, "192.168.1.0/24");
    }

    /// Serves `port` on loopback, counting accepted connections and running
    /// `respond` on each one.
    async fn loopback_server<F, Fut>(respond: F) -> (u16, Arc<std::sync::atomic::AtomicUsize>)
    where
        F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let port = listener.local_addr().expect("local addr").port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                respond(stream).await;
            }
        });
        (port, accepted)
    }

    async fn probe_loopback(port: u16, kind: BannerKind) -> Option<PortProbeOutcome> {
        probe_port(
            Ipv4Addr::LOCALHOST,
            port,
            kind,
            Duration::from_millis(500),
            Arc::new(Semaphore::new(4)),
        )
        .await
    }

    #[tokio::test]
    async fn disabled_online_lookups_never_call_the_http_client() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("local addr");
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = accepted.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });

        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://{addr}")).expect("proxy"))
            .timeout(Duration::from_millis(300))
            .build()
            .expect("test client");
        let storage = Arc::new(Storage::in_memory());
        let sample = host("192.168.1.31", Some("printer"), &[80]);
        let pending = Arc::new(Mutex::new(PendingVendorLookups::default()));

        let (fingerprint, _) = build_fingerprint(
            &sample,
            Some("4C:12:34:56:78:9A".to_string()),
            &[],
            None,
            &storage,
            pending,
            None,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "no request leaves when online lookups are off"
        );
        assert!(fingerprint.mac_address.is_some());

        // Built-in vendors still appear without any request.
        let pending = Arc::new(Mutex::new(PendingVendorLookups::default()));
        let (apple, _) = build_fingerprint(
            &sample,
            Some("A4:83:E7:10:20:30".to_string()),
            &[],
            None,
            &storage,
            pending,
            None,
        )
        .await;
        assert!(apple.vendor.is_some() || apple.manufacturer.is_some());
        assert_eq!(accepted.load(Ordering::SeqCst), 0);

        // The same client records a call when a lookup is made, so the zero
        // above is a real absence of requests.
        let _ = lookup_vendor_via_maclookup("4C:12:34", &client).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(accepted.load(Ordering::SeqCst) >= 1);
        server.abort();
    }

    #[tokio::test]
    async fn probe_reads_ssh_banner_on_the_probe_connection() {
        let (port, accepted) = loopback_server(|mut stream| async move {
            let _ = stream
                .write_all(b"SSH-2.0-OpenSSH_9.6 Ubuntu-3ubuntu13\r\n")
                .await;
            sleep(Duration::from_millis(50)).await;
        })
        .await;

        let outcome = probe_loopback(port, BannerKind::ServerGreeting).await;

        let Some(PortProbeOutcome::Open(info)) = outcome else {
            panic!("expected an open port");
        };
        assert_eq!(
            info.banner.as_deref(),
            Some("SSH-2.0-OpenSSH_9.6 Ubuntu-3ubuntu13")
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "one connection per probe"
        );
    }

    #[tokio::test]
    async fn probe_reads_http_server_header_case_insensitively() {
        let (port, accepted) = loopback_server(|mut stream| async move {
            let mut request = [0u8; 512];
            let _ = stream.read(&mut request).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nserver: nginx/1.24.0 (Ubuntu)\r\n\r\n")
                .await;
        })
        .await;

        let outcome = probe_loopback(port, BannerKind::HttpServerHeader).await;

        let Some(PortProbeOutcome::Open(info)) = outcome else {
            panic!("expected an open port");
        };
        assert_eq!(info.banner.as_deref(), Some("nginx/1.24.0 (Ubuntu)"));
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "one connection per probe"
        );
    }

    #[tokio::test]
    async fn probe_reports_open_port_when_server_stays_silent() {
        let (port, _) = loopback_server(|stream| async move {
            sleep(Duration::from_millis(900)).await;
            drop(stream);
        })
        .await;

        let started = std::time::Instant::now();
        let outcome = probe_loopback(port, BannerKind::ServerGreeting).await;

        let Some(PortProbeOutcome::Open(info)) = outcome else {
            panic!("expected an open port");
        };
        assert!(info.banner.is_none());
        assert!(
            started.elapsed() < Duration::from_millis(800),
            "banner wait is bounded"
        );
    }

    #[tokio::test]
    async fn cancel_during_a_slow_banner_stops_promptly() {
        let mut listener = None;
        let mut port = 0u16;
        for candidate in HTTP_BANNER_PORTS {
            if let Ok(bound) = tokio::net::TcpListener::bind(("127.0.0.1", candidate)).await {
                listener = Some(bound);
                port = candidate;
                break;
            }
        }
        let Some(listener) = listener else {
            return;
        };
        let server = tokio::spawn(async move {
            if let Ok((_stream, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let canceller = cancel_flag.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            canceller.store(true, Ordering::SeqCst);
        });

        let (cancel, _cancel_watcher) = cancel::watch(cancel_flag);
        let started = Instant::now();
        let _ = scan_open_ports(
            PortScanRequest {
                ip: Ipv4Addr::LOCALHOST,
                ports: Arc::new(vec![port]),
                timeout_duration: Duration::from_millis(5000),
                initial_rtt: None,
                calibrate: false,
                port_concurrency: 1,
                connection_semaphore: Arc::new(Semaphore::new(1)),
                cancel,
            },
            |_, _, _| {},
        )
        .await;
        let elapsed = started.elapsed();
        server.abort();

        assert!(
            elapsed < Duration::from_millis(500),
            "cancellation waited for the banner timeout: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn scan_open_ports_reports_the_tcp_port_that_answered() {
        let (port, _) = loopback_server(|stream| async move {
            drop(stream);
        })
        .await;
        let (cancel, _cancel_watcher) = cancel::watch(Arc::new(AtomicBool::new(false)));

        let (open_ports, answered_port, _) = scan_open_ports(
            PortScanRequest {
                ip: Ipv4Addr::LOCALHOST,
                ports: Arc::new(vec![port]),
                timeout_duration: Duration::from_millis(500),
                initial_rtt: None,
                calibrate: false,
                port_concurrency: 1,
                connection_semaphore: Arc::new(Semaphore::new(1)),
                cancel,
            },
            |_, _, _| {},
        )
        .await;

        assert_eq!(answered_port, Some(port));
        assert_eq!(open_ports.len(), 1);
        assert_eq!(open_ports[0].port, port);
    }

    #[test]
    fn parse_http_server_header_handles_case_and_missing_header() {
        assert_eq!(
            parse_http_server_header("HTTP/1.1 200 OK\r\nSERVER: lighttpd/1.4\r\n\r\n"),
            Some("lighttpd/1.4".to_string())
        );
        assert_eq!(
            parse_http_server_header("HTTP/1.1 200 OK\r\nServer:Apache\r\n\r\n"),
            Some("Apache".to_string())
        );
        assert_eq!(parse_http_server_header("HTTP/1.1 200 OK\r\n\r\n"), None);
    }

    #[test]
    fn banner_kind_skips_tls_ports() {
        assert_eq!(banner_kind_for_port(22), BannerKind::ServerGreeting);
        assert_eq!(banner_kind_for_port(21), BannerKind::ServerGreeting);
        assert_eq!(banner_kind_for_port(25), BannerKind::ServerGreeting);
        assert_eq!(banner_kind_for_port(8123), BannerKind::HttpServerHeader);
        assert_eq!(banner_kind_for_port(8080), BannerKind::HttpServerHeader);
        for tls_port in [443, 5001, 8443] {
            assert_eq!(banner_kind_for_port(tls_port), BannerKind::None);
        }
    }

    #[test]
    fn deeper_profiles_probe_everything_lighter_ones_do() {
        let quick = ports_for_profile(&PortProfile::Quick);
        let standard = ports_for_profile(&PortProfile::Standard);
        let deep = ports_for_profile(&PortProfile::Deep);

        for port in &quick {
            assert!(
                standard.contains(port),
                "Standard is missing Quick port {}",
                port
            );
        }
        for port in &standard {
            assert!(
                deep.contains(port),
                "Deep is missing Standard port {}",
                port
            );
        }
    }

    #[test]
    fn every_profile_probes_signature_ports() {
        for profile in [PortProfile::Quick, PortProfile::Standard, PortProfile::Deep] {
            let ports = ports_for_profile(&profile);
            for port in SIGNATURE_PORTS {
                assert!(ports.contains(&port), "{:?} is missing {}", profile, port);
            }
        }
    }

    #[test]
    fn tcp_profiles_skip_udp_only_services() {
        let standard = ports_for_profile(&PortProfile::Standard);
        let quick = ports_for_profile(&PortProfile::Quick);
        for port in [67, 68, 69, 123, 137, 138, 161, 500, 1812, 1900, 5353] {
            assert!(
                !standard.contains(&port),
                "Standard probes UDP-only {}",
                port
            );
            assert!(!quick.contains(&port), "Quick probes UDP-only {}", port);
        }
    }

    #[test]
    fn normalize_mac_accepts_short_segments() {
        let normalized = normalize_mac("a:b:c:d:e:f");
        assert_eq!(normalized.as_deref(), Some("0A:0B:0C:0D:0E:0F"));
    }

    #[test]
    fn extract_parses_macos_arp_lines() {
        let line = "? (192.0.2.1) at 2:fc:0:0:0:5 on en0 ifscope [ethernet]";
        assert_eq!(
            extract_ipv4_from_arp_line(line),
            Some(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(
            extract_mac_from_arp_line(line).as_deref(),
            Some("02:FC:00:00:00:05")
        );
    }

    #[test]
    fn linux_neighbour_table_lists_only_hosts_that_answered() {
        let table = "IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         02:fc:00:00:00:05     *        eth0
192.0.2.55       0x1         0x0         00:00:00:00:00:00     *        eth0
192.0.2.56       0x1         0x0         02:fc:00:00:00:56     *        eth0
192.0.2.99       0x1         0x6         02:fc:00:00:00:99     *        wlan0
";

        assert_eq!(
            parse_proc_net_arp(table),
            HashMap::from([
                ("192.0.2.1".to_string(), "02:FC:00:00:00:05".to_string()),
                ("192.0.2.99".to_string(), "02:FC:00:00:00:99".to_string()),
            ])
        );
    }

    #[test]
    fn extract_mac_ignores_incomplete_arp_lines() {
        let line = "? (192.168.1.10) at (incomplete) on en0 ifscope [ethernet]";
        assert_eq!(extract_mac_from_arp_line(line), None);
    }

    #[test]
    fn profile_ports_include_high_signal_fingerprinting_targets() {
        let quick_ports = ports_for_profile(&PortProfile::Quick);
        let standard_ports = ports_for_profile(&PortProfile::Standard);
        let deep_ports = ports_for_profile(&PortProfile::Deep);

        assert!(quick_ports.contains(&62078));
        assert!(quick_ports.contains(&32400));

        assert!(standard_ports.contains(&8291));
        assert!(standard_ports.contains(&37777));

        assert!(deep_ports.contains(&5000));
        assert!(deep_ports.contains(&32400));
        assert!(deep_ports.contains(&37777));
    }

    #[tokio::test]
    async fn enrichment_recomputes_fingerprint_when_ports_change() {
        // Loopback has no ARP entry, so no MAC and therefore no online vendor
        // or Fingerbank lookup: the test stays offline.
        let storage = Arc::new(Storage::in_memory());

        let first = enrich_host_with_cache(
            host("127.0.0.1", Some("office-box"), &[22]),
            storage.clone(),
            true,
        )
        .await;
        let first_type = first
            .fingerprint
            .and_then(|fingerprint| fingerprint.device_type);
        assert_eq!(first_type.as_deref(), Some("Workstation/Server"));

        let second = enrich_host_with_cache(
            host("127.0.0.1", Some("office-box"), &[22, 631, 9100]),
            storage,
            true,
        )
        .await;
        let fingerprint = second.fingerprint.expect("fingerprint");
        assert_eq!(fingerprint.device_type.as_deref(), Some("Printer"));
        assert!(
            fingerprint.notes.iter().any(|note| note.contains("9100")),
            "notes should describe the current ports: {:?}",
            fingerprint.notes
        );
    }

    #[test]
    fn announcement_interface_prefers_the_containing_longest_prefix() {
        let interfaces = vec![
            iface("eth0", "10.0.0.5", "10.0.0.0/8"),
            iface("eth1", "10.1.0.1", "10.1.0.0/24"),
            iface("wlan0", "192.168.1.2", "192.168.1.0/24"),
        ];
        let target = host("10.1.0.25", None, &[]);

        assert_eq!(
            select_announcement_address(std::slice::from_ref(&target), &interfaces),
            Some(Ipv4Addr::new(10, 1, 0, 1))
        );
        let other = host("192.168.1.40", None, &[]);
        assert_eq!(
            select_announcement_address(&[other], &interfaces),
            Some(Ipv4Addr::new(192, 168, 1, 2))
        );
        let routed = host("172.16.0.9", None, &[]);
        assert_eq!(select_announcement_address(&[routed], &interfaces), None);
        let loopback = host("127.0.0.1", None, &[]);
        assert_eq!(select_announcement_address(&[loopback], &interfaces), None);
    }

    #[test]
    fn scan_announcement_address_uses_network_ends_and_interface_subnet() {
        let interfaces = vec![
            iface("eth0", "10.0.0.5", "10.0.0.0/8"),
            iface("eth1", "10.1.0.1", "10.1.0.0/24"),
        ];
        let network = Ipv4Net::from_str("10.1.0.0/24").expect("network");
        assert_eq!(
            announcement_address_for_network_with(network, &interfaces),
            Some(Ipv4Addr::new(10, 1, 0, 1))
        );
        let routed = Ipv4Net::from_str("172.16.0.0/24").expect("network");
        assert_eq!(
            announcement_address_for_network_with(routed, &interfaces),
            None
        );
    }

    #[tokio::test]
    async fn enrichment_uses_heard_announcements_without_sweeping() {
        let storage = Arc::new(Storage::in_memory());
        let service = DiscoveredService {
            service_type: "_smb._tcp".to_string(),
            service_name: Some("Heard NAS".to_string()),
            port: Some(445),
            properties: HashMap::new(),
        };
        let heard = announce::HeardAnnouncements::from_sweeps(
            HashMap::from([(Ipv4Addr::LOCALHOST, vec![service])]),
            HashMap::new(),
        );
        let started = std::time::Instant::now();
        let enriched = enrich_hosts_with_announcements(
            vec![host("127.0.0.1", Some("old-dns-name"), &[445])],
            storage,
            false,
            heard,
        )
        .await;
        assert_eq!(enriched[0].name.as_deref(), Some("Heard NAS"));
        assert_eq!(enriched[0].name_source.as_deref(), Some("mdns"));
        assert!(started.elapsed() < Duration::from_millis(800));

        let heard = announce::HeardAnnouncements::from_sweeps(
            HashMap::from([(
                Ipv4Addr::LOCALHOST,
                vec![DiscoveredService {
                    service_type: "_smb._tcp".to_string(),
                    service_name: Some("Heard NAS".to_string()),
                    port: Some(445),
                    properties: HashMap::new(),
                }],
            )]),
            HashMap::new(),
        );
        let single = enrich_host_with_announcements(
            host("127.0.0.1", Some("old-dns-name"), &[445]),
            Arc::new(Storage::in_memory()),
            false,
            heard,
        )
        .await;
        assert_eq!(single.name.as_deref(), Some("Heard NAS"));
    }

    #[tokio::test]
    async fn announcements_use_an_mdns_name_without_network() {
        let services = vec![DiscoveredService {
            service_type: "_smb._tcp".to_string(),
            service_name: Some("Cellar NAS".to_string()),
            port: Some(445),
            properties: HashMap::new(),
        }];
        let host = host("127.0.0.1", Some("old-dns-name"), &[445]);

        let (named, upnp) = apply_announcements(host, &services, &HashMap::new()).await;

        assert_eq!(named.name.as_deref(), Some("Cellar NAS"));
        assert_eq!(named.name_source.as_deref(), Some("mdns"));
        assert_eq!(named.dns_name.as_deref(), Some("old-dns-name"));
        assert!(upnp.is_none());
    }

    #[test]
    fn fingerbank_gets_only_reverse_dns_or_netbios_names() {
        let named = |name_source: Option<&str>| {
            let mut host = host("192.168.1.10", Some("some-name"), &[]);
            host.name_source = name_source.map(|value| value.to_string());
            host
        };

        assert_eq!(
            fingerbank_hostname(&named(Some("reverse-dns"))),
            Some("some-name")
        );
        assert_eq!(
            fingerbank_hostname(&named(Some("netbios"))),
            Some("some-name")
        );
        assert_eq!(fingerbank_hostname(&named(Some("mdns"))), None);
        assert_eq!(fingerbank_hostname(&named(Some("upnp"))), None);
        assert_eq!(fingerbank_hostname(&named(Some("http-title"))), None);
        assert_eq!(fingerbank_hostname(&named(None)), Some("some-name"));
    }

    #[test]
    fn airplay_receiver_on_a_mac_stays_a_computer() {
        let services = |model: Option<&str>| {
            let mut airplay = DiscoveredService {
                service_type: "_airplay._tcp".to_string(),
                service_name: Some("Studio Mac".to_string()),
                port: Some(7000),
                properties: HashMap::new(),
            };
            if let Some(model) = model {
                airplay
                    .properties
                    .insert("model".to_string(), model.to_string());
            }
            vec![airplay]
        };

        let (mac_type, mac_os, mac_model, _) =
            infer_device_from_mdns(&services(Some("MacBookPro18,3")), None, None);
        assert_eq!(mac_type.as_deref(), Some("Apple device"));
        assert_eq!(mac_os.as_deref(), Some("Apple OS family"));
        assert_eq!(mac_model.as_deref(), Some("MacBook Pro"));

        let (iphone_type, iphone_os, _, _) =
            infer_device_from_mdns(&services(Some("iPhone15,2")), None, None);
        assert_eq!(iphone_type.as_deref(), Some("Mobile device"));
        assert_eq!(iphone_os.as_deref(), Some("Apple iOS/iPadOS family"));

        let (tv_type, _, tv_model, _) =
            infer_device_from_mdns(&services(Some("AppleTV14,1")), None, None);
        assert_eq!(tv_type.as_deref(), Some("Media device"));
        assert_eq!(tv_model.as_deref(), Some("Apple TV"));

        let (bare_type, _, bare_model, _) = infer_device_from_mdns(&services(None), None, None);
        assert_eq!(bare_type.as_deref(), Some("Media device"));
        assert_eq!(bare_model.as_deref(), Some("Apple AirPlay device"));
    }

    #[tokio::test]
    async fn airplay_model_overrides_ports_that_look_like_a_nas() {
        let services = vec![
            DiscoveredService {
                service_type: "_airplay._tcp".to_string(),
                service_name: Some("Studio Mac".to_string()),
                port: Some(7000),
                properties: HashMap::from([("model".to_string(), "Mac16,10".to_string())]),
            },
            DiscoveredService {
                service_type: "_smb._tcp".to_string(),
                service_name: Some("Studio Mac".to_string()),
                port: Some(445),
                properties: HashMap::new(),
            },
        ];
        let studio_mac = host(
            "127.0.0.1",
            Some("Studio Mac"),
            &[22, 445, 5000, 5900, 7000],
        );
        let storage = Arc::new(Storage::in_memory());
        let pending = Arc::new(Mutex::new(PendingVendorLookups::default()));

        let (fingerprint, _) =
            build_fingerprint(&studio_mac, None, &services, None, &storage, pending, None).await;

        assert_eq!(fingerprint.device_type.as_deref(), Some("Apple device"));
        assert_eq!(fingerprint.model_guess.as_deref(), Some("Mac (Mac16,10)"));
    }

    #[test]
    fn mdns_sleep_proxy_media_services_beat_a_generic_apple_kind() {
        let services = vec![
            DiscoveredService {
                service_type: "_airplay._tcp".to_string(),
                service_name: Some("Living Room".to_string()),
                port: Some(7000),
                properties: HashMap::new(),
            },
            DiscoveredService {
                service_type: "_companion-link._tcp".to_string(),
                service_name: Some("Living Room".to_string()),
                port: Some(49153),
                properties: HashMap::new(),
            },
            DiscoveredService {
                service_type: "_sleep-proxy._udp".to_string(),
                service_name: None,
                port: None,
                properties: HashMap::new(),
            },
        ];

        let (device_type, os_guess, model_guess, _) = infer_device_from_mdns(&services, None, None);

        assert_eq!(device_type.as_deref(), Some("Media device"));
        assert_eq!(os_guess.as_deref(), Some("Apple OS family"));
        assert_eq!(model_guess.as_deref(), Some("Apple AirPlay device"));
    }

    #[test]
    fn mac_with_file_sharing_is_not_labelled_windows() {
        let mac = host(
            "192.168.1.10",
            Some("Studio-Mac-mini.local"),
            &[22, 445, 548],
        );

        let (device_type, os_guess, _, _, _) =
            infer_device_profile(&mac, Some("Apple, Inc."), None);

        assert_eq!(device_type.as_deref(), Some("Apple device"));
        assert_eq!(os_guess.as_deref(), Some("Apple OS family"));
    }

    #[test]
    fn nas_with_smb_is_not_labelled_windows() {
        let nas = host(
            "192.168.1.30",
            Some("diskstation"),
            &[22, 80, 139, 445, 5000, 5001],
        );

        let (device_type, os_guess, model_guess, _, _) =
            infer_device_profile(&nas, Some("Synology Incorporated"), None);

        assert_eq!(device_type.as_deref(), Some("NAS/Storage"));
        assert_eq!(model_guess.as_deref(), Some("Synology NAS (DSM)"));
        assert_eq!(os_guess.as_deref(), Some("Linux/Unix-like"));
    }

    #[test]
    fn apple_name_hints_match_whole_words_only() {
        let pineapple = host("192.168.1.60", Some("wifi-pineapple"), &[80]);
        let (device_type, os_guess, _, _, _) = infer_device_profile(&pineapple, None, None);
        assert_ne!(device_type.as_deref(), Some("Apple device"));
        assert_ne!(os_guess.as_deref(), Some("Apple OS family"));

        let admin = host("192.168.1.61", Some("ipadmin01"), &[22]);
        let (device_type, _, _, _, _) = infer_device_profile(&admin, None, None);
        assert_ne!(device_type.as_deref(), Some("Mobile device"));

        let ipad = host("192.168.1.62", Some("Lukas-iPad"), &[]);
        let (device_type, _, _, _, _) = infer_device_profile(&ipad, None, None);
        assert_eq!(device_type.as_deref(), Some("Mobile device"));

        let phone = host("192.168.1.65", Some("iphone13"), &[]);
        let (device_type, _, _, _, _) = infer_device_profile(&phone, None, None);
        assert_eq!(device_type.as_deref(), Some("Mobile device"));

        for name in ["applewatch", "applewatch5"] {
            let watch = host("192.168.1.66", Some(name), &[]);
            let (device_type, _, _, _, _) = infer_device_profile(&watch, None, None);
            assert_eq!(device_type.as_deref(), Some("Mobile device"), "{name}");
        }

        let watch = host("192.168.1.67", Some("applewatchmini"), &[]);
        let (device_type, _, _, _, _) = infer_device_profile(&watch, None, None);
        assert_ne!(device_type.as_deref(), Some("Mobile device"));

        let laptop = host("192.168.1.64", Some("Lukas-MacBookAir.local"), &[22]);
        let (_, os_guess, _, _, _) = infer_device_profile(&laptop, None, None);
        assert_eq!(os_guess.as_deref(), Some("Apple OS family"));
    }

    #[test]
    fn rpc_and_rdp_still_mean_windows() {
        let desktop = host(
            "192.168.1.50",
            Some("DESKTOP-8H2K9QX"),
            &[135, 139, 445, 3389],
        );

        let (device_type, os_guess, _, _, _) = infer_device_profile(&desktop, None, None);

        assert_eq!(device_type.as_deref(), Some("Workstation/Server"));
        assert_eq!(os_guess.as_deref(), Some("Windows-like"));
    }

    #[test]
    fn itunes_on_windows_stays_windows() {
        let desktop = host("192.168.1.52", Some("gaming-pc"), &[135, 445, 3389, 3689]);

        let (_, os_guess, _, _, _) = infer_device_profile(&desktop, None, None);

        assert_eq!(os_guess.as_deref(), Some("Windows-like"));
    }

    #[test]
    fn nas_with_afp_is_not_labelled_apple() {
        let nas = host(
            "192.168.1.31",
            Some("diskstation"),
            &[22, 139, 445, 548, 5000, 5001],
        );

        let (device_type, os_guess, _, _, _) =
            infer_device_profile(&nas, Some("Synology Incorporated"), None);

        assert_eq!(device_type.as_deref(), Some("NAS/Storage"));
        assert_eq!(os_guess.as_deref(), Some("Linux/Unix-like"));
    }

    #[test]
    fn smb_alone_makes_no_os_claim() {
        let share = host("192.168.1.60", None, &[445]);

        let (_, os_guess, _, _, _) = infer_device_profile(&share, None, None);

        assert_eq!(os_guess, None);
    }

    #[test]
    fn locally_administered_macs_are_detected() {
        assert!(is_locally_administered_mac("5A:12:34:56:78:9A"));
        assert!(is_locally_administered_mac("02:42:ac:11:00:02"));
        assert!(!is_locally_administered_mac("A4:83:E7:10:20:30"));
        assert!(!is_locally_administered_mac("not-a-mac"));
    }

    #[test]
    fn online_requests_use_the_app_name_and_version() {
        assert_eq!(
            HTTP_USER_AGENT,
            format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
        );
        assert!(!HTTP_USER_AGENT.contains("/0.1"));
    }

    #[test]
    fn maclookup_request_carries_only_the_oui() {
        let url = maclookup_url("3C:A6:2F");

        assert_eq!(url, "https://api.maclookup.app/v2/macs/3C:A6:2F");
    }

    #[tokio::test]
    async fn one_oui_is_claimed_once_within_a_scan() {
        let pending: SharedVendorCache = Arc::new(Mutex::new(PendingVendorLookups::default()));
        let oui = "3C:A6:2F";

        assert!(matches!(
            claim_vendor_lookup(&pending, oui).await,
            VendorClaim::Claimed
        ));
        let receiver = match claim_vendor_lookup(&pending, oui).await {
            VendorClaim::Wait(receiver) => receiver,
            _ => panic!("a second host joins the in-flight lookup"),
        };
        finish_vendor_lookup(&pending, oui, VendorLookup::Found("Acme".to_string())).await;
        assert!(matches!(
            receiver.await.expect("answer"),
            VendorLookup::Found(ref vendor) if vendor == "Acme"
        ));
        assert!(matches!(
            claim_vendor_lookup(&pending, oui).await,
            VendorClaim::Done(VendorLookup::Found(ref vendor)) if vendor == "Acme"
        ));

        let pending: SharedVendorCache = Arc::new(Mutex::new(PendingVendorLookups::default()));
        assert!(matches!(
            claim_vendor_lookup(&pending, oui).await,
            VendorClaim::Claimed
        ));
        let receiver = match claim_vendor_lookup(&pending, oui).await {
            VendorClaim::Wait(receiver) => receiver,
            _ => panic!("a second host joins the in-flight lookup"),
        };
        finish_vendor_lookup(&pending, oui, VendorLookup::NoMatch).await;
        assert!(matches!(
            receiver.await.expect("answer"),
            VendorLookup::NoMatch
        ));
        assert!(matches!(
            claim_vendor_lookup(&pending, oui).await,
            VendorClaim::Done(VendorLookup::NoMatch)
        ));
    }

    #[test]
    fn maclookup_body_tells_found_from_unknown_and_failure() {
        let found: Value =
            serde_json::from_str(r#"{"success":true,"found":true,"company":"Acme"}"#)
                .expect("fixture json");
        assert!(matches!(
            vendor_from_maclookup_value(&found),
            VendorLookup::Found(ref vendor) if vendor == "Acme"
        ));

        let unknown: Value =
            serde_json::from_str(r#"{"success":true,"found":false}"#).expect("fixture json");
        assert!(matches!(
            vendor_from_maclookup_value(&unknown),
            VendorLookup::NoMatch
        ));

        let error: Value = serde_json::from_str(r#"{"success":false,"error":"rate limited"}"#)
            .expect("fixture json");
        assert!(matches!(
            vendor_from_maclookup_value(&error),
            VendorLookup::Unavailable
        ));
    }

    #[test]
    fn infer_device_profile_identifies_mikrotik_signature() {
        let sample = host("192.168.88.1", Some("routeros-gateway"), &[8291, 8728]);

        let (device_type, os_guess, model_guess, _notes, boost) =
            infer_device_profile(&sample, Some("MikroTik"), None);

        assert_eq!(device_type.as_deref(), Some("Network appliance"));
        assert_eq!(model_guess.as_deref(), Some("MikroTik RouterOS device"));
        assert!(os_guess.is_none());
        assert!(boost >= 20);
    }

    #[test]
    fn infer_device_profile_identifies_apple_mobile_signature() {
        let sample = host("192.168.1.25", Some("iPhone"), &[62078, 5353]);

        let (device_type, os_guess, model_guess, _notes, boost) =
            infer_device_profile(&sample, Some("Apple"), None);

        assert_eq!(device_type.as_deref(), Some("Mobile device"));
        assert_eq!(os_guess.as_deref(), Some("Apple iOS/iPadOS family"));
        assert_eq!(model_guess.as_deref(), Some("Apple mobile device"));
        assert!(boost >= 20);
    }

    #[test]
    fn a_host_that_answers_on_every_port_gets_no_port_based_kind() {
        let trap_ports = ports_for_profile(&PortProfile::Quick);
        let trap = host("10.77.0.24", None, &trap_ports);

        let (device_type, os_guess, model_guess, notes, boost) =
            infer_device_profile(&trap, None, None);

        assert_eq!(device_type, None);
        assert_eq!(os_guess, None);
        assert_eq!(model_guess, None);
        assert_eq!(boost, 0);
        assert!(
            notes
                .iter()
                .any(|note| note.contains("almost every probed port")),
            "expected the ignored-port note: {:?}",
            notes
        );
        assert!(!notes.iter().any(|note| note.contains("printer")));
    }

    #[test]
    fn a_busy_server_with_several_services_is_not_a_ports_trap() {
        let server = host(
            "10.0.0.26",
            Some("home-server"),
            &[139, 445, 1883, 3306, 5000, 6379, 8554, 9100, 32400],
        );
        let ports = server
            .open_ports
            .iter()
            .map(|port| port.port)
            .collect::<HashSet<u16>>();

        assert!(!accepts_almost_every_port(&ports));
        let (device_type, _, _, notes, _) =
            infer_device_profile(&server, Some("Synology Incorporated"), None);
        assert!(device_type.is_some());
        assert!(!notes
            .iter()
            .any(|note| note.contains("almost every probed port")));

        let quick = ports_for_profile(&PortProfile::Quick);
        assert_eq!(quick.len(), 29);
        let twenty_six = quick[..26].iter().copied().collect::<HashSet<u16>>();
        assert!(accepts_almost_every_port(&twenty_six));
        let twenty_five = quick[..25].iter().copied().collect::<HashSet<u16>>();
        assert!(!accepts_almost_every_port(&twenty_five));
    }

    #[test]
    fn apple_airplay_ports_stay_an_apple_device_until_home_sharing_joins() {
        let bare = host("10.77.0.12", None, &[5000, 7000]);
        let (bare_type, _, bare_model, bare_notes, _) =
            infer_device_profile(&bare, Some("Apple, Inc."), None);
        assert_eq!(bare_type.as_deref(), Some("Apple device"));
        assert_eq!(bare_model, None);
        assert!(bare_notes
            .iter()
            .any(|note| note == "AirPlay receiver: a Mac, an Apple TV or a HomePod"));

        let home_sharing = host("10.77.0.19", None, &[5000, 7000, 3689]);
        let (tv_type, _, tv_model, _, _) =
            infer_device_profile(&home_sharing, Some("Apple, Inc."), None);
        assert_eq!(tv_type.as_deref(), Some("Media device"));
        assert_eq!(tv_model.as_deref(), Some("Apple TV"));

        for extra in [22u16, 445, 548, 5900] {
            let mac = host("10.77.0.12", Some("Studio Mac"), &[5000, 7000, extra]);
            let (mac_type, _, _, _, _) = infer_device_profile(&mac, Some("Apple, Inc."), None);
            assert_eq!(mac_type.as_deref(), Some("Apple device"), "extra {extra}");

            let mac_with_home_sharing =
                host("10.77.0.12", Some("Studio Mac"), &[5000, 7000, 3689, extra]);
            let (type_with_both, _, _, _, _) =
                infer_device_profile(&mac_with_home_sharing, Some("Apple, Inc."), None);
            assert_eq!(
                type_with_both.as_deref(),
                Some("Apple device"),
                "home sharing and extra {extra}"
            );
        }
    }

    #[test]
    fn airtunes_banner_and_synology_5000_are_told_apart() {
        let mut airtunes = host("10.77.0.12", Some("Studio Mac"), &[445, 5000]);
        if let Some(port) = airtunes
            .open_ports
            .iter_mut()
            .find(|port| port.port == 5000)
        {
            port.banner = Some("AirTunes/770.8.1".to_string());
        }
        let (airtunes_type, _, _, _, _) =
            infer_device_profile(&airtunes, Some("Apple, Inc."), None);
        assert_eq!(airtunes_type.as_deref(), Some("Apple device"));

        let nas = host("10.77.0.10", Some("Cellar NAS"), &[445, 5000, 5001]);
        let (nas_type, _, nas_model, _, _) =
            infer_device_profile(&nas, Some("Synology Incorporated"), None);
        assert_eq!(nas_type.as_deref(), Some("NAS/Storage"));
        assert_eq!(nas_model.as_deref(), Some("Synology NAS (DSM)"));
    }

    #[test]
    fn hikvision_camera_is_a_camera_not_a_dahua_recorder() {
        let camera = host("10.0.0.17", Some("IP Camera"), &[80, 554, 8000]);

        let (device_type, _, model_guess, _, _) =
            infer_device_profile(&camera, Some("Hangzhou Hikvision Digital Technology"), None);

        assert_eq!(device_type.as_deref(), Some("Camera"));
        assert_eq!(model_guess, None);
    }

    #[test]
    fn dahua_recorder_keeps_its_recorder_model() {
        let recorder = host("10.0.0.70", Some("garage-nvr"), &[80, 554, 37777, 37778]);

        let (device_type, _, model_guess, _, _) =
            infer_device_profile(&recorder, Some("Zhejiang Dahua Technology"), None);

        assert_eq!(device_type.as_deref(), Some("Camera/NVR"));
        assert_eq!(model_guess.as_deref(), Some("Dahua/Amcrest-style DVR/NVR"));
    }

    #[test]
    fn kvm_name_is_a_kvm_and_screen_sharing_is_not() {
        let pikvm = host("10.0.0.28", Some("pikvm"), &[22, 80, 443, 5900]);
        let (kvm_type, _, _, _, _) = infer_device_profile(&pikvm, Some("Raspberry Pi"), None);
        assert_eq!(kvm_type.as_deref(), Some("KVM device"));

        let mac = host("10.0.0.12", Some("Studio Mac"), &[22, 445, 5900]);
        let (mac_type, _, _, _, _) = infer_device_profile(&mac, Some("Apple, Inc."), None);
        assert_eq!(mac_type.as_deref(), Some("Apple device"));
    }

    #[test]
    fn cast_port_and_esphome_banner_supply_kinds() {
        let cast = host("10.0.0.18", None, &[8008, 8009, 8443]);
        let (cast_type, _, _, _, _) = infer_device_profile(&cast, Some("Google, Inc."), None);
        assert_eq!(cast_type.as_deref(), Some("Media device"));

        let mut plug = host("10.0.0.22", Some("Hall Plug"), &[80]);
        plug.open_ports[0].banner = Some("ESPHome".to_string());
        let (plug_type, _, _, _, _) = infer_device_profile(&plug, Some("Espressif Inc."), None);
        assert_eq!(plug_type.as_deref(), Some("IoT device"));
    }

    #[test]
    fn parse_ssh_banner_extracts_software_and_os_from_ubuntu_banner() {
        let (software, os_guess) =
            parse_ssh_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13").expect("parsed banner");

        assert_eq!(software.as_deref(), Some("OpenSSH_8.9p1"));
        assert_eq!(os_guess.as_deref(), Some("Ubuntu Linux"));
    }

    #[test]
    fn parse_ssh_banner_handles_banner_without_comment() {
        let (software, os_guess) = parse_ssh_banner("SSH-2.0-OpenSSH_9.6").expect("parsed banner");

        assert_eq!(software.as_deref(), Some("OpenSSH_9.6"));
        assert!(os_guess.is_none());
    }

    /// Runs `parse` on a helper thread so a parser that never terminates fails
    /// the test instead of hanging the whole suite.
    fn run_with_deadline<T: Send + 'static>(
        parse: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        // On timeout the helper thread keeps running (threads can't be killed).
        // That's fine for pure parsing code, but don't reuse this for code
        // that holds locks.
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(parse());
        });
        receiver.recv_timeout(Duration::from_secs(2)).ok()
    }

    fn mdns_response_header(answer_count: u16) -> Vec<u8> {
        let mut packet = vec![0x00, 0x00, 0x84, 0x00, 0x00, 0x00];
        packet.extend_from_slice(&answer_count.to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        packet
    }

    /// A reply with one PTR record for each service type, each pointing at
    /// its own instance name so the parser keeps every service.
    fn mdns_reply(service_types: &[&str]) -> Vec<u8> {
        let mut packet = mdns_response_header(service_types.len() as u16);
        for service_type in service_types {
            encode_dns_name(&mut packet, &format!("{service_type}.local"));
            let mut instance = Vec::new();
            encode_dns_name(&mut instance, &format!("box.{service_type}.local"));
            packet.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01, 0, 0, 0, 120]);
            packet.extend_from_slice(&(instance.len() as u16).to_be_bytes());
            packet.extend_from_slice(&instance);
        }
        packet
    }

    async fn fingerprint_from_mdns(
        name: &str,
        ports: &[u16],
        service_types: &[&str],
    ) -> DeviceFingerprint {
        let services =
            announce::parse_mdns_response(&mdns_reply(service_types)).expect("valid mDNS reply");
        let (fingerprint, _) = build_fingerprint(
            &host("192.168.1.10", Some(name), ports),
            None,
            &services,
            None,
            &Arc::new(Storage::in_memory()),
            Arc::new(Mutex::new(PendingVendorLookups::default())),
            None,
        )
        .await;
        fingerprint
    }

    #[tokio::test]
    async fn offered_services_name_the_kind_of_device() {
        const MAC: &[&str] = &[
            "_airplay._tcp",
            "_raop._tcp",
            "_companion-link._tcp",
            "_smb._tcp",
            "_ipp._tcp",
        ];
        const APPLE_TV: &[&str] = &[
            "_airplay._tcp",
            "_raop._tcp",
            "_companion-link._tcp",
            "_sleep-proxy._udp",
        ];

        for (label, name, ports, services, device_type) in [
            (
                "speaker",
                "kitchen",
                &[80][..],
                &["_raop._tcp"][..],
                "Media device",
            ),
            ("Apple TV", "den", &[7000], APPLE_TV, "Media device"),
            (
                "Apple TV without a sleep proxy",
                "Apple-TV",
                &[7000],
                &["_airplay._tcp", "_raop._tcp"],
                "Media device",
            ),
            ("Mac", "studio", &[22, 445], MAC, "Apple device"),
            (
                "Mac without Handoff",
                "Anas-MacBook-Air",
                &[],
                &["_airplay._tcp", "_smb._tcp", "_ipp._tcp"],
                "Apple device",
            ),
            (
                "iPhone",
                "phone",
                &[62078],
                &["_companion-link._tcp"],
                "Mobile device",
            ),
            ("printer", "office", &[80], &["_ipp._tcp"], "Printer"),
            ("Hue bridge", "lights", &[80], &["_hap._tcp"], "IoT device"),
            ("HomeKit camera", "door", &[554], &["_hap._tcp"], "Camera"),
            (
                "Samba host",
                "files",
                &[22, 445],
                &["_smb._tcp"],
                "File server",
            ),
            (
                "NAS",
                "diskstation",
                &[445, 5000],
                &["_smb._tcp"],
                "NAS/Storage",
            ),
            (
                "PC with Spotify",
                "desk",
                &[135, 445],
                &["_spotify-connect._tcp"],
                "Workstation/Server",
            ),
        ] {
            let fingerprint = fingerprint_from_mdns(name, ports, services).await;
            assert_eq!(
                fingerprint.device_type.as_deref(),
                Some(device_type),
                "{label}"
            );
        }
    }

    #[tokio::test]
    async fn services_shared_with_computers_leave_the_kind_and_model_alone() {
        for (label, name, ports, services, device_type, forbidden_model) in [
            (
                "Raspberry Pi Home Assistant",
                "raspberrypi",
                &[22, 8123][..],
                &["_hap._tcp"][..],
                "Single-board computer",
                Some("Apple HomeKit device"),
            ),
            (
                "Home Assistant host",
                "homeassistant",
                &[22, 8123],
                &["_hap._tcp"],
                "Workstation/Server",
                Some("Apple HomeKit device"),
            ),
            (
                "Linux PC with Spotify",
                "linuxpc",
                &[22],
                &["_spotify-connect._tcp"],
                "Workstation/Server",
                Some("Spotify Connect speaker"),
            ),
            (
                "Mac sharing a printer",
                "studio",
                &[22, 445],
                &["_companion-link._tcp", "_ipp._tcp"],
                "Apple device",
                None,
            ),
            (
                "Real printer",
                "printer",
                &[80, 631, 9100],
                &["_ipp._tcp"],
                "Printer",
                None,
            ),
            (
                "AirPlay speaker without a model",
                "kitchen",
                &[80],
                &["_raop._tcp"],
                "Media device",
                None,
            ),
            (
                "PC with HomeKit service",
                "desktop",
                &[135, 445],
                &["_hap._tcp"],
                "Workstation/Server",
                Some("Apple HomeKit device"),
            ),
            (
                "Camera with HomeKit service",
                "door",
                &[554],
                &["_hap._tcp"],
                "Camera",
                Some("Apple HomeKit device"),
            ),
            (
                "NAS with Spotify service",
                "diskstation",
                &[445, 5000],
                &["_spotify-connect._tcp"],
                "NAS/Storage",
                Some("Spotify Connect speaker"),
            ),
        ] {
            let fingerprint = fingerprint_from_mdns(name, ports, services).await;
            assert_eq!(
                fingerprint.device_type.as_deref(),
                Some(device_type),
                "{label}"
            );
            if let Some(forbidden) = forbidden_model {
                assert_ne!(
                    fingerprint.model_guess.as_deref(),
                    Some(forbidden),
                    "{label} model"
                );
            }
        }

        let speaker = fingerprint_from_mdns("kitchen", &[80], &["_raop._tcp"]).await;
        assert_eq!(speaker.model_guess.as_deref(), Some("Apple AirPlay device"));
    }

    #[test]
    fn parse_dns_name_follows_compression_pointers() {
        let mut packet = mdns_response_header(0);
        encode_dns_name(&mut packet, "_airplay._tcp.local");
        let second_name = packet.len();
        packet.extend_from_slice(&[0x02, b't', b'v', 0xC0, 0x0C]);

        let (name, next_offset) = parse_dns_name(&packet, second_name).expect("valid name");

        assert_eq!(name, "tv._airplay._tcp.local");
        assert_eq!(next_offset, packet.len());
    }

    #[test]
    fn parse_dns_name_rejects_self_referencing_pointer() {
        let mut packet = mdns_response_header(1);
        packet.extend_from_slice(&[0xC0, 0x0C]);

        let result = run_with_deadline(move || parse_dns_name(&packet, 12));

        assert_eq!(
            result,
            Some(None),
            "parser must terminate and reject the name"
        );
    }

    #[test]
    fn parse_dns_name_rejects_pointer_cycle_through_labels() {
        let mut packet = mdns_response_header(1);
        packet.extend_from_slice(&[0x01, b'a', 0xC0, 0x0C]);

        let result = run_with_deadline(move || parse_dns_name(&packet, 12));

        assert_eq!(
            result,
            Some(None),
            "parser must terminate and reject the name"
        );
    }

    #[test]
    fn parse_dns_name_rejects_truncated_label() {
        let mut packet = mdns_response_header(1);
        packet.extend_from_slice(&[0x05, b'a', b'b']);

        assert_eq!(parse_dns_name(&packet, 12), None);
    }

    #[test]
    fn parse_dns_name_rejects_control_characters() {
        let mut packet = mdns_response_header(1);
        packet.extend_from_slice(&[0x04, b't', 0x01, b'v', 0x1B, 0x00]);

        assert_eq!(parse_dns_name(&packet, 12), None);
    }

    #[test]
    fn parse_dns_name_keeps_utf8_instance_names() {
        let mut packet = mdns_response_header(1);
        let label = "Küche TV".as_bytes();
        packet.push(label.len() as u8);
        packet.extend_from_slice(label);
        packet.push(0);

        let (name, _) = parse_dns_name(&packet, 12).expect("valid UTF-8 name");

        assert_eq!(name, "Küche TV");
    }

    #[test]
    fn parse_dns_name_rejects_overlong_name() {
        let mut packet = mdns_response_header(1);
        for _ in 0..5 {
            packet.push(63);
            packet.extend_from_slice(&[b'x'; 63]);
        }
        packet.push(0);

        assert_eq!(parse_dns_name(&packet, 12), None);
    }

    #[test]
    fn parse_mdns_response_survives_pointer_loop() {
        let mut packet = mdns_response_header(1);
        packet.extend_from_slice(&[0xC0, 0x0C]);
        packet.extend_from_slice(&[0; 10]);

        let result = run_with_deadline(move || parse_mdns_response(&packet).is_none());

        assert_eq!(
            result,
            Some(true),
            "a malformed packet must be dropped, not spin"
        );
    }

    #[test]
    fn parse_ssh_banner_handles_dashes_inside_software_version() {
        let (software, os_guess) =
            parse_ssh_banner("SSH-2.0-dropbear_2022.83-debian").expect("parsed banner");

        assert_eq!(software.as_deref(), Some("dropbear_2022.83-debian"));
        assert_eq!(os_guess.as_deref(), Some("Debian Linux"));
    }
}
