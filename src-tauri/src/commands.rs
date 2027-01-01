use crate::announce;
use crate::custom_scan::{self, CustomScanError, CustomScanInput, CustomScanSummary};
use crate::default_route;
use crate::models::{
    Host, NetworkInterface, PortProfile, ScanErrorPayload, ScanOptions, ScanPhase, ScanProgress,
    ScanResult, SystemColors,
};
use crate::scanner;
use crate::storage::Storage;
use crate::system_colors;
use futures::FutureExt;
use std::any::Any;
use std::net::Ipv4Addr;
use std::panic::AssertUnwindSafe;
use std::str::FromStr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, State};

pub struct AppState {
    pub storage: Arc<Storage>,
    pub scan_manager: Arc<ScanManager>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanKind {
    Network,
    Host,
}

// Both commands update the same result. Keep the kind and cancellation
// token together so a late stop cannot cancel the next scan.
pub struct ScanManager {
    active: Mutex<Option<(ScanKind, Arc<AtomicBool>)>>,
}

impl ScanManager {
    pub fn new() -> Self {
        Self {
            active: Mutex::new(None),
        }
    }

    fn start(self: &Arc<Self>, kind: ScanKind) -> Option<ScanRunGuard> {
        let mut active = self.active.lock().unwrap();
        if active.is_some() {
            return None;
        }
        let token = Arc::new(AtomicBool::new(false));
        *active = Some((kind, token.clone()));
        Some(ScanRunGuard {
            manager: self.clone(),
            token,
        })
    }

    fn cancel(&self, kind: ScanKind) {
        if let Some((running, token)) = &*self.active.lock().unwrap() {
            if *running == kind {
                token.store(true, Ordering::SeqCst);
            }
        }
    }
}

struct ScanRunGuard {
    manager: Arc<ScanManager>,
    token: Arc<AtomicBool>,
}

impl Drop for ScanRunGuard {
    fn drop(&mut self) {
        *self.manager.active.lock().unwrap() = None;
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown panic")
}

// Runs after the event so the window does not wait for a busy disk; the data is already in memory.
fn save_in_background(storage: Arc<Storage>, what: &'static str) {
    drop(tauri::async_runtime::spawn_blocking(move || {
        if let Err(error) = storage.save() {
            log::error!("Failed to persist {}: {}", what, error);
        }
    }));
}

async fn scan_and_enrich(
    options: ScanOptions,
    cancel_token: Arc<AtomicBool>,
    app: &AppHandle,
    storage: Arc<Storage>,
) -> anyhow::Result<ScanResult> {
    let online_lookups = options.online_lookups;
    let listener = scanner::announcement_address_for_scan(&options)
        .and_then(announce::start_announcement_listener);
    let mut scan_result = match scanner::run_scan(
        options,
        cancel_token,
        |progress| {
            let _ = app.emit_to("main", "scan-progress", progress);
        },
        |host| {
            let _ = app.emit_to("main", "host-found", host);
        },
    )
    .await
    {
        Ok(result) => result,
        Err(error) => {
            if let Some(listener) = listener {
                listener.stop_now().await;
            }
            return Err(error);
        }
    };

    scan_result.hosts = match listener {
        Some(listener) => {
            let heard = if scan_result.cancelled {
                listener.stop_now().await
            } else {
                listener.finish().await
            };
            scanner::enrich_hosts_with_announcements(
                scan_result.hosts,
                storage,
                online_lookups,
                heard,
            )
            .await
        }
        None => scanner::enrich_hosts_with_cache(scan_result.hosts, storage, online_lookups).await,
    };
    Ok(scan_result)
}

#[tauri::command]
pub async fn get_network_interfaces() -> Result<Vec<NetworkInterface>, String> {
    let mut interfaces = scanner::list_network_interfaces().map_err(|error| error.to_string())?;
    let default_interface =
        tauri::async_runtime::spawn_blocking(default_route::default_route_interface)
            .await
            .ok()
            .flatten();
    default_route::mark_default_route(&mut interfaces, default_interface.as_deref());
    Ok(interfaces)
}

#[tauri::command]
pub fn describe_custom_scan(input: CustomScanInput) -> Result<CustomScanSummary, CustomScanError> {
    let addresses = custom_scan::parse_address_option(input.addresses.as_deref())
        .map_err(|error| CustomScanError::new("addresses", error))?;
    let ranges = addresses
        .as_ref()
        .map(|list| custom_scan::address_ranges(list));
    let address_count = addresses.as_ref().map(Vec::len);
    let ports = custom_scan::parse_port_option(input.ports.as_deref())
        .map(|list| list.map(|items| items.len()))
        .map_err(|error| CustomScanError::new("ports", error))?;
    Ok(CustomScanSummary {
        addresses: address_count,
        ports,
        ranges,
    })
}

#[tauri::command]
pub async fn start_scan(
    options: ScanOptions,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let Some(running) = state.scan_manager.start(ScanKind::Network) else {
        return Err("A scan is already running".to_string());
    };
    let storage = state.storage.clone();

    tauri::async_runtime::spawn(async move {
        let outcome = AssertUnwindSafe(scan_and_enrich(
            options,
            running.token.clone(),
            &app,
            storage.clone(),
        ))
        .catch_unwind()
        .await;

        match outcome {
            Ok(Ok(scan_result)) => {
                let to_store = if scan_result.options.custom_addresses.is_some() {
                    let previous = match storage.get_latest_scan() {
                        Ok(previous) => previous,
                        Err(error) => {
                            log::warn!("Failed to read previous scan result: {}", error);
                            None
                        }
                    };
                    let mut stored = scan_result.clone();
                    stored.hosts = custom_scan::merge_hosts_with_previous_scan(
                        &scan_result.hosts,
                        previous
                            .as_ref()
                            .filter(|old| old.options.same_network(&scan_result.options)),
                        &scan_result.target_ips,
                    );
                    stored
                } else {
                    scan_result.clone()
                };
                storage.store_scan_result(to_store);
                let _ = app.emit_to("main", "scan-complete", scan_result);
                save_in_background(storage.clone(), "scan result");
            }
            Ok(Err(error)) => {
                let payload = ScanErrorPayload {
                    message: error.to_string(),
                };
                let _ = app.emit_to("main", "scan-error", payload);
            }
            Err(panic) => {
                let detail = panic_message(panic.as_ref());
                log::error!("Scan task panicked: {}", detail);
                let payload = ScanErrorPayload {
                    message: format!("The scanner stopped unexpectedly: {}", detail),
                };
                let _ = app.emit_to("main", "scan-error", payload);
            }
        }
    });

    Ok(())
}

#[tauri::command]
pub async fn cancel_scan(state: State<'_, AppState>) -> Result<(), String> {
    state.scan_manager.cancel(ScanKind::Network);
    Ok(())
}

#[tauri::command]
pub async fn cancel_host_scan(state: State<'_, AppState>) -> Result<(), String> {
    state.scan_manager.cancel(ScanKind::Host);
    Ok(())
}

#[tauri::command]
pub async fn get_scan_results(state: State<'_, AppState>) -> Result<Option<ScanResult>, String> {
    state
        .storage
        .get_latest_scan()
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn scan_host_ports(
    ip: String,
    profile: PortProfile,
    online_lookups: Option<bool>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Host, String> {
    let Some(running) = state.scan_manager.start(ScanKind::Host) else {
        return Err("A scan is already running".to_string());
    };
    let cancel_flag = running.token.clone();

    let online_lookups = online_lookups.unwrap_or(false);
    let timeout_ms = match profile {
        PortProfile::Quick => 220,
        PortProfile::Standard => 280,
        PortProfile::Deep => 320,
    };

    let listener =
        scanner::announcement_address_for_host(&ip).and_then(announce::start_announcement_listener);
    let target_ip = ip.clone();
    let mut last_emitted_scanned = 0usize;
    let mut last_emit_at = Instant::now() - Duration::from_millis(250);
    let mut last_scanned = 0usize;
    let mut last_total = scanner::ports_for_profile(&profile).len();
    let mut last_found = 0usize;

    let outcome = scanner::scan_single_host_with_cancel(
        ip,
        profile,
        timeout_ms,
        cancel_flag.clone(),
        |scanned, total, found| {
            last_scanned = scanned;
            last_total = total;
            last_found = found;
            let now = Instant::now();
            let should_emit = scanned == 0
                || scanned >= total
                || scanned.saturating_sub(last_emitted_scanned) >= 12
                || now.duration_since(last_emit_at) >= Duration::from_millis(75);

            if !should_emit {
                return;
            }

            last_emitted_scanned = scanned;
            last_emit_at = now;

            let _ = app.emit_to(
                "main",
                "host-scan-progress",
                ScanProgress {
                    phase: ScanPhase::Ports,
                    scanned,
                    total,
                    found,
                    running: true,
                    current_ip: Some(target_ip.clone()),
                },
            );
        },
    )
    .await;

    let cancelled = cancel_flag.load(Ordering::Relaxed);
    let host = match outcome {
        Ok(host) => host,
        Err(error) => {
            if let Some(listener) = listener {
                listener.stop_now().await;
            }
            let _ = app.emit_to(
                "main",
                "host-scan-progress",
                ScanProgress {
                    phase: ScanPhase::Ports,
                    scanned: last_scanned,
                    total: last_total,
                    found: last_found,
                    running: false,
                    current_ip: Some(target_ip),
                },
            );
            return Err(error.to_string());
        }
    };

    // A stopped scan finishes at once with the ports found so far; there is
    // no point resolving or fingerprinting a host the user just stopped.
    let host = if cancelled {
        drop(listener);
        host
    } else if let Some(listener) = listener {
        let heard = listener.finish().await;
        scanner::enrich_host_with_announcements(host, state.storage.clone(), online_lookups, heard)
            .await
    } else {
        scanner::enrich_host_with_cache(host, state.storage.clone(), online_lookups).await
    };
    let (scanned, total) = if cancelled {
        (last_scanned, last_total)
    } else {
        let total = last_total;
        (total, total)
    };

    let _ = app.emit_to(
        "main",
        "host-scan-progress",
        ScanProgress {
            phase: ScanPhase::Ports,
            scanned,
            total,
            found: host.open_ports.len(),
            running: false,
            current_ip: Some(host.ip.clone()),
        },
    );
    save_in_background(state.storage.clone(), "deep scan cache");

    Ok(host)
}

#[tauri::command]
pub async fn save_network_report(html: String) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || crate::report::save_report(&html))
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
}

const EXTERNAL_URL_SCHEMES: [&str; 8] = [
    "http", "https", "smb", "ssh", "ftp", "vnc", "telnet", "rtsp",
];
const MAX_EXTERNAL_URL_LENGTH: usize = 2048;

fn validate_external_url(url: &str) -> Result<String, String> {
    if url.is_empty()
        || url.len() > MAX_EXTERNAL_URL_LENGTH
        || url
            .chars()
            .any(|character| character.is_ascii_control() || character.is_whitespace())
    {
        return Err("Unsupported URL".to_string());
    }

    let lower = url.to_ascii_lowercase();
    let Some(separator) = lower.find("://") else {
        return Err("Unsupported URL".to_string());
    };
    if !EXTERNAL_URL_SCHEMES.contains(&&lower[..separator]) {
        return Err("Unsupported URL scheme".to_string());
    }
    let rest = &url[separator + 3..];
    if rest.is_empty() || rest.starts_with('/') {
        return Err("URL has no host".to_string());
    }

    let parsed = reqwest::Url::parse(url).map_err(|_| "Unsupported URL".to_string())?;
    if !EXTERNAL_URL_SCHEMES.contains(&parsed.scheme()) {
        return Err("Unsupported URL scheme".to_string());
    }
    if parsed.host_str().is_none() {
        return Err("URL has no host".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL credentials are not allowed".to_string());
    }

    Ok(parsed.as_str().to_string())
}

#[tauri::command]
pub async fn open_external_url(url: String) -> Result<(), String> {
    let parsed = validate_external_url(&url)?;

    open::that(&parsed)
        .map_err(|error| error.to_string())
        .map(|_| ())
}

#[tauri::command]
pub fn get_system_colors() -> Result<SystemColors, String> {
    Ok(system_colors::get_system_colors())
}

/// Sends a Wake-on-LAN packet onto the network `ip` is on.
#[tauri::command]
pub async fn wake_host(mac: String, ip: String) -> Result<(), String> {
    let ip = Ipv4Addr::from_str(&ip).map_err(|_| format!("Invalid IPv4 address '{ip}'"))?;

    crate::wol::send_magic_packet(&mac, ip)
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    #[test]
    fn validates_external_urls_strictly() {
        for allowed in [
            "http://192.168.1.31",
            "https://github.com/L-K-M/Lantenna#readme",
            "https://192.168.1.31:8443/",
            "HTTP://192.168.1.31",
            "smb://192.168.1.31",
            "ssh://192.168.1.31:2222",
            "ftp://192.168.1.31",
            "vnc://192.168.1.31",
            "telnet://192.168.1.31",
            "rtsp://192.168.1.31:554",
        ] {
            assert!(validate_external_url(allowed).is_ok(), "{}", allowed);
        }

        for rejected in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://",
            "http:///path",
            "http://192.168.1.31\n--flag",
            " http://192.168.1.31",
            "http://user:pass@192.168.1.31",
        ] {
            assert!(validate_external_url(rejected).is_err(), "{}", rejected);
        }
    }

    #[test]
    fn network_and_deep_scans_share_one_slot() {
        let manager = Arc::new(ScanManager::new());
        let network = manager.start(ScanKind::Network).unwrap();
        assert!(manager.start(ScanKind::Host).is_none());
        drop(network);
        let host = manager.start(ScanKind::Host).unwrap();
        assert!(manager.start(ScanKind::Network).is_none());
        manager.cancel(ScanKind::Network);
        assert!(!host.token.load(Ordering::SeqCst));
        drop(host);
        assert!(manager.start(ScanKind::Network).is_some());
    }

    #[test]
    fn scan_run_guard_releases_manager_when_scan_panics() {
        for kind in [ScanKind::Network, ScanKind::Host] {
            let manager = Arc::new(ScanManager::new());
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                let guard = manager.start(kind).unwrap();
                assert!(manager.start(kind).is_none());
                manager.cancel(kind);
                assert!(guard.token.load(Ordering::SeqCst));
                panic!("simulated scanner crash");
            }));
            assert!(outcome.is_err());
            let next = manager.start(kind).expect("slot released after crash");
            assert!(!next.token.load(Ordering::SeqCst));
        }
    }
}
