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
use std::panic::AssertUnwindSafe;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, State};

pub struct AppState {
    pub storage: Arc<Storage>,
    pub scan_manager: Arc<ScanManager>,
}

pub struct ScanManager {
    running: AtomicBool,
    cancel_flag: Arc<AtomicBool>,
}

impl ScanManager {
    pub fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn start(&self) -> bool {
        if self
            .running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.cancel_flag.store(false, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    pub fn finish(&self) {
        self.running.store(false, Ordering::SeqCst);
        self.cancel_flag.store(false, Ordering::SeqCst);
    }

    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn cancel_token(&self) -> Arc<AtomicBool> {
        self.cancel_flag.clone()
    }
}

/// Marks the scan manager idle when dropped, so a scan task that ends in any
/// way, including a panic, never leaves "A scan is already running" stuck.
struct ScanRunGuard(Arc<ScanManager>);

impl ScanRunGuard {
    fn new(manager: Arc<ScanManager>) -> Self {
        Self(manager)
    }
}

impl Drop for ScanRunGuard {
    fn drop(&mut self) {
        self.0.finish();
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown panic")
}

async fn scan_and_enrich(
    options: ScanOptions,
    cancel_token: Arc<AtomicBool>,
    app: &AppHandle,
    storage: Arc<Storage>,
) -> anyhow::Result<ScanResult> {
    let mut scan_result = scanner::run_scan(
        options,
        cancel_token,
        |progress| {
            let _ = app.emit_to("main", "scan-progress", progress);
        },
        |host| {
            let _ = app.emit_to("main", "host-found", host);
        },
    )
    .await?;

    scan_result.hosts = scanner::enrich_hosts_with_cache(scan_result.hosts, storage).await;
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
    if !state.scan_manager.start() {
        return Err("A scan is already running".to_string());
    }

    let storage = state.storage.clone();
    let scan_manager = state.scan_manager.clone();

    tauri::async_runtime::spawn(async move {
        let _running = ScanRunGuard::new(scan_manager.clone());

        let outcome = AssertUnwindSafe(scan_and_enrich(
            options,
            scan_manager.cancel_token(),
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
                        previous.as_ref(),
                        &scan_result.target_ips,
                    );
                    stored
                } else {
                    scan_result.clone()
                };
                if let Err(error) = storage.save_scan_result(to_store) {
                    log::error!("Failed to persist scan result: {}", error);
                }
                let _ = app.emit_to("main", "scan-complete", scan_result);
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
    if state.scan_manager.is_running() {
        state.scan_manager.cancel();
    }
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
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Host, String> {
    let timeout_ms = match profile {
        PortProfile::Quick => 220,
        PortProfile::Standard => 280,
        PortProfile::Deep => 320,
    };

    let target_ip = ip.clone();
    let mut last_emitted_scanned = 0usize;
    let mut last_emit_at = Instant::now() - Duration::from_millis(250);

    let host = match scanner::scan_single_host_with_progress(
        ip,
        profile,
        timeout_ms,
        |scanned, total, found| {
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
    .await
    {
        Ok(host) => host,
        Err(error) => {
            let _ = app.emit_to(
                "main",
                "host-scan-progress",
                ScanProgress {
                    phase: ScanPhase::Ports,
                    scanned: 0,
                    total: 1,
                    found: 0,
                    running: false,
                    current_ip: Some(target_ip),
                },
            );
            return Err(error.to_string());
        }
    };

    let host = scanner::enrich_host_with_cache(host, state.storage.clone()).await;

    let _ = app.emit_to(
        "main",
        "host-scan-progress",
        ScanProgress {
            phase: ScanPhase::Ports,
            scanned: 1,
            total: 1,
            found: host.open_ports.len(),
            running: false,
            current_ip: Some(host.ip.clone()),
        },
    );

    Ok(host)
}

#[tauri::command]
pub async fn open_external_url(url: String) -> Result<(), String> {
    let normalized = url.to_lowercase();
    let allowed = normalized.starts_with("http://")
        || normalized.starts_with("https://")
        || normalized.starts_with("smb://")
        || normalized.starts_with("ssh://")
        || normalized.starts_with("ftp://")
        || normalized.starts_with("vnc://")
        || normalized.starts_with("telnet://")
        || normalized.starts_with("rtsp://");

    if !allowed {
        return Err("Unsupported URL scheme".to_string());
    }

    open::that(&url)
        .map_err(|error| error.to_string())
        .map(|_| ())
}

#[tauri::command]
pub fn get_system_colors() -> Result<SystemColors, String> {
    Ok(system_colors::get_system_colors())
}

#[tauri::command]
pub async fn wake_host(mac: String) -> Result<(), String> {
    crate::wol::send_magic_packet(&mac)
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    #[test]
    fn scan_run_guard_releases_manager_when_scan_panics() {
        let manager = Arc::new(ScanManager::new());
        assert!(manager.start());

        let guarded = manager.clone();
        let outcome = catch_unwind(AssertUnwindSafe(move || {
            let _running = ScanRunGuard::new(guarded);
            panic!("simulated scanner crash");
        }));

        assert!(outcome.is_err());
        assert!(!manager.is_running());
        assert!(
            manager.start(),
            "a new scan must be able to start after a crash"
        );
    }
}
