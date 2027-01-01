mod announce;
mod commands;
mod custom_scan;
mod default_route;
mod models;
mod report;
mod scanner;
mod storage;
mod system_colors;
mod updates;
mod window_activity;
mod wol;

use commands::{AppState, ScanManager};
use std::sync::Arc;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = scanner::ensure_file_descriptor_limit();
    let storage = match storage::Storage::new() {
        Ok(storage) => storage,
        Err(error) => {
            log::error!(
                "Failed to initialize persistent storage ({}). Falling back to in-memory storage.",
                error
            );
            storage::Storage::in_memory()
        }
    };
    let app_state = AppState {
        storage: Arc::new(storage),
        scan_manager: Arc::new(ScanManager::new()),
    };

    tauri::Builder::default()
        .manage(app_state)
        .setup(|app| {
            // Tracking only drives title-bar styling, so neither failure is
            // worth refusing to launch over: propagating out of setup() would
            // abort the whole app. Both arms leave the title bar on its
            // startup state and say why.
            match app.get_webview_window("main") {
                Some(window) => {
                    if let Err(error) = window_activity::track(&window) {
                        log::error!("window activity not tracked: {error}");
                    }
                    // The window starts hidden so the page can restore its saved
                    // frame before it appears. If the page never shows it (a load
                    // failure), show it anyway after a short wait so the app cannot
                    // launch with no visible window. If its state cannot be read,
                    // show it too: at worst a visible window comes to the front.
                    let fallback = window.clone();
                    tauri::async_runtime::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(2000)).await;
                        if !fallback.is_visible().unwrap_or(false) {
                            if let Err(error) = fallback.show() {
                                log::error!("window could not be shown: {error}");
                            }
                        }
                    });
                }
                // Only reachable if the window label in tauri.conf.json stops
                // being "main".
                None => log::warn!("no \"main\" window; window activity not tracked"),
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_network_interfaces,
            commands::describe_custom_scan,
            commands::start_scan,
            commands::cancel_scan,
            commands::cancel_host_scan,
            commands::get_scan_results,
            commands::scan_host_ports,
            commands::open_external_url,
            commands::get_system_colors,
            updates::check_self_update,
            updates::open_release_url,
            commands::wake_host,
            commands::save_network_report,
            window_activity::is_window_active,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
