use crate::custom_scan::merge_hosts_with_previous_scan;
use crate::models::{FingerbankResult, Host, ScanResult};
use crate::scanner::{merge_open_ports, normalize_mac};
use anyhow::{Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

const FINGERBANK_CACHE_TTL_DAYS: i64 = 90;
/// "No match" answers expire sooner so newly catalogued devices get picked up.
const FINGERBANK_NO_MATCH_TTL_DAYS: i64 = 7;
const MAX_FINGERBANK_CACHE_ENTRIES: usize = 5000;
const MAX_OUI_VENDOR_CACHE_ENTRIES: usize = 4096;
/// Maclookup answers "unknown OUI" for most randomised and private blocks.
/// Remember that for a week so those addresses are not looked up every scan.
const OUI_VENDOR_MISS_TTL_DAYS: i64 = 7;
const MAX_OUI_VENDOR_MISS_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
struct StoredData {
    latest_scan: Option<ScanResult>,
    // Files written by older versions also hold a `fingerprint_cache` of whole
    // fingerprints. Serde ignores it, and the next save drops it: reusing
    // whole fingerprints froze heuristics that should follow the latest scan.
    fingerbank_cache: HashMap<String, FingerbankResult>,
    oui_vendor_cache: HashMap<String, String>,
    // Timestamps live in separate maps so `oui_vendor_cache` keeps its plain
    // string values: an older Lantenna opening this file still reads it.
    oui_vendor_cache_seen: HashMap<String, String>,
    oui_vendor_misses: HashMap<String, String>,
}

pub struct Storage {
    file_path: Option<PathBuf>,
    data: Mutex<StoredData>,
}

fn staging_path(path: &std::path::Path) -> PathBuf {
    path.with_extension(format!("json.{}.tmp", std::process::id()))
}

impl Storage {
    pub fn new() -> Result<Self> {
        let app_support = dirs::data_dir()
            .context("Failed to get platform data directory")?
            .join("Lantenna");

        fs::create_dir_all(&app_support)
            .context("Failed to create application support directory")?;

        let file_path = app_support.join("scan_results.json");
        let mut data = load_stored_data(&file_path);
        prune_stored_data(&mut data);

        Ok(Self {
            file_path: Some(file_path),
            data: Mutex::new(data),
        })
    }

    pub fn in_memory() -> Self {
        Self {
            file_path: None,
            data: Mutex::new(StoredData::default()),
        }
    }

    fn lock_data(&self) -> MutexGuard<'_, StoredData> {
        self.data.lock().unwrap_or_else(|poisoned| {
            log::warn!("Storage lock poisoned; continuing with inner value");
            poisoned.into_inner()
        })
    }

    pub fn save(&self) -> Result<()> {
        let Some(file_path) = &self.file_path else {
            return Ok(());
        };

        // Serialize snapshots within this process. Other processes use their
        // own staging files, so the last rename always publishes a complete file.
        static SAVE_LOCK: Mutex<()> = Mutex::new(());
        let _write_guard = SAVE_LOCK.lock().unwrap_or_else(|poisoned| {
            log::warn!("Storage save lock poisoned; continuing with inner value");
            poisoned.into_inner()
        });

        let json = {
            let mut data = self.lock_data();
            prune_stored_data(&mut data);
            serde_json::to_vec(&*data).context("Failed to serialize scan data")?
        };

        let temp_path = staging_path(file_path);
        if let Err(error) = write_atomic(file_path, &temp_path, &json) {
            // A partial temp file must not linger next to the real one.
            let _ = fs::remove_file(&temp_path);
            return Err(error);
        }

        Ok(())
    }

    pub fn get_latest_scan(&self) -> Result<Option<ScanResult>> {
        let data = self.lock_data();
        Ok(data.latest_scan.clone())
    }

    /// Update memory before notifying the window. A custom scan stores all
    /// known rows but only reports its own range to the window and history.
    pub fn store_scan_result(&self, mut result: ScanResult) -> ScanResult {
        let mut data = self.lock_data();
        let custom = result.options.custom_addresses.is_some();
        let previous = data
            .latest_scan
            .as_ref()
            .filter(|old| old.options.same_network(&result.options));
        if let Some(previous) = previous {
            if result.cancelled {
                add_stopped_scan(previous, &mut result);
            } else if custom {
                result.hosts = merge_hosts_with_previous_scan(
                    &result.hosts,
                    Some(previous),
                    &result.target_ips,
                );
            }
        }
        data.latest_scan = Some(result.clone());
        if custom {
            let targets: HashSet<_> = result.target_ips.iter().collect();
            result.hosts.retain(|host| targets.contains(&host.ip));
        }
        result
    }

    /// Deep scan results and the cache changes share one background save.
    pub fn store_host(&self, host: &Host) {
        let mut data = self.lock_data();
        if let Some(latest) = &mut data.latest_scan {
            latest.hosts.retain(|known| known.ip != host.ip);
            latest.hosts.push(host.clone());
            latest.hosts.sort_by_key(|h| h.ip.parse::<Ipv4Addr>().ok());
        }
    }

    /// Returns the cached Fingerbank answer for a MAC address, if any.
    pub fn get_cached_fingerbank(&self, mac: &str) -> Result<Option<FingerbankResult>> {
        let data = self.lock_data();
        Ok(data.fingerbank_cache.get(mac).cloned())
    }

    pub fn cache_fingerbank_results(&self, entries: Vec<(String, FingerbankResult)>) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }

        let mut data = self.lock_data();
        for (mac, result) in entries {
            data.fingerbank_cache.insert(mac, result);
        }
        prune_fingerbank_cache(&mut data.fingerbank_cache);
        Ok(())
    }

    pub fn get_cached_vendor(&self, oui: &str) -> Result<Option<String>> {
        let mut data = self.lock_data();
        let vendor = data.oui_vendor_cache.get(oui).cloned();
        if vendor.is_some() {
            // Record the use in memory; the next save writes it with the rest.
            data.oui_vendor_cache_seen
                .insert(oui.to_string(), Utc::now().to_rfc3339());
        }
        Ok(vendor)
    }

    /// True when maclookup recently answered that it does not know `oui`, so
    /// the network lookup can be skipped until the entry expires.
    pub fn is_known_unknown_vendor(&self, oui: &str) -> Result<bool> {
        let mut data = self.lock_data();
        let Some(fetched_at) = data.oui_vendor_misses.get(oui) else {
            return Ok(false);
        };
        let fresh = parse_timestamp(fetched_at).is_some_and(|timestamp| {
            timestamp >= Utc::now() - ChronoDuration::days(OUI_VENDOR_MISS_TTL_DAYS)
        });
        if !fresh {
            data.oui_vendor_misses.remove(oui);
        }
        Ok(fresh)
    }

    /// Remembers positive maclookup answers and definitive "not found" answers
    /// until the next save. A found vendor removes any remembered miss for that
    /// OUI.
    pub fn record_vendor_lookups(
        &self,
        found: Vec<(String, String)>,
        misses: Vec<String>,
    ) -> Result<()> {
        if found.is_empty() && misses.is_empty() {
            return Ok(());
        }

        let now = Utc::now().to_rfc3339();
        let mut data = self.lock_data();
        for (oui, vendor) in found {
            data.oui_vendor_cache.insert(oui.clone(), vendor);
            data.oui_vendor_cache_seen.insert(oui.clone(), now.clone());
            data.oui_vendor_misses.remove(&oui);
        }
        for oui in misses {
            if !data.oui_vendor_cache.contains_key(&oui) {
                data.oui_vendor_misses.insert(oui, now.clone());
            }
        }
        prune_stored_data(&mut data);
        Ok(())
    }
}

fn add_stopped_scan(previous: &ScanResult, stopped: &mut ScanResult) {
    let known: HashMap<_, _> = previous.hosts.iter().map(|host| (&host.ip, host)).collect();
    for host in &mut stopped.hosts {
        let Some(before) = known.get(&host.ip) else {
            continue;
        };
        if host.all_ports_checked {
            continue;
        }
        let prior_mac = mac_address(before).and_then(normalize_mac);
        let current_mac = mac_address(host).and_then(normalize_mac);
        if prior_mac.is_some() && current_mac.is_some() && current_mac != prior_mac {
            continue;
        }
        if before.fingerprint.is_some() && (prior_mac.is_some() || current_mac.is_none()) {
            host.fingerprint.clone_from(&before.fingerprint);
        }
        if host.name.is_none() {
            host.name.clone_from(&before.name);
            host.name_source.clone_from(&before.name_source);
            host.dns_name.clone_from(&before.dns_name);
        }
        merge_open_ports(&mut host.open_ports, before.open_ports.clone());
    }
    // No address can be treated as absent on Stop. Still drop an old
    // address if a device with a unique MAC has moved.
    stopped.hosts = merge_hosts_with_previous_scan(&stopped.hosts, Some(previous), &[]);
}

fn mac_address(host: &Host) -> Option<&str> {
    host.fingerprint.as_ref()?.mac_address.as_deref()
}

fn write_atomic(file_path: &PathBuf, temp_path: &PathBuf, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

    let mut file = fs::File::create(temp_path).context("Failed to create temp scan file")?;
    file.write_all(bytes)
        .context("Failed to write temp scan file")?;
    file.sync_all().context("Failed to sync temp scan file")?;
    drop(file);

    fs::rename(temp_path, file_path).context("Failed to rename temp scan file")?;

    if let Some(parent) = file_path.parent() {
        match fs::File::open(parent) {
            Ok(directory) => {
                if let Err(error) = directory.sync_all() {
                    log::warn!("Failed to sync scan data directory: {}", error);
                }
            }
            Err(error) => log::warn!("Failed to open scan data directory for sync: {}", error),
        }
    }

    Ok(())
}

fn load_stored_data(file_path: &PathBuf) -> StoredData {
    if !file_path.exists() {
        return StoredData::default();
    }

    let contents = match fs::read_to_string(file_path) {
        Ok(contents) => contents,
        Err(error) => {
            log::warn!("Failed to read persisted scan data: {}", error);
            return StoredData::default();
        }
    };

    match serde_json::from_str(&contents) {
        Ok(data) => data,
        Err(error) => {
            log::warn!("Failed to parse persisted scan data: {}", error);

            if let Err(backup_error) = quarantine_corrupt_scan_file(file_path) {
                log::warn!("Failed to quarantine corrupt scan data: {}", backup_error);
            }

            StoredData::default()
        }
    }
}

fn quarantine_corrupt_scan_file(file_path: &PathBuf) -> Result<()> {
    let file_name = file_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("scan_results.json");
    let backup_name = format!("{}.corrupt-{}", file_name, Utc::now().timestamp());
    let backup_path = file_path.with_file_name(backup_name);

    match fs::rename(file_path, &backup_path) {
        Ok(_) => Ok(()),
        Err(rename_error) => {
            fs::copy(file_path, &backup_path).with_context(|| {
                format!(
                    "Failed to copy corrupt file after rename error: {}",
                    rename_error
                )
            })?;
            fs::remove_file(file_path).context("Failed to remove corrupt scan file")?;
            Ok(())
        }
    }
}

fn parse_timestamp(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|timestamp| timestamp.with_timezone(&Utc))
}

fn prune_stored_data(data: &mut StoredData) {
    prune_fingerbank_cache(&mut data.fingerbank_cache);
    prune_oui_vendor_cache(&mut data.oui_vendor_cache, &mut data.oui_vendor_cache_seen);
    prune_oui_vendor_misses(&mut data.oui_vendor_misses);
}

fn prune_fingerbank_cache(cache: &mut HashMap<String, FingerbankResult>) {
    let now = Utc::now();
    let cutoff = now - ChronoDuration::days(FINGERBANK_CACHE_TTL_DAYS);
    let no_match_cutoff = now - ChronoDuration::days(FINGERBANK_NO_MATCH_TTL_DAYS);

    cache.retain(|_, result| {
        let cutoff = if result.is_no_match() {
            no_match_cutoff
        } else {
            cutoff
        };
        parse_fetched_at(result)
            .map(|timestamp| timestamp >= cutoff)
            .unwrap_or(true)
    });

    if cache.len() <= MAX_FINGERBANK_CACHE_ENTRIES {
        return;
    }

    let mut ranked_keys = cache
        .iter()
        .map(|(key, result)| {
            let rank = parse_fetched_at(result)
                .map(|timestamp| timestamp.timestamp())
                .unwrap_or(0);
            (key.clone(), rank)
        })
        .collect::<Vec<(String, i64)>>();

    ranked_keys.sort_by_key(|(_, rank)| std::cmp::Reverse(*rank));

    let keep = ranked_keys
        .into_iter()
        .take(MAX_FINGERBANK_CACHE_ENTRIES)
        .map(|(key, _)| key)
        .collect::<HashSet<String>>();

    cache.retain(|key, _| keep.contains(key));
}

fn parse_fetched_at(result: &FingerbankResult) -> Option<DateTime<Utc>> {
    parse_timestamp(&result.fetched_at)
}

/// Drops the least recently inserted or used OUI vendors first. Entries from
/// an older file without a timestamp count as oldest.
fn prune_oui_vendor_cache(cache: &mut HashMap<String, String>, seen: &mut HashMap<String, String>) {
    seen.retain(|key, _| cache.contains_key(key));

    if cache.len() <= MAX_OUI_VENDOR_CACHE_ENTRIES {
        return;
    }

    let overflow = cache.len().saturating_sub(MAX_OUI_VENDOR_CACHE_ENTRIES);
    let mut ranked_keys = cache
        .keys()
        .map(|key| {
            let rank = seen
                .get(key)
                .and_then(|value| parse_timestamp(value))
                .map(|timestamp| timestamp.timestamp())
                .unwrap_or(i64::MIN);
            (key.clone(), rank)
        })
        .collect::<Vec<(String, i64)>>();
    ranked_keys.sort_by(|(key_a, rank_a), (key_b, rank_b)| {
        rank_a.cmp(rank_b).then_with(|| key_a.cmp(key_b))
    });

    for (key, _) in ranked_keys.into_iter().take(overflow) {
        cache.remove(&key);
        seen.remove(&key);
    }
}

fn prune_oui_vendor_misses(misses: &mut HashMap<String, String>) {
    let cutoff = Utc::now() - ChronoDuration::days(OUI_VENDOR_MISS_TTL_DAYS);
    misses.retain(|_, fetched_at| {
        parse_timestamp(fetched_at).is_some_and(|timestamp| timestamp >= cutoff)
    });

    if misses.len() <= MAX_OUI_VENDOR_MISS_ENTRIES {
        return;
    }

    let overflow = misses.len().saturating_sub(MAX_OUI_VENDOR_MISS_ENTRIES);
    let mut ranked_keys = misses
        .iter()
        .map(|(key, fetched_at)| {
            let rank = parse_timestamp(fetched_at)
                .map(|timestamp| timestamp.timestamp())
                .unwrap_or(0);
            (key.clone(), rank)
        })
        .collect::<Vec<(String, i64)>>();
    ranked_keys.sort_by(|(key_a, rank_a), (key_b, rank_b)| {
        rank_a.cmp(rank_b).then_with(|| key_a.cmp(key_b))
    });

    for (key, _) in ranked_keys.into_iter().take(overflow) {
        misses.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DeviceFingerprint, DiscoveryMode, PortInfo, PortProfile, ScanOptions};
    use crate::models::{DiscoveryEvidence, DiscoveryMethod};

    fn fingerbank_result_at(timestamp: DateTime<Utc>) -> FingerbankResult {
        FingerbankResult {
            vendor: None,
            model: None,
            device_type: None,
            os_guess: None,
            confidence: None,
            fetched_at: timestamp.to_rfc3339(),
        }
    }

    fn scan_result(interface_name: &str) -> ScanResult {
        serde_json::from_str(&format!(
            r#"{{"started_at":"2026-09-27T13:00:00Z","completed_at":null,"cancelled":false,"hosts":[],"options":{{"interface_name":"{}","subnet":null,"port_profile":"quick","discovery_mode":"tcp","timeout_ms":null,"max_hosts":null}}}}"#,
            interface_name
        ))
        .expect("fixture scan result")
    }

    fn save_scan(storage: &Storage, result: ScanResult) -> Result<()> {
        storage.store_scan_result(result);
        storage.save()
    }

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "lantenna-test-{}-{}-{}.json",
            name,
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ))
    }

    #[test]
    fn save_writes_compact_json_and_round_trips() {
        let path = temp_path("roundtrip");
        let storage = Storage {
            file_path: Some(path.clone()),
            data: Mutex::new(StoredData::default()),
        };

        save_scan(&storage, scan_result("en0")).expect("saves scan");

        let text = fs::read_to_string(&path).expect("reads saved file");
        assert!(!text.contains('\n'), "saved data is compact JSON");
        assert!(!staging_path(&path).exists());

        let loaded = Storage {
            file_path: Some(path.clone()),
            data: Mutex::new(load_stored_data(&path)),
        };
        let scan = loaded
            .get_latest_scan()
            .expect("reads storage")
            .expect("has latest scan");
        assert_eq!(scan.options.interface_name, "en0");

        let _ = fs::remove_file(path);
    }

    #[test]
    fn saving_does_not_replace_another_writers_staged_file() {
        let path = temp_path("concurrent");
        let other = path.with_extension("json.tmp");
        fs::write(&other, b"other writer").unwrap();
        let storage = Storage {
            file_path: Some(path.clone()),
            ..Storage::in_memory()
        };
        storage.save().unwrap();
        let staged = fs::read(&other);
        let _ = fs::remove_file(&other);
        let _ = fs::remove_file(path);
        assert_eq!(staged.unwrap(), b"other writer");
    }

    #[test]
    fn a_failed_save_keeps_the_previous_file_and_cleans_the_temp_file() {
        let path = temp_path("atomic");
        let storage = Storage {
            file_path: Some(path.clone()),
            data: Mutex::new(StoredData::default()),
        };
        save_scan(&storage, scan_result("en0")).expect("initial save");

        // A directory where the temp file belongs makes creating it fail.
        let temp = staging_path(&path);
        fs::create_dir(&temp).expect("blocks the temp file");
        let error = save_scan(&storage, scan_result("eth0"));
        assert!(error.is_err());

        let loaded = load_stored_data(&path);
        assert_eq!(
            loaded
                .latest_scan
                .expect("old scan survives")
                .options
                .interface_name,
            "en0"
        );

        let _ = fs::remove_dir(&temp);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn caching_entries_leaves_the_file_untouched_until_the_next_save() {
        let path = temp_path("cache-memory");
        let storage = Storage {
            file_path: Some(path.clone()),
            data: Mutex::new(StoredData::default()),
        };
        save_scan(&storage, scan_result("en0")).expect("initial save");
        let before = fs::read_to_string(&path).expect("reads saved file");
        let now = Utc::now();

        storage
            .record_vendor_lookups(
                vec![("AA:BB:CC".to_string(), "Acme".to_string())],
                Vec::new(),
            )
            .expect("caches vendors");
        storage
            .cache_fingerbank_results(vec![(
                "AA:BB:CC:DD:EE:01".to_string(),
                fingerbank_result_at(now),
            )])
            .expect("caches Fingerbank");
        assert_eq!(fs::read_to_string(&path).expect("reads saved file"), before);
        assert_eq!(
            storage
                .get_cached_vendor("AA:BB:CC")
                .expect("reads vendor cache")
                .as_deref(),
            Some("Acme")
        );
        assert!(storage
            .get_cached_fingerbank("AA:BB:CC:DD:EE:01")
            .expect("reads Fingerbank cache")
            .is_some());

        storage.save().expect("writes the next snapshot");
        let loaded = load_stored_data(&path);
        assert_eq!(
            loaded.oui_vendor_cache.get("AA:BB:CC").map(String::as_str),
            Some("Acme")
        );
        assert!(loaded.fingerbank_cache.contains_key("AA:BB:CC:DD:EE:01"));

        let _ = fs::remove_file(path);
    }

    #[test]
    fn one_save_contains_scan_vendors_and_fingerbank_answers() {
        let path = temp_path("batched");
        let storage = Storage {
            file_path: Some(path.clone()),
            data: Mutex::new(StoredData::default()),
        };
        let now = Utc::now();

        storage
            .record_vendor_lookups(
                vec![("AA:BB:CC".to_string(), "Acme".to_string())],
                Vec::new(),
            )
            .expect("caches vendors");
        storage
            .cache_fingerbank_results(vec![(
                "AA:BB:CC:DD:EE:02".to_string(),
                fingerbank_result_at(now),
            )])
            .expect("caches Fingerbank");
        assert!(!path.exists(), "cache updates do not create the file yet");
        save_scan(&storage, scan_result("en0")).expect("saves scan");

        let loaded = load_stored_data(&path);
        assert_eq!(
            loaded
                .latest_scan
                .expect("has latest scan")
                .options
                .interface_name,
            "en0"
        );
        assert_eq!(
            loaded.oui_vendor_cache.get("AA:BB:CC").map(String::as_str),
            Some("Acme")
        );
        assert!(loaded.fingerbank_cache.contains_key("AA:BB:CC:DD:EE:02"));

        let _ = fs::remove_file(path);
    }

    #[test]
    fn storing_a_scan_is_visible_before_the_file_is_written() {
        let path = temp_path("store-first");
        let storage = Storage {
            file_path: Some(path.clone()),
            data: Mutex::new(StoredData::default()),
        };
        save_scan(&storage, scan_result("en0")).expect("initial save");

        storage.store_scan_result(scan_result("eth0"));
        let latest = storage
            .get_latest_scan()
            .expect("reads storage")
            .expect("has scan");
        assert_eq!(latest.options.interface_name, "eth0");
        let on_disk = load_stored_data(&path);
        assert_eq!(
            on_disk
                .latest_scan
                .expect("previous scan still on disk")
                .options
                .interface_name,
            "en0"
        );

        storage.save().expect("writes the stored scan");
        let loaded = load_stored_data(&path);
        assert_eq!(
            loaded
                .latest_scan
                .expect("writes latest scan")
                .options
                .interface_name,
            "eth0"
        );

        let _ = fs::remove_file(path);
    }

    #[test]
    fn fingerbank_prune_removes_old_entries() {
        let now = Utc::now();
        let stale = now - ChronoDuration::days(FINGERBANK_CACHE_TTL_DAYS + 2);

        let mut cache = HashMap::new();
        cache.insert("old".to_string(), fingerbank_result_at(stale));
        cache.insert("fresh".to_string(), fingerbank_result_at(now));

        prune_fingerbank_cache(&mut cache);

        assert!(!cache.contains_key("old"));
        assert!(cache.contains_key("fresh"));
    }

    #[test]
    fn fingerbank_no_match_entries_expire_sooner() {
        let now = Utc::now();
        let week_old = now - ChronoDuration::days(FINGERBANK_NO_MATCH_TTL_DAYS + 1);
        let mut matched = fingerbank_result_at(week_old);
        matched.vendor = Some("Acme".to_string());

        let mut cache = HashMap::new();
        cache.insert("matched".to_string(), matched);
        cache.insert(
            "no-match".to_string(),
            FingerbankResult::no_match(week_old.to_rfc3339()),
        );

        prune_fingerbank_cache(&mut cache);

        assert!(cache.contains_key("matched"));
        assert!(!cache.contains_key("no-match"));
    }

    fn host(ip: &str, ports: &[u16], all_ports_checked: bool) -> Host {
        Host {
            ip: ip.to_string(),
            name: None,
            reachable: true,
            open_ports: ports
                .iter()
                .map(|port| PortInfo {
                    port: *port,
                    state: "open".to_string(),
                    service: None,
                    banner: None,
                })
                .collect(),
            last_seen: Utc::now().to_rfc3339(),
            fingerprint: None,
            all_ports_checked,
            discovered_via: None,
            name_source: None,
            dns_name: None,
        }
    }

    fn scan(subnet: &str, cancelled: bool, hosts: Vec<Host>) -> ScanResult {
        ScanResult {
            started_at: Utc::now().to_rfc3339(),
            completed_at: Some(Utc::now().to_rfc3339()),
            cancelled,
            target_ips: vec![],
            hosts,
            options: ScanOptions {
                interface_name: "en0".to_string(),
                subnet: Some(subnet.to_string()),
                port_profile: PortProfile::Standard,
                discovery_mode: DiscoveryMode::Hybrid,
                online_lookups: false,
                custom_addresses: None,
                custom_ports: None,
                timeout_ms: None,
                max_hosts: None,
            },
        }
    }

    /// Address and open ports of every host in the stored scan.
    fn stored_hosts(storage: &Storage) -> Vec<(String, Vec<u16>)> {
        let latest = storage.get_latest_scan().unwrap().expect("a stored scan");
        latest
            .hosts
            .into_iter()
            .map(|host| (host.ip, host.open_ports.iter().map(|p| p.port).collect()))
            .collect()
    }

    fn expected(hosts: &[(&str, &[u16])]) -> Vec<(String, Vec<u16>)> {
        hosts
            .iter()
            .map(|(ip, ports)| (ip.to_string(), ports.to_vec()))
            .collect()
    }

    #[test]
    fn a_stopped_scan_keeps_the_hosts_it_did_not_get_to() {
        let storage = Storage::in_memory();
        let known = ["10.0.0.9", "10.0.0.20", "10.0.0.100"];
        storage.store_scan_result(scan(
            "10.0.0.0/24",
            false,
            known.map(|ip| host(ip, &[80], true)).to_vec(),
        ));

        storage.store_scan_result(scan(
            "10.0.0.0/24",
            true,
            vec![host("10.0.0.10", &[22], true)],
        ));

        assert_eq!(
            stored_hosts(&storage),
            expected(&[
                ("10.0.0.9", &[80]),
                ("10.0.0.10", &[22]),
                ("10.0.0.20", &[80]),
                ("10.0.0.100", &[80]),
            ])
        );
        assert!(storage.get_latest_scan().unwrap().unwrap().cancelled);
    }

    #[test]
    fn a_stopped_scan_keeps_the_ports_it_did_not_check() {
        let storage = Storage::in_memory();
        storage.store_scan_result(scan(
            "10.0.0.0/24",
            false,
            vec![
                host("10.0.0.9", &[22, 5000], true),
                host("10.0.0.10", &[22, 5000], true),
            ],
        ));

        storage.store_scan_result(scan(
            "10.0.0.0/24",
            true,
            vec![
                host("10.0.0.9", &[22, 80], false),
                host("10.0.0.10", &[22, 80], true),
            ],
        ));

        assert_eq!(
            stored_hosts(&storage),
            expected(&[("10.0.0.9", &[22, 80, 5000]), ("10.0.0.10", &[22, 80])])
        );
    }

    #[test]
    fn a_stopped_scan_keeps_what_is_known_about_a_device() {
        let device = |ip: &str, name: Option<&str>, mac: Option<&str>, kind: &str| Host {
            name: name.map(str::to_string),
            fingerprint: Some(DeviceFingerprint {
                mac_address: mac.map(str::to_string),
                device_type: Some(kind.to_string()),
                ..DeviceFingerprint::default()
            }),
            ..host(ip, &[80], false)
        };
        let storage = Storage::in_memory();
        storage.store_scan_result(scan(
            "10.0.0.0/24",
            false,
            vec![
                device("10.0.0.9", Some("nas"), Some("aa:aa:00:00:00:01"), "NAS"),
                device("10.0.0.10", Some("tv"), None, "Media device"),
            ],
        ));

        storage.store_scan_result(scan(
            "10.0.0.0/24",
            true,
            vec![
                device(
                    "10.0.0.9",
                    None,
                    Some("aa:aa:00:00:00:01"),
                    "Web service host",
                ),
                device(
                    "10.0.0.10",
                    None,
                    Some("ba:bb:00:00:00:02"),
                    "Web service host",
                ),
            ],
        ));

        let hosts = storage.get_latest_scan().unwrap().unwrap().hosts;
        assert_eq!(hosts[0].name.as_deref(), Some("nas"));
        let kind = |host: &Host| host.fingerprint.as_ref()?.device_type.clone();
        assert_eq!(kind(&hosts[0]).as_deref(), Some("NAS"));
        assert_eq!(hosts[1].name.as_deref(), Some("tv"));
        assert_eq!(mac_address(&hosts[1]), Some("ba:bb:00:00:00:02"));
    }

    #[test]
    fn a_new_device_does_not_inherit_the_ports_of_an_address() {
        let at = |mac: &str, port: u16| {
            let mut host = host("10.0.0.9", &[port], false);
            host.fingerprint = Some(DeviceFingerprint {
                mac_address: Some(mac.to_string()),
                ..DeviceFingerprint::default()
            });
            host
        };
        let storage = Storage::in_memory();
        storage.store_scan_result(scan(
            "10.0.0.0/24",
            false,
            vec![at("aa:aa:00:00:00:01", 5000)],
        ));

        storage.store_scan_result(scan("10.0.0.0/24", true, vec![at("ba:bb:00:00:00:02", 22)]));

        assert_eq!(stored_hosts(&storage), expected(&[("10.0.0.9", &[22])]));
    }

    #[test]
    fn a_deep_scan_is_kept_in_the_stored_scan() {
        let storage = Storage::in_memory();
        let deep = host("10.0.0.9", &[22, 80, 8443], true);
        storage.store_host(&deep);
        assert!(storage.get_latest_scan().unwrap().is_none());

        let hosts = ["10.0.0.9", "10.0.0.20"].map(|ip| host(ip, &[80], true));
        storage.store_scan_result(scan("10.0.0.0/24", false, hosts.to_vec()));
        storage.store_host(&deep);
        storage.store_host(&host("10.0.0.10", &[443], true));

        assert_eq!(
            stored_hosts(&storage),
            expected(&[
                ("10.0.0.9", &[22, 80, 8443]),
                ("10.0.0.10", &[443]),
                ("10.0.0.20", &[80]),
            ])
        );
    }

    #[test]
    fn partial_host_keeps_name_source_and_dns_as_a_unit() {
        let mut old = host("10.0.0.1", &[80], true);
        old.name = Some("Kitchen".into());
        old.name_source = Some("mDNS".into());
        old.dns_name = Some("kitchen.local".into());
        let previous = scan("10.0.0.0/24", false, vec![old]);
        let mut stopped = scan("10.0.0.0/24", true, vec![host("10.0.0.1", &[22], false)]);
        add_stopped_scan(&previous, &mut stopped);
        let actual = &stopped.hosts[0];
        assert_eq!(actual.name.as_deref(), Some("Kitchen"));
        assert_eq!(actual.name_source.as_deref(), Some("mDNS"));
        assert_eq!(actual.dns_name.as_deref(), Some("kitchen.local"));
    }

    #[test]
    fn fully_checked_host_drops_closed_ports_even_on_stop() {
        let previous = scan("10.0.0.0/24", false, vec![host("10.0.0.1", &[80], true)]);
        let mut stopped = scan("10.0.0.0/24", true, vec![host("10.0.0.1", &[], true)]);
        add_stopped_scan(&previous, &mut stopped);
        assert!(stopped.hosts[0].open_ports.is_empty());
    }

    #[test]
    fn repeated_partial_ports_do_not_erase_new_evidence() {
        let mut fresh = host("10.0.0.1", &[80], false);
        fresh.open_ports[0].banner = Some("new".into());
        fresh.discovered_via = Some(DiscoveryEvidence::tcp(80));
        let previous = scan("10.0.0.0/24", false, vec![host("10.0.0.1", &[80], true)]);
        let mut stopped = scan("10.0.0.0/24", true, vec![fresh]);
        add_stopped_scan(&previous, &mut stopped);
        let actual = &stopped.hosts[0];
        assert_eq!(actual.open_ports.len(), 1);
        assert_eq!(actual.open_ports[0].banner.as_deref(), Some("new"));
        assert_eq!(actual.discovered_via.as_ref().unwrap().port, Some(80));
    }

    #[test]
    fn stopped_scan_keeps_untouched_hosts_only_on_the_same_interface() {
        let storage = Storage::in_memory();
        storage.store_scan_result(scan(
            "10.0.0.0/24",
            false,
            vec![host("10.0.0.1", &[22], true)],
        ));
        let mut stopped = scan("10.0.0.0/24", true, vec![]);
        stopped.options.interface_name = "en9".into();
        assert!(storage.store_scan_result(stopped).hosts.is_empty());
        assert!(stored_hosts(&storage).is_empty());
    }

    #[test]
    fn successful_deep_scan_survives_a_restart_after_one_save() {
        let path = temp_path("deep-roundtrip");
        let storage = Storage {
            file_path: Some(path.clone()),
            ..Storage::in_memory()
        };
        storage.store_scan_result(scan(
            "10.0.0.0/24",
            false,
            vec![host("10.0.0.1", &[80], true)],
        ));
        storage.store_host(&host("10.0.0.1", &[22], true));
        assert!(!path.exists());
        storage.save().unwrap();
        let saved = load_stored_data(&path).latest_scan.unwrap();
        assert_eq!(saved.hosts[0].open_ports[0].port, 22);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn stopped_range_omits_unrelated_rows_from_event_and_tracks_moved_devices() {
        let storage = Storage::in_memory();
        let mut device = host("10.0.0.2", &[80], true);
        device.fingerprint = Some(DeviceFingerprint {
            mac_address: Some("aa:bb:cc:11:22:33".into()),
            ..Default::default()
        });
        let untouched = host("10.0.0.9", &[22], true);
        storage.store_scan_result(scan("10.0.0.0/24", false, vec![device.clone(), untouched]));
        device.ip = "10.0.0.5".into();
        let mut range = scan("10.0.0.0/24", true, vec![device]);
        range.options.custom_addresses = Some("10.0.0.5".into());
        range.target_ips = vec!["10.0.0.5".into()];
        let event = storage.store_scan_result(range.clone());
        assert_eq!(event.hosts.len(), 1);
        assert_eq!(event.hosts[0].ip, "10.0.0.5");
        assert_eq!(
            stored_hosts(&storage),
            expected(&[("10.0.0.5", &[80]), ("10.0.0.9", &[22])])
        );
        range.hosts.clear();
        assert_eq!(storage.store_scan_result(range.clone()).hosts.len(), 1);
        range.cancelled = false;
        assert!(storage.store_scan_result(range.clone()).hosts.is_empty());
        assert_eq!(stored_hosts(&storage), expected(&[("10.0.0.9", &[22])]));
        range.options.interface_name = "en7".into();
        storage.store_scan_result(range);
        assert!(stored_hosts(&storage).is_empty());
    }

    #[test]
    fn other_scans_replace_the_one_before() {
        let storage = Storage::in_memory();
        let only = |ip| vec![host(ip, &[80], true)];
        storage.store_scan_result(scan("10.0.0.0/24", false, only("10.0.0.9")));

        storage.store_scan_result(scan("10.0.0.0/24", false, only("10.0.0.10")));
        assert_eq!(stored_hosts(&storage), expected(&[("10.0.0.10", &[80])]));

        storage.store_scan_result(scan("10.0.1.0/24", true, only("10.0.1.7")));
        assert_eq!(stored_hosts(&storage), expected(&[("10.0.1.7", &[80])]));
    }

    #[test]
    fn stored_data_from_older_versions_still_loads() {
        let legacy = r#"{"latest_scan":null,"fingerprint_cache":{"mac:AA":{}},"oui_vendor_cache":{"AA:BB:CC":"Acme"}}"#;

        let data: StoredData = serde_json::from_str(legacy).expect("legacy file parses");

        assert!(data.fingerbank_cache.is_empty());
        assert_eq!(
            data.oui_vendor_cache.get("AA:BB:CC").map(String::as_str),
            Some("Acme")
        );
        assert!(data.oui_vendor_cache_seen.is_empty());
        assert!(data.oui_vendor_misses.is_empty());
    }

    #[test]
    fn older_versions_can_still_read_saved_vendor_cache() {
        #[derive(Deserialize)]
        struct LegacyStored {
            oui_vendor_cache: HashMap<String, String>,
        }

        let mut data = StoredData::default();
        data.oui_vendor_cache
            .insert("AA:BB:CC".to_string(), "Acme".to_string());
        data.oui_vendor_cache_seen
            .insert("AA:BB:CC".to_string(), Utc::now().to_rfc3339());
        data.oui_vendor_misses
            .insert("11:22:33".to_string(), Utc::now().to_rfc3339());

        let json = serde_json::to_string(&data).expect("serializes");
        let legacy: LegacyStored = serde_json::from_str(&json).expect("legacy shape parses");

        assert_eq!(
            legacy.oui_vendor_cache.get("AA:BB:CC").map(String::as_str),
            Some("Acme")
        );
    }

    #[test]
    fn scan_stored_by_version_1_1_0_loads_without_name_source() {
        let legacy = r#"{"latest_scan":{"started_at":"2026-09-27T12:00:00Z","completed_at":null,"cancelled":false,"hosts":[{"ip":"192.168.1.31","name":"printer.local","reachable":true,"open_ports":[],"last_seen":"2026-09-27T12:00:00Z","fingerprint":null}],"options":{"interface_name":"en0","subnet":null,"port_profile":"quick","timeout_ms":null,"max_hosts":null}},"fingerbank_cache":{},"oui_vendor_cache":{}}"#;

        let data: StoredData = serde_json::from_str(legacy).expect("1.1.0 scan loads");
        let scan = data.latest_scan.expect("stored scan");
        assert_eq!(scan.hosts[0].name.as_deref(), Some("printer.local"));
        assert_eq!(scan.hosts[0].name_source, None);
        assert_eq!(scan.hosts[0].dns_name, None);
    }

    #[test]
    fn version_1_1_0_readers_ignore_new_host_name_fields() {
        #[derive(Deserialize)]
        struct Version110Host {
            ip: String,
            name: Option<String>,
            reachable: bool,
            open_ports: Vec<crate::models::PortInfo>,
            last_seen: String,
            fingerprint: Option<crate::models::DeviceFingerprint>,
        }

        let host = crate::models::Host {
            ip: "192.168.1.12".to_string(),
            name: Some("Studio Mac".to_string()),
            name_source: Some("mdns".to_string()),
            dns_name: Some("studio-mac.home.arpa".to_string()),
            reachable: true,
            open_ports: Vec::new(),
            last_seen: "2026-09-27T12:00:00Z".to_string(),
            fingerprint: None,
            discovered_via: None,
            all_ports_checked: true,
        };
        let json = serde_json::to_string(&host).expect("serializes");
        let old: Version110Host =
            serde_json::from_str(&json).expect("1.1.0 reader ignores extra field");
        assert_eq!(old.ip, "192.168.1.12");
        assert_eq!(old.name.as_deref(), Some("Studio Mac"));
        assert!(old.reachable);
        assert!(old.open_ports.is_empty());
        assert_eq!(old.last_seen, "2026-09-27T12:00:00Z");
        assert!(old.fingerprint.is_none());
    }

    #[test]
    fn scan_files_written_before_discovery_evidence_still_load() {
        let legacy = r#"{
            "latest_scan": {
                "started_at": "2026-09-27T13:40:00Z",
                "completed_at": "2026-09-27T13:41:00Z",
                "cancelled": false,
                "hosts": [{
                    "ip": "192.168.1.31",
                    "name": "printer.local",
                    "reachable": true,
                    "open_ports": [],
                    "last_seen": "2026-09-27T13:41:00Z",
                    "fingerprint": null
                }],
                "options": {
                    "interface_name": "en0",
                    "subnet": "192.168.1.0/24",
                    "port_profile": "standard",
                    "discovery_mode": "hybrid",
                    "timeout_ms": 280,
                    "max_hosts": 254
                }
            },
            "fingerbank_cache": {},
            "oui_vendor_cache": {}
        }"#;

        let mut data: StoredData = serde_json::from_str(legacy).expect("1.1 scan file parses");
        let host = &mut data.latest_scan.as_mut().expect("scan").hosts[0];
        assert_eq!(host.discovered_via, None);

        host.discovered_via = Some(DiscoveryEvidence {
            method: DiscoveryMethod::Tcp,
            port: Some(443),
        });
        let json = serde_json::to_value(&data).expect("scan serializes");
        assert_eq!(
            json["latest_scan"]["hosts"][0]["discovered_via"],
            serde_json::json!({ "method": "tcp", "port": 443 })
        );
    }

    #[test]
    fn oui_cache_prune_enforces_max_entries() {
        let mut cache = HashMap::new();
        let mut seen = HashMap::new();
        for index in 0..(MAX_OUI_VENDOR_CACHE_ENTRIES + 10) {
            let oui = format!("{:06X}", index);
            cache.insert(oui.clone(), format!("vendor-{}", index));
            seen.insert(
                oui,
                (Utc::now() - ChronoDuration::seconds(index as i64)).to_rfc3339(),
            );
        }

        prune_oui_vendor_cache(&mut cache, &mut seen);

        assert_eq!(cache.len(), MAX_OUI_VENDOR_CACHE_ENTRIES);
    }

    #[test]
    fn oui_cache_evicts_the_oldest_entry_not_the_first_alphabetically() {
        let now = Utc::now();
        let mut cache = HashMap::new();
        let mut seen = HashMap::new();
        // Fill to the limit, then add one more whose OUI sorts first
        // alphabetically but is newest. The oldest key (ZZ...ZZ) must go.
        for index in 0..MAX_OUI_VENDOR_CACHE_ENTRIES {
            let oui = format!("M{:05}", index);
            cache.insert(oui.clone(), "vendor".to_string());
            seen.insert(
                oui,
                (now - ChronoDuration::minutes(10 + index as i64)).to_rfc3339(),
            );
        }
        let oldest = cache
            .keys()
            .min_by_key(|key| seen.get(*key).cloned())
            .unwrap()
            .clone();
        assert_eq!(oldest, format!("M{:05}", MAX_OUI_VENDOR_CACHE_ENTRIES - 1));
        cache.insert("AAAAAA".to_string(), "newest".to_string());
        seen.insert("AAAAAA".to_string(), now.to_rfc3339());

        prune_oui_vendor_cache(&mut cache, &mut seen);

        assert_eq!(cache.len(), MAX_OUI_VENDOR_CACHE_ENTRIES);
        assert!(cache.contains_key("AAAAAA"));
        assert!(!cache.contains_key(&oldest));
    }

    #[test]
    fn oui_cache_keeps_entries_without_timestamps_when_under_limit() {
        let legacy = r#"{"oui_vendor_cache":{"AA:BB:CC":"Acme"}}"#;
        let mut data: StoredData = serde_json::from_str(legacy).expect("legacy file parses");

        prune_stored_data(&mut data);

        assert_eq!(
            data.oui_vendor_cache.get("AA:BB:CC").map(String::as_str),
            Some("Acme")
        );
    }

    #[test]
    fn vendor_misses_expire_and_found_vendors_replace_them() {
        let storage = Storage::in_memory();
        storage
            .record_vendor_lookups(Vec::new(), vec!["11:22:33".to_string()])
            .expect("records miss");
        assert!(storage
            .is_known_unknown_vendor("11:22:33")
            .expect("looks up miss"));

        storage
            .record_vendor_lookups(
                vec![("11:22:33".to_string(), "Acme".to_string())],
                Vec::new(),
            )
            .expect("records vendor");
        assert!(!storage
            .is_known_unknown_vendor("11:22:33")
            .expect("miss cleared"));
        assert_eq!(
            storage
                .get_cached_vendor("11:22:33")
                .expect("reads vendor")
                .as_deref(),
            Some("Acme")
        );

        let mut misses = HashMap::new();
        misses.insert(
            "AA:BB:CC".to_string(),
            (Utc::now() - ChronoDuration::days(OUI_VENDOR_MISS_TTL_DAYS + 1)).to_rfc3339(),
        );
        misses.insert("AA:BB:CD".to_string(), Utc::now().to_rfc3339());
        prune_oui_vendor_misses(&mut misses);
        assert!(!misses.contains_key("AA:BB:CC"));
        assert!(misses.contains_key("AA:BB:CD"));
    }

    #[test]
    fn vendor_miss_cache_enforces_max_entries() {
        let mut misses = HashMap::new();
        for index in 0..(MAX_OUI_VENDOR_MISS_ENTRIES + 10) {
            misses.insert(
                format!("{:06X}", index),
                (Utc::now() - ChronoDuration::seconds(index as i64)).to_rfc3339(),
            );
        }

        prune_oui_vendor_misses(&mut misses);

        assert_eq!(misses.len(), MAX_OUI_VENDOR_MISS_ENTRIES);
    }
}
