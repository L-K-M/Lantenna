use crate::models::{FingerbankResult, ScanResult};
use anyhow::{Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

const FINGERBANK_CACHE_TTL_DAYS: i64 = 90;
/// "No match" answers expire sooner so newly catalogued devices get picked up.
const FINGERBANK_NO_MATCH_TTL_DAYS: i64 = 7;
const MAX_FINGERBANK_CACHE_ENTRIES: usize = 5000;
const MAX_OUI_VENDOR_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
struct StoredData {
    latest_scan: Option<ScanResult>,
    // Files written by older versions also hold a `fingerprint_cache` of whole
    // fingerprints. Serde ignores it, and the next save drops it: reusing
    // whole fingerprints froze heuristics that should follow the latest scan.
    fingerbank_cache: HashMap<String, FingerbankResult>,
    oui_vendor_cache: HashMap<String, String>,
}

pub struct Storage {
    file_path: Option<PathBuf>,
    data: Mutex<StoredData>,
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

        // One save at a time across instances, so two concurrent writers can
        // never rename an older snapshot over a newer one.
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

        let temp_path = file_path.with_extension("json.tmp");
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

    /// Stores a completed scan in memory without touching the disk.
    pub fn store_scan_result(&self, result: ScanResult) {
        let mut data = self.lock_data();
        data.latest_scan = Some(result);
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
        let data = self.lock_data();
        Ok(data.oui_vendor_cache.get(oui).cloned())
    }

    pub fn cache_vendors(&self, entries: Vec<(String, String)>) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }

        let mut data = self.lock_data();
        for (oui, vendor) in entries {
            data.oui_vendor_cache.insert(oui, vendor);
        }
        prune_oui_vendor_cache(&mut data.oui_vendor_cache);
        Ok(())
    }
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

fn prune_stored_data(data: &mut StoredData) {
    prune_fingerbank_cache(&mut data.fingerbank_cache);
    prune_oui_vendor_cache(&mut data.oui_vendor_cache);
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
    DateTime::parse_from_rfc3339(&result.fetched_at)
        .ok()
        .map(|timestamp| timestamp.with_timezone(&Utc))
}

fn prune_oui_vendor_cache(cache: &mut HashMap<String, String>) {
    if cache.len() <= MAX_OUI_VENDOR_CACHE_ENTRIES {
        return;
    }

    let overflow = cache.len().saturating_sub(MAX_OUI_VENDOR_CACHE_ENTRIES);
    let mut keys = cache.keys().cloned().collect::<Vec<String>>();
    keys.sort();

    for key in keys.into_iter().take(overflow) {
        cache.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!path.with_extension("json.tmp").exists());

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
    fn a_failed_save_keeps_the_previous_file_and_cleans_the_temp_file() {
        let path = temp_path("atomic");
        let storage = Storage {
            file_path: Some(path.clone()),
            data: Mutex::new(StoredData::default()),
        };
        save_scan(&storage, scan_result("en0")).expect("initial save");

        // A directory where the temp file belongs makes creating it fail.
        let temp = path.with_extension("json.tmp");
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
            .cache_vendors(vec![("AA:BB:CC".to_string(), "Acme".to_string())])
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
            .cache_vendors(vec![("AA:BB:CC".to_string(), "Acme".to_string())])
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

    #[test]
    fn stored_data_from_older_versions_still_loads() {
        let legacy = r#"{"latest_scan":null,"fingerprint_cache":{"mac:AA":{}},"oui_vendor_cache":{"AA:BB:CC":"Acme"}}"#;

        let data: StoredData = serde_json::from_str(legacy).expect("legacy file parses");

        assert!(data.fingerbank_cache.is_empty());
        assert_eq!(
            data.oui_vendor_cache.get("AA:BB:CC").map(String::as_str),
            Some("Acme")
        );
    }

    #[test]
    fn oui_cache_prune_enforces_max_entries() {
        let mut cache = HashMap::new();
        for index in 0..(MAX_OUI_VENDOR_CACHE_ENTRIES + 10) {
            cache.insert(format!("{:06X}", index), format!("vendor-{}", index));
        }

        prune_oui_vendor_cache(&mut cache);

        assert_eq!(cache.len(), MAX_OUI_VENDOR_CACHE_ENTRIES);
    }
}
