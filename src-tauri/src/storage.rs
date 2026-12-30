use crate::models::{FingerbankResult, Host, ScanResult};
use crate::scanner::merge_open_ports;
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

    fn save(&self) -> Result<()> {
        let Some(file_path) = &self.file_path else {
            return Ok(());
        };

        let mut data = self.lock_data();
        prune_stored_data(&mut data);
        let json = serde_json::to_string_pretty(&*data).context("Failed to serialize scan data")?;

        let temp_path = file_path.with_extension("json.tmp");
        fs::write(&temp_path, json).context("Failed to write temp scan file")?;
        fs::rename(&temp_path, file_path).context("Failed to rename temp scan file")?;

        Ok(())
    }

    pub fn get_latest_scan(&self) -> Result<Option<ScanResult>> {
        let data = self.lock_data();
        Ok(data.latest_scan.clone())
    }

    /// Remembers a scan and returns what is remembered now. A stopped scan only
    /// adds to the scan before it.
    pub fn save_scan_result(&self, result: ScanResult) -> ScanResult {
        let mut data = self.lock_data();
        let latest = match data.latest_scan.take() {
            Some(previous) if result.cancelled => add_stopped_scan(previous, result),
            _ => result,
        };
        data.latest_scan = Some(latest.clone());
        drop(data);

        if let Err(error) = self.save() {
            log::error!("Failed to persist scan result: {}", error);
        }
        latest
    }

    /// Puts a host that was scanned alone into the stored scan.
    pub fn save_host(&self, host: &Host) -> Result<()> {
        let mut data = self.lock_data();
        let Some(latest) = &mut data.latest_scan else {
            return Ok(());
        };

        latest.hosts.retain(|known| known.ip != host.ip);
        latest.hosts.push(host.clone());
        sort_by_address(&mut latest.hosts);
        drop(data);
        self.save()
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
        drop(data);

        self.save()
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
        drop(data);
        self.save()
    }
}

/// Completes a stopped scan with what the previous scan of the same network
/// found: the hosts it didn't get to, and the ports it didn't check.
fn add_stopped_scan(previous: ScanResult, mut stopped: ScanResult) -> ScanResult {
    if previous.options.interface_name != stopped.options.interface_name
        || previous.options.subnet != stopped.options.subnet
    {
        return stopped;
    }

    let mut known: HashMap<String, Host> = previous
        .hosts
        .into_iter()
        .map(|host| (host.ip.clone(), host))
        .collect();

    for host in &mut stopped.hosts {
        let Some(before) = known.remove(&host.ip) else {
            continue;
        };
        if host.all_ports_checked || is_other_device(&before, host) {
            continue;
        }

        // Fewer ports say less about a device, but its MAC address can be new.
        let found_mac_address = mac_address(&before).is_none() && mac_address(host).is_some();
        if before.fingerprint.is_some() && !found_mac_address {
            host.fingerprint = before.fingerprint;
        }
        host.name = host.name.take().or(before.name);
        merge_open_ports(&mut host.open_ports, before.open_ports);
    }

    stopped.hosts.extend(known.into_values());
    sort_by_address(&mut stopped.hosts);
    stopped
}

fn sort_by_address(hosts: &mut [Host]) {
    hosts.sort_by_key(|host| host.ip.parse::<Ipv4Addr>().ok());
}

fn mac_address(host: &Host) -> Option<&str> {
    host.fingerprint.as_ref()?.mac_address.as_deref()
}

/// Whether the address moved from one device to another between two scans.
fn is_other_device(before: &Host, now: &Host) -> bool {
    matches!((mac_address(before), mac_address(now)), (Some(before), Some(now)) if before != now)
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
    use crate::models::{DeviceFingerprint, DiscoveryMode, PortInfo, PortProfile, ScanOptions};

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
        }
    }

    fn scan(subnet: &str, cancelled: bool, hosts: Vec<Host>) -> ScanResult {
        ScanResult {
            started_at: Utc::now().to_rfc3339(),
            completed_at: Some(Utc::now().to_rfc3339()),
            cancelled,
            hosts,
            options: ScanOptions {
                interface_name: "en0".to_string(),
                subnet: Some(subnet.to_string()),
                port_profile: PortProfile::Standard,
                discovery_mode: DiscoveryMode::Hybrid,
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
        storage.save_scan_result(scan(
            "10.0.0.0/24",
            false,
            known.map(|ip| host(ip, &[80], true)).to_vec(),
        ));

        storage.save_scan_result(scan(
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
        storage.save_scan_result(scan(
            "10.0.0.0/24",
            false,
            vec![
                host("10.0.0.9", &[22, 5000], true),
                host("10.0.0.10", &[22, 5000], true),
            ],
        ));

        storage.save_scan_result(scan(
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
        storage.save_scan_result(scan(
            "10.0.0.0/24",
            false,
            vec![
                device("10.0.0.9", Some("nas"), Some("aa:aa"), "NAS"),
                device("10.0.0.10", Some("tv"), None, "Media device"),
            ],
        ));

        storage.save_scan_result(scan(
            "10.0.0.0/24",
            true,
            vec![
                device("10.0.0.9", None, Some("aa:aa"), "Web service host"),
                device("10.0.0.10", None, Some("bb:bb"), "Web service host"),
            ],
        ));

        let hosts = storage.get_latest_scan().unwrap().unwrap().hosts;
        assert_eq!(hosts[0].name.as_deref(), Some("nas"));
        let kind = |host: &Host| host.fingerprint.as_ref()?.device_type.clone();
        assert_eq!(kind(&hosts[0]).as_deref(), Some("NAS"));
        assert_eq!(hosts[1].name.as_deref(), Some("tv"));
        assert_eq!(mac_address(&hosts[1]), Some("bb:bb"));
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
        storage.save_scan_result(scan("10.0.0.0/24", false, vec![at("aa:aa", 5000)]));

        storage.save_scan_result(scan("10.0.0.0/24", true, vec![at("bb:bb", 22)]));

        assert_eq!(stored_hosts(&storage), expected(&[("10.0.0.9", &[22])]));
    }

    #[test]
    fn a_deep_scan_is_kept_in_the_stored_scan() {
        let storage = Storage::in_memory();
        let deep = host("10.0.0.9", &[22, 80, 8443], true);
        storage.save_host(&deep).unwrap();
        assert!(storage.get_latest_scan().unwrap().is_none());

        let hosts = ["10.0.0.9", "10.0.0.20"].map(|ip| host(ip, &[80], true));
        storage.save_scan_result(scan("10.0.0.0/24", false, hosts.to_vec()));
        storage.save_host(&deep).unwrap();
        storage.save_host(&host("10.0.0.10", &[443], true)).unwrap();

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
    fn other_scans_replace_the_one_before() {
        let storage = Storage::in_memory();
        let only = |ip| vec![host(ip, &[80], true)];
        storage.save_scan_result(scan("10.0.0.0/24", false, only("10.0.0.9")));

        storage.save_scan_result(scan("10.0.0.0/24", false, only("10.0.0.10")));
        assert_eq!(stored_hosts(&storage), expected(&[("10.0.0.10", &[80])]));

        storage.save_scan_result(scan("10.0.1.0/24", true, only("10.0.1.7")));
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
