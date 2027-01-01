use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    pub ip: String,
    pub cidr: u8,
    pub subnet: String,
    pub host_count: u32,
    /// Whether this interface carries the IPv4 default route.
    #[serde(default)]
    pub is_default_route: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortInfo {
    pub port: u16,
    pub state: String,
    pub service: Option<String>,
    pub banner: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DiscoveryMethod {
    Tcp,
    Arp,
    Ping,
}

/// The evidence that put a host into the scan result. `port` is the TCP port
/// that answered, open or closed, when the evidence is TCP.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryEvidence {
    pub method: DiscoveryMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl DiscoveryEvidence {
    pub fn tcp(port: u16) -> Self {
        Self {
            method: DiscoveryMethod::Tcp,
            port: Some(port),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Host {
    pub ip: String,
    pub name: Option<String>,
    /// Which source supplied `name`: "mdns", "upnp", "netbios",
    /// "http-title" or "reverse-dns". Missing in data from older versions.
    #[serde(default)]
    pub name_source: Option<String>,
    /// Reverse DNS name when an announced name won. Missing in older files.
    #[serde(default)]
    pub dns_name: Option<String>,
    pub reachable: bool,
    pub open_ports: Vec<PortInfo>,
    pub last_seen: String,
    pub fingerprint: Option<DeviceFingerprint>,
    /// Whether every port of the profile was checked. A scan that is stopped
    /// can find hosts without getting to most of their ports.
    #[serde(skip)]
    pub all_ports_checked: bool,
    /// Why the scan listed the host. Missing in files written before this
    /// evidence was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_via: Option<DiscoveryEvidence>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceFingerprint {
    pub mac_address: Option<String>,
    pub oui: Option<String>,
    pub vendor: Option<String>,
    pub manufacturer: Option<String>,
    pub model_guess: Option<String>,
    pub device_type: Option<String>,
    pub os_guess: Option<String>,
    pub confidence: u8,
    pub sources: Vec<String>,
    pub notes: Vec<String>,
    pub discovered_services: Vec<String>,
    pub last_updated: String,
}

/// What Fingerbank said about a MAC address. Cached per MAC so an online
/// lookup isn't repeated on every scan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FingerbankResult {
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub device_type: Option<String>,
    pub os_guess: Option<String>,
    pub confidence: Option<u8>,
    /// RFC 3339 UTC timestamp (`Utc::now().to_rfc3339()`); cache expiry is
    /// computed from it.
    pub fetched_at: String,
}

impl FingerbankResult {
    /// A remembered "Fingerbank doesn't know this device", so unknown MACs are
    /// not queried again on every scan.
    pub fn no_match(fetched_at: String) -> Self {
        Self {
            vendor: None,
            model: None,
            device_type: None,
            os_guess: None,
            confidence: None,
            fetched_at,
        }
    }

    pub fn is_no_match(&self) -> bool {
        self.vendor.is_none()
            && self.model.is_none()
            && self.device_type.is_none()
            && self.os_guess.is_none()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortProfile {
    Quick,
    Standard,
    Deep,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DiscoveryMode {
    Tcp,
    Hybrid,
}

fn default_discovery_mode() -> DiscoveryMode {
    DiscoveryMode::Hybrid
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    pub interface_name: String,
    pub subnet: Option<String>,
    pub port_profile: PortProfile,
    #[serde(default = "default_discovery_mode")]
    pub discovery_mode: DiscoveryMode,
    /// Whether maclookup.app and Fingerbank may be contacted for this scan.
    #[serde(default)]
    pub online_lookups: bool,
    pub timeout_ms: Option<u64>,
    pub max_hosts: Option<usize>,
    /// Raw text from the Custom Scan dialog. Empty or missing uses the
    /// interface's subnet and the chosen depth.
    #[serde(default)]
    pub custom_addresses: Option<String>,
    /// Extra ports from the Custom Scan dialog, asked in addition to the
    /// chosen depth's port profile. Empty or missing means none.
    #[serde(default)]
    pub custom_ports: Option<String>,
}

impl ScanOptions {
    pub(crate) fn same_network(&self, other: &Self) -> bool {
        self.interface_name == other.interface_name && self.subnet == other.subnet
    }
}

/// Stage of a scan. For a network scan, `scanned`/`total` in [`ScanProgress`]
/// count addresses during `Discovery`, quiet addresses during `Ping`, live
/// hosts during `Ports`, and hosts during `Fingerprint`. A single-host Deep
/// Scan (`scan_host_ports`) reports `Ports` with `scanned`/`total` counting
/// that host's ports instead.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ScanPhase {
    #[default]
    Discovery,
    Ping,
    Ports,
    Fingerprint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    #[serde(default)]
    pub phase: ScanPhase,
    pub scanned: usize,
    pub total: usize,
    pub found: usize,
    pub running: bool,
    pub current_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub started_at: String,
    pub completed_at: Option<String>,
    #[serde(default)]
    pub cancelled: bool,
    pub hosts: Vec<Host>,
    pub options: ScanOptions,
    /// Every address this scan looked at, for treating hosts outside a
    /// custom range as unknown rather than gone. Missing in older files.
    #[serde(default)]
    pub target_ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanErrorPayload {
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemColors {
    pub accent_color: Option<String>,
    pub accent_text_color: Option<String>,
    pub highlight_color: Option<String>,
    pub highlight_text_color: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_options_from_version_1_1_0_default_online_lookups_off() {
        let legacy = r#"{
            "interface_name":"en0",
            "subnet":"192.168.1.0/24",
            "port_profile":"standard",
            "discovery_mode":"hybrid",
            "timeout_ms":450,
            "max_hosts":254
        }"#;
        let options: ScanOptions = serde_json::from_str(legacy).expect("legacy options parse");
        assert!(!options.online_lookups);
        let mut other = options.clone();
        other.custom_addresses = Some("192.168.1.4".into());
        assert!(options.same_network(&other));
        other.interface_name = "en7".into();
        assert!(!options.same_network(&other));
        other.interface_name.clone_from(&options.interface_name);
        other.subnet = Some("10.0.0.0/24".into());
        assert!(!options.same_network(&other));
    }

    #[test]
    fn older_versions_ignore_the_online_lookups_field() {
        #[derive(Deserialize)]
        struct LegacyOptions {
            interface_name: String,
            port_profile: PortProfile,
        }

        let options = ScanOptions {
            interface_name: "en0".to_string(),
            subnet: None,
            port_profile: PortProfile::Quick,
            discovery_mode: DiscoveryMode::Tcp,
            online_lookups: false,
            timeout_ms: None,
            max_hosts: None,
            custom_addresses: None,
            custom_ports: None,
        };
        let json = serde_json::to_string(&options).expect("serializes");
        let legacy: LegacyOptions =
            serde_json::from_str(&json).expect("older versions still parse");
        assert_eq!(legacy.interface_name, "en0");
        assert!(matches!(legacy.port_profile, PortProfile::Quick));
    }
}
