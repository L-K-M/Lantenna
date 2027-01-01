export type PortProfile = 'quick' | 'standard' | 'deep';
export type DiscoveryMode = 'tcp' | 'hybrid';
export type ScanApproach = 'fast' | 'balanced' | 'thorough';
export type ScanPhase = 'discovery' | 'ping' | 'ports' | 'fingerprint';
export type HostViewMode = 'list' | 'icons' | 'map';

export interface NetworkInterface {
  name: string;
  ip: string;
  cidr: number;
  subnet: string;
  host_count: number;
  is_default_route: boolean;
}

export interface PortInfo {
  port: number;
  state: 'open';
  service: string | null;
  banner: string | null;
}

export type DiscoveryMethod = 'tcp' | 'arp' | 'ping';

/** The evidence that put a host into a scan result. TCP evidence includes
 * the port that answered, open or closed, when the scanner recorded one. */
export interface DiscoveryEvidence {
  method: DiscoveryMethod;
  port?: number;
}

export interface DeviceFingerprint {
  mac_address: string | null;
  oui: string | null;
  vendor: string | null;
  manufacturer: string | null;
  model_guess: string | null;
  device_type: string | null;
  os_guess: string | null;
  confidence: number;
  sources: string[];
  notes: string[];
  discovered_services: string[];
  last_updated: string;
}

export interface Host {
  ip: string;
  name: string | null;
  /** Where the detected name came from: mDNS, UPnP, NetBIOS, an HTTP
   * title or reverse DNS. Absent in data saved by older versions. */
  name_source?: string | null;
  /** The reverse DNS name when an announced name won. Absent in data
   * saved by older versions. */
  dns_name?: string | null;
  reachable: boolean;
  open_ports: PortInfo[];
  last_seen: string;
  fingerprint: DeviceFingerprint | null;
  /** Missing in scan files written before this evidence was recorded. */
  discovered_via?: DiscoveryEvidence;
}

export interface ScanOptions {
  interface_name: string;
  subnet: string | null;
  port_profile: PortProfile;
  discovery_mode: DiscoveryMode;
  online_lookups?: boolean;
  timeout_ms: number | null;
  max_hosts: number | null;
  /** Raw Custom Scan dialog text; null or absent uses the defaults. */
  custom_addresses?: string | null;
  custom_ports?: string | null;
}

export interface CustomScanInput {
  addresses?: string | null;
  ports?: string | null;
}

export interface CustomScanSummary {
  addresses: number | null;
  ports: number | null;
  /** Inclusive IPv4 ranges of the parsed addresses; null means the whole network. */
  ranges: [string, string][] | null;
}

export interface CustomScanState {
  addresses: string;
  ports: string;
  summary: CustomScanSummary;
}

export interface ScanProgress {
  phase: ScanPhase;
  scanned: number;
  total: number;
  found: number;
  running: boolean;
  current_ip: string | null;
}

export interface ScanResult {
  started_at: string;
  completed_at: string | null;
  cancelled: boolean;
  hosts: Host[];
  options: ScanOptions;
  /** Every address the scan looked at. Absent in older stored results. */
  target_ips?: string[];
}

export interface ScanErrorPayload {
  message: string;
}

export interface SystemColors {
  accent_color: string | null;
  accent_text_color: string | null;
  highlight_color: string | null;
  highlight_text_color: string | null;
}
