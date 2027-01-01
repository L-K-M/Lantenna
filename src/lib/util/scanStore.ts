import { get, writable } from 'svelte/store';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { TauriService } from '#lib/tauri.ts';
import type {
  CustomScanState,
  CustomScanSummary,
  DiscoveryMode,
  Host,
  NetworkInterface,
  PortProfile,
  ScanApproach,
  ScanErrorPayload,
  ScanProgress,
  ScanResult
} from '#lib/types.ts';
import {
  DEVICE_STORAGE_KEY,
  identityForHost,
  identityIp,
  isIdentityKey,
  isIpv4,
  migrateLegacyRecords,
  normalizeMac,
  reconcileRecords,
  sanitizeHostSnapshot,
  type DeviceRecords,
  type TouchedIpField
} from './deviceIdentity';
import { errorMessage } from './errors';
import { lookUpMakersOnline } from './privacySettings';
import { MAX_SCAN_HOSTS } from './scanLimits';
import { scanEvents } from './scanEvents';
import { keepCustomScanHosts } from './customScanHosts';
import { readJson, readString, writeJson, writeString } from './storage';

export interface ScanStoreState {
  interfaces: NetworkInterface[];
  selectedInterface: string | null;
  scanApproach: ScanApproach;
  hosts: Host[];
  newHostIps: string[];
  customNames: Record<string, string>;
  favoriteIps: string[];
  hiddenIps: string[];
  showHiddenEntries: boolean;
  staleFavoriteIps: string[];
  scanning: boolean;
  stopping: boolean;
  /** Hosts from the previous results not yet confirmed by the running scan. */
  pendingIps: string[];
  loading: boolean;
  error: string | null;
  query: string;
  selectedHostIp: string | null;
  lastScanAt: string | null;
  /** Whether the scan that set lastScanAt was stopped before it finished. */
  lastScanCancelled: boolean;
  /** Port depth of the scan that set lastScanAt (for per-profile history). */
  lastScanProfile?: PortProfile | null;
  /** Custom addresses/ports set in the dialog; absent means defaults. */
  customScan?: CustomScanState | null;
  /** Scope of the rows, independent of the controls for the next scan. */
  lastScanNetwork?: { interfaceName: string; subnet: string | null; addresses: string } | null;
  /** Target key of the last completed scan, for the custom-scan header. */
  lastScanTarget?: string | null;
  /** Addresses that last scan found (not the rows kept from outside its range). */
  lastScanHostIps?: string[] | null;
  /** Extra ports it asked, as typed; '' means only those of its depth. */
  lastScanExtraPorts?: string | null;
}

const FAVORITE_IPS_STORAGE_KEY = 'lantenna.favoriteIps';
const FAVORITE_HOSTS_STORAGE_KEY = 'lantenna.favoriteHosts';
const HIDDEN_IPS_STORAGE_KEY = 'lantenna.hiddenIps';
const CUSTOM_NAMES_STORAGE_KEY = 'lantenna.customNames';
const SELECTED_INTERFACE_STORAGE_KEY = 'lantenna.selectedInterface';
const CUSTOM_SCAN_STORAGE_KEY = 'lantenna.customScan';

interface ScanApproachSettings {
  portProfile: PortProfile;
  discoveryMode: DiscoveryMode;
  timeoutMs: number;
}

const DEFAULT_SCAN_APPROACH: ScanApproach = 'balanced';

function approachToSettings(approach: ScanApproach): ScanApproachSettings {
  switch (approach) {
    case 'fast':
      return {
        portProfile: 'quick',
        discoveryMode: 'tcp',
        timeoutMs: 350
      };
    case 'thorough':
      return {
        portProfile: 'deep',
        discoveryMode: 'hybrid',
        timeoutMs: 600
      };
    case 'balanced':
    default:
      return {
        portProfile: 'standard',
        discoveryMode: 'hybrid',
        timeoutMs: 450
      };
  }
}

function settingsToApproach(portProfile: PortProfile, discoveryMode: DiscoveryMode): ScanApproach {
  if (portProfile === 'deep') {
    return 'thorough';
  }

  if (portProfile === 'quick' || discoveryMode === 'tcp') {
    return 'fast';
  }

  return 'balanced';
}

// Storage goes through storage.ts, which never throws: a missing or
// full localStorage reads as empty and drops writes with a warning,
// instead of breaking the store's update() (spec 3.5).

function isArray(value: unknown): value is unknown[] {
  return Array.isArray(value);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function loadStringList(key: string): string[] {
  const list = readJson(key, isArray) ?? [];
  return list.filter((item): item is string => typeof item === 'string');
}

function loadFavoriteIps(): string[] {
  return loadStringList(FAVORITE_IPS_STORAGE_KEY);
}

function loadHiddenIps(): string[] {
  return loadStringList(HIDDEN_IPS_STORAGE_KEY);
}

function loadFavoriteHostSnapshots(): Record<string, unknown> {
  return readJson(FAVORITE_HOSTS_STORAGE_KEY, isObject) ?? {};
}

function loadCustomNames(): Record<string, string> {
  const stored = readJson(CUSTOM_NAMES_STORAGE_KEY, isObject) ?? {};
  const entries = Object.entries(stored).filter(
    (entry): entry is [string, string] => typeof entry[0] === 'string' && typeof entry[1] === 'string'
  );

  return Object.fromEntries(entries);
}

function isCustomScanRanges(value: unknown): value is [string, string][] {
  return (
    Array.isArray(value) &&
    value.every(
      (entry) =>
        Array.isArray(entry) &&
        entry.length === 2 &&
        typeof entry[0] === 'string' &&
        typeof entry[1] === 'string'
    )
  );
}

function isCustomScanSummary(value: unknown): value is CustomScanSummary {
  if (typeof value !== 'object' || value === null) return false;
  const record = value as Record<string, unknown>;
  const count = (v: unknown) => v === null || (typeof v === 'number' && Number.isInteger(v) && v >= 0);
  return (
    count(record.addresses) &&
    count(record.ports) &&
    (record.ranges === undefined || record.ranges === null || isCustomScanRanges(record.ranges))
  );
}

function isCustomScanState(value: unknown): value is CustomScanState {
  if (typeof value !== 'object' || value === null) return false;
  const record = value as Record<string, unknown>;
  return (
    typeof record.addresses === 'string' &&
    typeof record.ports === 'string' &&
    isCustomScanSummary(record.summary)
  );
}

function loadCustomScan(): CustomScanState | null {
  const stored = readJson(CUSTOM_SCAN_STORAGE_KEY, isCustomScanState);
  if (!stored || (!stored.addresses.trim() && !stored.ports.trim())) return null;
  return {
    ...stored,
    addresses: stored.addresses.trim(),
    ports: stored.ports.trim(),
    summary: { ...stored.summary, ranges: stored.summary.ranges ?? null }
  };
}

function saveCustomScan(customScan: CustomScanState | null) {
  if (customScan === null) writeString(CUSTOM_SCAN_STORAGE_KEY, null);
  else writeJson(CUSTOM_SCAN_STORAGE_KEY, customScan);
}

function loadSelectedInterfaceKey(): string | null {
  const raw = readString(SELECTED_INTERFACE_STORAGE_KEY);
  return raw && raw.length > 0 ? raw : null;
}

/** null (or empty) removes the key. */
function saveSelectedInterfaceKey(selectedInterface: string | null) {
  writeString(SELECTED_INTERFACE_STORAGE_KEY, selectedInterface || null);
}

/** The `name|ip` key that identifies an interface in the store, the
 * Interface pop-up and the Scan menu (spec 3.1 1.6). */
export function interfaceKey(item: NetworkInterface): string {
  return `${item.name}|${item.ip}`;
}

function splitInterfaceKey(value: string): { name: string; ip: string } {
  const [name, ...rest] = value.split('|');
  return {
    name,
    ip: rest.join('|')
  };
}

/** The interface a stored key names: the exact `name|ip`, else the only
 * interface with that name (also for legacy keys without `|`), else null. */
export function findInterfaceByKey(
  interfaces: readonly NetworkInterface[],
  selectedInterface: string | null
): NetworkInterface | null {
  if (!selectedInterface) {
    return null;
  }

  if (selectedInterface.includes('|')) {
    const exact = interfaces.find((item) => interfaceKey(item) === selectedInterface);
    if (exact) {
      return exact;
    }

    const fallback = splitInterfaceKey(selectedInterface);
    const nameMatches = interfaces.filter((item) => item.name === fallback.name);
    return nameMatches.length === 1 ? nameMatches[0] : null;
  }

  const legacyMatches = interfaces.filter((item) => item.name === selectedInterface);
  return legacyMatches.length === 1 ? legacyMatches[0] : null;
}

function isPrivateAddress(ip: string): boolean {
  const [a, b] = ip.split('.').map((part) => Number(part));
  if (Number.isNaN(a) || Number.isNaN(b)) {
    return false;
  }

  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

function isLinkLocalAddress(ip: string): boolean {
  const [a, b] = ip.split('.').map((part) => Number(part));
  if (Number.isNaN(a) || Number.isNaN(b)) {
    return false;
  }

  return a === 169 && b === 254;
}

/**
 * Name prefixes of interfaces that are rarely the LAN you mean to scan: VM and
 * Internet Sharing bridges (including Parallels' vnic adapters), VPN tunnels,
 * Apple Wireless Direct Link, container and tap/tun devices.
 */
const VIRTUAL_INTERFACE_PREFIXES = [
  'bridge',
  'utun',
  'vmnet',
  'vboxnet',
  'awdl',
  'llw',
  'docker',
  'veth',
  'tap',
  'tun',
  'wg',
  'tailscale',
  'ppp',
  'ipsec',
  'zt',
  'feth',
  'vnic'
];

function isVirtualInterface(item: NetworkInterface): boolean {
  return VIRTUAL_INTERFACE_PREFIXES.some((prefix) => item.name.startsWith(prefix));
}

function pickDefaultInterface(interfaces: NetworkInterface[]): NetworkInterface | null {
  const scannable = interfaces.filter((item) => item.host_count > 0 && !isLinkLocalAddress(item.ip));

  // The interface that carries the default route is the network in use, unless
  // it is a full-tunnel VPN, or has a public address: never start out aimed at
  // someone else's address space.
  const defaultRoute = scannable.find(
    (item) => item.is_default_route && !isVirtualInterface(item) && isPrivateAddress(item.ip)
  );
  if (defaultRoute) {
    return defaultRoute;
  }

  const preferred = scannable.filter((item) => isPrivateAddress(item.ip));

  if (preferred.length > 0) {
    return [...preferred].sort((a, b) => {
      const aVirtual = Number(isVirtualInterface(a));
      const bVirtual = Number(isVirtualInterface(b));
      const aDistance = Math.abs(a.host_count - 254);
      const bDistance = Math.abs(b.host_count - 254);
      return (
        aVirtual - bVirtual ||
        aDistance - bDistance ||
        a.name.localeCompare(b.name) ||
        a.ip.localeCompare(b.ip)
      );
    })[0];
  }

  return interfaces.find((item) => item.host_count > 0) || interfaces[0] || null;
}

function resolveSelectedInterfaceKey(
  interfaces: NetworkInterface[],
  preferredInterfaceKey: string | null
): string | null {
  const selected = findInterfaceByKey(interfaces, preferredInterfaceKey);
  if (selected) {
    return interfaceKey(selected);
  }

  const fallback = pickDefaultInterface(interfaces);
  return fallback ? interfaceKey(fallback) : null;
}

function loadDeviceRecords(): DeviceRecords {
  const stored = readJson(DEVICE_STORAGE_KEY, isObject);
  if (!stored) {
    return migrateLegacyRecords({
      favoriteIps: loadFavoriteIps(),
      favoriteHosts: loadFavoriteHostSnapshots(),
      hiddenIps: loadHiddenIps(),
      customNames: loadCustomNames()
    });
  }

  const favoriteIds = Array.isArray(stored.favoriteIds)
    ? stored.favoriteIds.filter(isIdentityKey)
    : [];
  const hiddenIds = Array.isArray(stored.hiddenIds) ? stored.hiddenIds.filter(isIdentityKey) : [];

  const customNames: Record<string, string> = {};
  if (isObject(stored.customNames)) {
    for (const [id, name] of Object.entries(stored.customNames)) {
      if (isIdentityKey(id) && typeof name === 'string') customNames[id] = name;
    }
  }

  const favoriteSnapshots: Record<string, Host> = {};
  if (isObject(stored.favoriteSnapshots)) {
    for (const [id, raw] of Object.entries(stored.favoriteSnapshots)) {
      if (!isIdentityKey(id)) continue;
      const snapshot = sanitizeHostSnapshot(raw, identityIp(id) ?? '');
      if (snapshot) favoriteSnapshots[id] = snapshot;
    }
  }

  const lastKnownIps: Record<string, string> = {};
  if (isObject(stored.lastKnownIps)) {
    for (const [id, ip] of Object.entries(stored.lastKnownIps)) {
      if (isIdentityKey(id) && isIpv4(ip)) lastKnownIps[id] = ip;
    }
  }

  const sharedMacs = Array.isArray(stored.sharedMacs)
    ? stored.sharedMacs.filter((id): id is string => isIdentityKey(id) && id.startsWith('mac:'))
    : [];

  return { favoriteIds, hiddenIds, customNames, favoriteSnapshots, lastKnownIps, sharedMacs };
}

const initialRecords = loadDeviceRecords();
const initialReconciliation = reconcileRecords(initialRecords, []);
const initialSelectedInterface = loadSelectedInterfaceKey();
const initialCustomScan = loadCustomScan();

const initialState: ScanStoreState = {
  interfaces: [],
  selectedInterface: initialSelectedInterface,
  scanApproach: DEFAULT_SCAN_APPROACH,
  hosts: initialReconciliation.hosts,
  newHostIps: [],
  customNames: initialReconciliation.customNames,
  favoriteIps: initialReconciliation.favoriteIps,
  hiddenIps: initialReconciliation.hiddenIps,
  showHiddenEntries: false,
  staleFavoriteIps: initialReconciliation.staleFavoriteIps,
  scanning: false,
  stopping: false,
  pendingIps: [],
  // True until init() settles, so the first paint says "Reading the last
  // scan…" (spec 2.9) rather than "no interfaces" (5.2 row 12).
  loading: true,
  error: null,
  query: '',
  selectedHostIp: null,
  lastScanAt: null,
  lastScanCancelled: false,
  lastScanProfile: null,
  customScan: initialCustomScan,
  lastScanTarget: null,
  lastScanHostIps: null,
  lastScanExtraPorts: null
};

function ipToNumber(ip: string): number {
  const parts = ip.split('.').map((part) => Number(part));
  if (parts.length !== 4 || parts.some((part) => Number.isNaN(part))) {
    return Number.MAX_SAFE_INTEGER;
  }

  return parts[0] * 256 ** 3 + parts[1] * 256 ** 2 + parts[2] * 256 + parts[3];
}

function ipInRanges(ip: string, ranges: readonly (readonly [string, string])[]): boolean {
  const value = ipToNumber(ip);
  return ranges.some(([first, last]) => value >= ipToNumber(first) && value <= ipToNumber(last));
}

function sortHosts(hosts: Host[]): Host[] {
  return [...hosts].sort((a, b) => ipToNumber(a.ip) - ipToNumber(b.ip));
}

function sortIps(ips: string[]): string[] {
  return [...ips].sort((a, b) => ipToNumber(a) - ipToNumber(b));
}

function uniqueSortedIps(ips: string[]): string[] {
  return sortIps(Array.from(new Set(ips)));
}

function scanNetwork({ options }: ScanResult) {
  return {
    interfaceName: options.interface_name,
    subnet: options.subnet ?? null,
    addresses: options.custom_addresses?.trim() ?? ''
  };
}

export function scanTargetKey(
  interfaceName: string,
  subnet?: string | null,
  customAddresses?: string | null,
  customPorts?: string | null
): string {
  return `${interfaceName}|${subnet || ''}|${(customAddresses ?? '').trim()}|${(customPorts ?? '').trim()}`;
}

function scanTargetMatches(
  previousTarget: string | null,
  interfaceName: string,
  subnet?: string | null,
  customAddresses?: string | null,
  customPorts?: string | null
): boolean {
  if (!previousTarget) {
    return false;
  }

  const exactTarget = scanTargetKey(interfaceName, subnet, customAddresses, customPorts);
  if (previousTarget === exactTarget) {
    return true;
  }

  // A legacy key without the custom fields means a default scan.
  if (!(customAddresses ?? '').trim() && !(customPorts ?? '').trim()) {
    return previousTarget === `${interfaceName}|${subnet || ''}` || previousTarget === `${interfaceName}|` || previousTarget === interfaceName;
  }
  return false;
}

/** Replaces or appends `host`; callers reconcile and sort. */
function upsertHost(hosts: Host[], host: Host): Host[] {
  const index = hosts.findIndex((item) => item.ip === host.ip);
  if (index >= 0) {
    const next = [...hosts];
    next[index] = host;
    return next;
  }

  return [...hosts, host];
}

export interface ScanProgressState {
  progress: ScanProgress | null;
  hostScanProgress: ScanProgress | null;
}

/**
 * Progress lives apart from the main scan state. A scan sends many progress
 * events, and routing them through the main store made every one re-derive
 * and re-render the whole host table.
 */
export const scanProgress = writable<ScanProgressState>({ progress: null, hostScanProgress: null });

function createScanStore() {
  const { subscribe, update } = writable<ScanStoreState>(initialState);
  let currentProgress: ScanProgressState = { progress: null, hostScanProgress: null };
  scanProgress.subscribe((value) => {
    currentProgress = value;
  });
  let currentState = initialState;
  let records: DeviceRecords = initialReconciliation.records;
  let latestScanTarget: string | null = null;
  let latestScanHostIps: string[] = [];
  let activeComparisonEnabled = false;
  let activeBaselineIps = new Set<string>();
  let written: Record<string, string> = {};
  let identitiesByIp = new Map(Object.entries(initialReconciliation.identitiesByIp));
  let deepScanCancelled = false;
  let rowsProvisional = false;
  const touchedIpIdentities = new Map<string, Set<TouchedIpField>>();

  // Only a completed scan may transfer in-progress edits to a device.
  // An error leaves the edits at their address for the next reconciliation.
  function endProvisionalEdits(): void {
    touchedIpIdentities.clear();
    rowsProvisional = false;
  }

  function markTouchedIpIdentity(id: string, field: TouchedIpField): void {
    if (!rowsProvisional) return;
    if (!id.startsWith('ip:') || !isIdentityKey(id)) return;
    let touched = touchedIpIdentities.get(id);
    if (!touched) {
      touched = new Set();
      touchedIpIdentities.set(id, touched);
    }
    touched.add(field);
  }

  function writeJsonIfChanged(key: string, value: unknown): void {
    let text: string;
    try {
      text = JSON.stringify(value);
      if (text === undefined) throw new TypeError(`${typeof value} is not JSON`);
    } catch (error) {
      console.warn(`Lantenna couldn’t save ${key}:`, error);
      return;
    }

    if (written[key] === text) return;
    writeString(key, text);
    written[key] = text;
  }

  function presentHostsOf(state: ScanStoreState): Host[] {
    const stale = new Set(state.staleFavoriteIps);
    return state.hosts.filter((host) => !stale.has(host.ip));
  }

  function legacyFavoriteHosts(state: ScanStoreState): Record<string, Host> {
    const favorites = new Set(records.favoriteIds);
    const snapshots: Record<string, Host> = {};
    for (const host of state.hosts) {
      const id = identitiesByIp.get(host.ip) ?? identityForHost(host);
      if (favorites.has(id)) snapshots[host.ip] = host;
    }
    return snapshots;
  }

  function persistState(state: ScanStoreState): void {
    writeJsonIfChanged(DEVICE_STORAGE_KEY, records);
    writeJsonIfChanged(FAVORITE_IPS_STORAGE_KEY, state.favoriteIps);
    writeJsonIfChanged(FAVORITE_HOSTS_STORAGE_KEY, legacyFavoriteHosts(state));
    writeJsonIfChanged(HIDDEN_IPS_STORAGE_KEY, state.hiddenIps);
    writeJsonIfChanged(CUSTOM_NAMES_STORAGE_KEY, state.customNames);
  }

  /** Reconciles identities with `presentHosts` and writes the projected
   * legacy keys too, so older versions still read sensible values. */
  function applyRecords(
    state: ScanStoreState,
    nextRecords: DeviceRecords,
    presentHosts: Host[],
    extra: Partial<ScanStoreState> = {},
    authoritative = true
  ): ScanStoreState {
    const reconciled = reconcileRecords(nextRecords, presentHosts, {
      authoritative,
      touchedIpIdentities
    });
    if (authoritative) endProvisionalEdits();
    records = reconciled.records;
    identitiesByIp = new Map(Object.entries(reconciled.identitiesByIp));

    const nextState: ScanStoreState = {
      ...state,
      ...extra,
      hosts: reconciled.hosts,
      favoriteIps: reconciled.favoriteIps,
      hiddenIps: reconciled.hiddenIps,
      staleFavoriteIps: reconciled.staleFavoriteIps,
      customNames: reconciled.customNames
    };
    persistState(nextState);
    return nextState;
  }

  function identityAtIp(state: ScanStoreState, ip: string): string {
    return (
      identitiesByIp.get(ip) ??
      identityForHost(
        state.hosts.find((host) => host.ip === ip),
        ip
      )
    );
  }

  subscribe((state) => {
    currentState = state;
  });

  let listenersAttached = false;
  let attaching: Promise<void> | null = null;
  let sessionGeneration = 0;
  const unlisteners: UnlistenFn[] = [];

  async function attachListeners(): Promise<void> {
    if (listenersAttached) {
      return;
    }
    if (attaching) {
      return attaching;
    }

    const generation = sessionGeneration;
    const task = attachForGeneration(generation);
    attaching = task;
    try {
      await task;
    } finally {
      if (attaching === task) {
        attaching = null;
      }
    }
  }

  async function attachForGeneration(generation: number): Promise<void> {
    const registered: UnlistenFn[] = [];

    /** Takes back only the listeners this attempt still owns. */
    function cleanupRegistered(): void {
      while (registered.length > 0) {
        const unlisten = registered.pop()!;
        const index = unlisteners.indexOf(unlisten);
        if (index >= 0) {
          unlisteners.splice(index, 1);
          unlisten();
        }
      }
    }

    /** Registers one listener unless destroy() ran while we awaited it. */
    async function register<T>(event: string, handler: (event: { payload: T }) => void): Promise<boolean> {
      const unlisten = await listen<T>(event, handler);
      if (generation !== sessionGeneration) {
        unlisten();
        return false;
      }
      unlisteners.push(unlisten);
      registered.push(unlisten);
      return true;
    }

    try {
    if (
      !(await register<Host>('host-found', (event) => {
        update((state) => {
          const pendingIps = state.pendingIps.includes(event.payload.ip)
            ? state.pendingIps.filter((ip) => ip !== event.payload.ip)
            : state.pendingIps;
          // Found hosts arrive unfingerprinted; enrichment runs at the end of the
          // scan. Keep the previous fingerprint until then so rows don't flip to
          // "Not fingerprinted yet" and back.
          const previous = event.payload.fingerprint
            ? null
            : state.hosts.find((host) => host.ip === event.payload.ip);
          const found = previous?.fingerprint
            ? { ...event.payload, fingerprint: previous.fingerprint }
            : event.payload;
          const presentHosts = upsertHost(presentHostsOf(state), found);
          const shouldMarkNew = activeComparisonEnabled && !activeBaselineIps.has(event.payload.ip);
          const newHostIps = shouldMarkNew
            ? uniqueSortedIps([...state.newHostIps, event.payload.ip])
            : state.newHostIps;

          return applyRecords(state, records, presentHosts, { pendingIps, newHostIps }, false);
        });
      }))
    ) {
      cleanupRegistered();
      return;
    }

    if (
      !(await register<ScanProgress>('scan-progress', (event) => {
        scanProgress.update((value) => ({ ...value, progress: event.payload }));

        // Only scan-complete and scan-error end a scan: the backend keeps
        // fingerprinting after the last progress event, even when cancelled.
        if (event.payload.running && !currentState.scanning) {
          update((state) => ({ ...state, scanning: true }));
        }
      }))
    ) {
      cleanupRegistered();
      return;
    }

    if (
      !(await register<ScanProgress>('host-scan-progress', (event) => {
        scanProgress.update((value) => ({ ...value, hostScanProgress: event.payload }));
      }))
    ) {
      cleanupRegistered();
      return;
    }

    if (
      !(await register<ScanResult>('scan-complete', (event) => {
        const completedTarget = scanTargetKey(
          event.payload.options.interface_name,
          event.payload.options.subnet,
          event.payload.options.custom_addresses,
          event.payload.options.custom_ports
        );
        const wasCancelled = event.payload.cancelled;

        update((state) => {
          const scannedHosts = sortHosts(event.payload.hosts);
          const completedHostIps = uniqueSortedIps(scannedHosts.map((host) => host.ip));

          const newHostIps = activeComparisonEnabled
            ? completedHostIps.filter((ip) => !activeBaselineIps.has(ip))
            : [];

          const network = scanNetwork(event.payload);
          const sameNetwork = state.lastScanNetwork?.interfaceName === network.interfaceName
            && state.lastScanNetwork.subnet === network.subnet;
          const keptHosts = network.addresses && sameNetwork
            ? keepCustomScanHosts(
                state.hosts,
                scannedHosts,
                new Set(event.payload.target_ips ?? []),
                new Set(state.staleFavoriteIps)
              )
            : [];

          return applyRecords(
            state,
            records,
            sortHosts([...scannedHosts, ...keptHosts]),
            {
              newHostIps,
              pendingIps: [],
              scanning: false,
              stopping: false,
              lastScanAt: event.payload.completed_at,
              lastScanCancelled: wasCancelled,
              lastScanProfile: event.payload.options.port_profile,
              lastScanNetwork: network,
              lastScanTarget: completedTarget,
              lastScanHostIps: completedHostIps,
              lastScanExtraPorts: (event.payload.options.custom_ports ?? '').trim(),
              error: null
            },
            !wasCancelled
          );
        });

        scanProgress.update((value) => ({
          ...value,
          progress: value.progress
            ? { ...value.progress, running: false, current_ip: null }
            : {
                phase: 'fingerprint',
                scanned: event.payload.hosts.length,
                total: event.payload.hosts.length,
                found: event.payload.hosts.length,
                running: false,
                current_ip: null
              }
        }));

        if (!wasCancelled) {
          latestScanTarget = completedTarget;
          latestScanHostIps = uniqueSortedIps(event.payload.hosts.map((host) => host.ip));
        }
        activeComparisonEnabled = false;
        activeBaselineIps = new Set();

        scanEvents.emit({
          type: 'scan-complete',
          hostCount: event.payload.hosts.length,
          cancelled: wasCancelled
        });
      }))
    ) {
      cleanupRegistered();
      return;
    }

    if (
      !(await register<ScanErrorPayload>('scan-error', (event) => {
        endProvisionalEdits();
        activeComparisonEnabled = false;
        activeBaselineIps = new Set();
        update((state) => ({
          ...state,
          scanning: false,
          stopping: false,
          pendingIps: [],
          error: event.payload.message,
          newHostIps: []
        }));
        scanProgress.update((value) => ({
          ...value,
          progress: value.progress ? { ...value.progress, running: false, current_ip: null } : null
        }));
        scanEvents.emit({ type: 'scan-error', message: event.payload.message });
      }))
    ) {
      cleanupRegistered();
      return;
    }

    if (generation === sessionGeneration) {
      listenersAttached = true;
    }
    } catch (error) {
      cleanupRegistered();
      listenersAttached = false;
      throw error;
    }
  }

  return {
    subscribe,
    init: async () => {
      const generation = sessionGeneration;
      update((state) => ({ ...state, loading: true, error: null }));

      try {
        await attachListeners();

        const [interfaces, previous] = await Promise.all([
          TauriService.getNetworkInterfaces(),
          TauriService.getScanResults()
        ]);

        if (generation !== sessionGeneration) {
          return;
        }

        latestScanTarget = previous
          ? scanTargetKey(
              previous.options.interface_name,
              previous.options.subnet,
              previous.options.custom_addresses,
              previous.options.custom_ports
            )
          : null;
        const previousTargetIps = new Set(previous?.target_ips ?? []);
        const previousScanHostIps = previous
          ? uniqueSortedIps(
              previous.hosts
                .filter((host) => previousTargetIps.size === 0 || previousTargetIps.has(host.ip))
                .map((host) => host.ip)
            )
          : null;
        latestScanHostIps = previousScanHostIps ?? [];

        update((state) => {
          const knownHosts = previous ? sortHosts(previous.hosts) : [];
          const selectedInterface = resolveSelectedInterfaceKey(interfaces, state.selectedInterface);
          saveSelectedInterfaceKey(selectedInterface);

          return applyRecords(
            state,
            records,
            knownHosts,
            {
              interfaces,
              selectedInterface,
              scanApproach: previous
                ? settingsToApproach(previous.options.port_profile, previous.options.discovery_mode)
                : state.scanApproach,
              newHostIps: [],
              lastScanAt: previous?.completed_at || state.lastScanAt,
              lastScanCancelled: previous?.completed_at ? previous.cancelled : state.lastScanCancelled,
              lastScanProfile: previous?.options.port_profile ?? state.lastScanProfile ?? null,
              lastScanNetwork: previous ? scanNetwork(previous) : null,
              lastScanTarget: latestScanTarget,
              lastScanHostIps: previousScanHostIps ?? state.lastScanHostIps ?? null,
              lastScanExtraPorts: (previous?.options.custom_ports ?? '').trim(),
              loading: false,
              error: null
            },
            !previous?.cancelled
          );
        });
      } catch (error) {
        if (generation !== sessionGeneration) {
          return;
        }
        const message = errorMessage(error, 'Failed to initialize scanner');
        update((state) => ({ ...state, loading: false, error: message }));
        scanEvents.emit({ type: 'init-failed', message });
      }
    },
    destroy: () => {
      sessionGeneration += 1;
      attaching = null;
      while (unlisteners.length > 0) {
        const unlisten = unlisteners.pop();
        if (unlisten) {
          unlisten();
        }
      }
      listenersAttached = false;
    },
    setInterface: (selectedInterface: string) => {
      saveSelectedInterfaceKey(selectedInterface);
      update((state) => ({ ...state, selectedInterface }));
    },
    setCustomScan: (customScan: CustomScanState | null) => {
      const normalized =
        customScan === null || (!customScan.addresses.trim() && !customScan.ports.trim())
          ? null
          : {
              ...customScan,
              addresses: customScan.addresses.trim(),
              ports: customScan.ports.trim()
            };
      saveCustomScan(normalized);
      update((state) => ({ ...state, customScan: normalized }));
    },
    setScanApproach: (scanApproach: ScanApproach) => {
      update((state) => ({ ...state, scanApproach }));
    },
    setQuery: (query: string) => {
      update((state) => ({ ...state, query }));
    },
    setCustomName: (ip: string, nextName: string) => {
      update((state) => {
        const id = identityAtIp(state, ip);
        markTouchedIpIdentity(id, 'name');
        const trimmed = nextName.trim();
        const customNames = { ...records.customNames };
        const lastKnownIps = { ...records.lastKnownIps };

        if (trimmed.length === 0) {
          delete customNames[id];
        } else {
          customNames[id] = trimmed;
        }
        if (isIpv4(ip)) lastKnownIps[id] = ip;

        return applyRecords(
          state,
          { ...records, customNames, lastKnownIps },
          presentHostsOf(state),
          {},
          false
        );
      });
    },
    toggleFavorite: (ip: string) => {
      update((state) => {
        const id = identityAtIp(state, ip);
        markTouchedIpIdentity(id, 'favorite');
        const host = state.hosts.find((item) => item.ip === ip);
        const favoriteIds = new Set(records.favoriteIds);
        const favoriteSnapshots = { ...records.favoriteSnapshots };

        if (favoriteIds.has(id)) {
          favoriteIds.delete(id);
          delete favoriteSnapshots[id];
          const nextRecords: DeviceRecords = {
            ...records,
            favoriteIds: [...favoriteIds],
            favoriteSnapshots
          };
          return applyRecords(state, nextRecords, presentHostsOf(state), {}, false);
        }

        favoriteIds.add(id);
        if (host) favoriteSnapshots[id] = host;
        const lastKnownIps = { ...records.lastKnownIps };
        if (isIpv4(ip)) lastKnownIps[id] = ip;
        const nextRecords: DeviceRecords = {
          ...records,
          favoriteIds: [...favoriteIds],
          favoriteSnapshots,
          lastKnownIps
        };
        return applyRecords(state, nextRecords, presentHostsOf(state), {}, false);
      });
    },
    toggleHidden: (ip: string) => {
      update((state) => {
        const id = identityAtIp(state, ip);
        markTouchedIpIdentity(id, 'hidden');
        const hiddenIds = new Set(records.hiddenIds);
        let selectedHostIp = state.selectedHostIp;

        const lastKnownIps = { ...records.lastKnownIps };
        if (hiddenIds.has(id)) {
          hiddenIds.delete(id);
        } else {
          hiddenIds.add(id);
          if (isIpv4(ip)) lastKnownIps[id] = ip;
          if (!state.showHiddenEntries && selectedHostIp === ip) selectedHostIp = null;
        }

        return applyRecords(
          state,
          { ...records, hiddenIds: [...hiddenIds], lastKnownIps },
          presentHostsOf(state),
          { selectedHostIp },
          false
        );
      });
    },
    setShowHiddenEntries: (showHiddenEntries: boolean) => {
      update((state) => ({
        ...state,
        showHiddenEntries,
        selectedHostIp:
          !showHiddenEntries && state.selectedHostIp && state.hiddenIps.includes(state.selectedHostIp)
            ? null
            : state.selectedHostIp
      }));
    },
    setSelectedHost: (ip: string | null) => {
      update((state) => ({ ...state, selectedHostIp: ip }));
    },
    clearError: () => {
      update((state) => ({ ...state, error: null }));
    },
    startScan: async () => {
      if (currentState.scanning || currentProgress.hostScanProgress?.running) return;
      const selectedInterface = findInterfaceByKey(currentState.interfaces, currentState.selectedInterface);

      if (!selectedInterface) {
        scanEvents.emit({ type: 'no-interface' });
        return;
      }

      const previousNewHostIps = currentState.newHostIps;
      const previousProgress = currentProgress.progress;
      const previousHostScanProgress = currentProgress.hostScanProgress;
      const maxHosts = selectedInterface.host_count > 0 ? Math.min(selectedInterface.host_count, MAX_SCAN_HOSTS) : null;
      const custom = currentState.customScan ?? null;
      const customAddresses = custom?.addresses ?? '';
      const customPorts = custom?.ports ?? '';
      const customRanges = custom?.summary.ranges ?? null;

      activeComparisonEnabled = scanTargetMatches(
        latestScanTarget,
        selectedInterface.name,
        selectedInterface.subnet,
        customAddresses,
        customPorts
      );
      activeBaselineIps = new Set(activeComparisonEnabled ? latestScanHostIps : []);
      rowsProvisional = true;

      // Keep the current rows and dim them until the scan confirms each one,
      // instead of emptying the table and refilling it row by row.
      update((next) => {
        const staleIps = new Set(next.staleFavoriteIps);

        return {
          ...next,
          scanning: true,
          stopping: false,
          error: null,
          pendingIps: next.hosts
            .map((host) => host.ip)
            .filter((ip) => !staleIps.has(ip))
            .filter((ip) => customRanges === null || ipInRanges(ip, customRanges)),
          newHostIps: []
        };
      });
      scanProgress.set({
        hostScanProgress: null,
        progress: {
          phase: 'discovery',
          scanned: 0,
          total: 0,
          found: 0,
          running: true,
          current_ip: null
        }
      });

      try {
        const scanSettings = approachToSettings(currentState.scanApproach);

        await TauriService.startScan({
          interface_name: selectedInterface.name,
          subnet: selectedInterface.subnet,
          port_profile: scanSettings.portProfile,
          discovery_mode: scanSettings.discoveryMode,
          online_lookups: get(lookUpMakersOnline),
          timeout_ms: scanSettings.timeoutMs,
          max_hosts: maxHosts,
          custom_addresses: customAddresses || null,
          custom_ports: customPorts || null
        });
      } catch (error) {
        endProvisionalEdits();
        activeComparisonEnabled = false;
        activeBaselineIps = new Set();
        const message = errorMessage(error, 'Failed to start scan');
        update((next) => ({
          ...next,
          scanning: false,
          error: message,
          pendingIps: [],
          newHostIps: previousNewHostIps
        }));
        scanProgress.set({ progress: previousProgress, hostScanProgress: previousHostScanProgress });
        scanEvents.emit({ type: 'start-failed', message });
      }
    },
    cancelScan: async () => {
      if (!currentState.scanning || currentState.stopping) {
        return;
      }

      // Stay in the scanning state until scan-complete arrives: the backend
      // still finishes the current phase and fingerprints what it found, and
      // starting another scan before then fails with "already running".
      update((state) => ({ ...state, stopping: true }));

      try {
        await TauriService.cancelScan();
      } catch (error) {
        update((state) => ({ ...state, stopping: false }));
        scanEvents.emit({ type: 'cancel-failed', message: errorMessage(error, 'Failed to cancel scan') });
      }
    },
    cancelDeepScan: async () => {
      if (!currentProgress.hostScanProgress?.running) {
        return;
      }

      deepScanCancelled = true;
      try {
        await TauriService.cancelHostScan();
      } catch (error) {
        deepScanCancelled = false;
        scanEvents.emit({
          type: 'cancel-failed',
          message: errorMessage(error, 'Failed to stop the deep scan')
        });
      }
    },
    refreshHostPorts: async (ip: string, profile: PortProfile = 'deep') => {
      if (currentState.scanning || currentProgress.hostScanProgress?.running) {
        scanEvents.emit({ type: 'deep-scan-busy', ip });
        return;
      }

      deepScanCancelled = false;
      scanProgress.update((value) => ({
        ...value,
        hostScanProgress: {
          phase: 'ports',
          scanned: 0,
          total: 0,
          found: 0,
          running: true,
          current_ip: ip
        }
      }));

      const finishHostScan = (found: number | null) => {
        scanProgress.update((value) => {
          if (!value.hostScanProgress || value.hostScanProgress.current_ip !== ip) {
            return value;
          }

          const current = value.hostScanProgress;
          const finished =
            found === null
              ? { ...current, running: false }
              : {
                  ...current,
                  scanned: current.total > 0 ? current.total : current.scanned,
                  found,
                  running: false
                };
          return { ...value, hostScanProgress: finished };
        });
      };

      try {
        const host = await TauriService.scanHostPorts(ip, profile, get(lookUpMakersOnline));
        if (deepScanCancelled) {
          finishHostScan(null);
          scanEvents.emit({ type: 'deep-scan-cancelled', ip });
          return;
        }
        update((state) => {
          const known = state.hosts.find((item) => item.ip === host.ip);
          const mac = normalizeMac(host.fingerprint?.mac_address);
          if (!host.reachable && !mac && state.staleFavoriteIps.includes(host.ip)) return state;

          const otherDevice = mac && mac !== normalizeMac(known?.fingerprint?.mac_address);
          const mergedHost = !host.reachable && known && !otherDevice
            ? {
                ...host,
                name: known.name,
                name_source: known.name_source,
                dns_name: known.dns_name,
                last_seen: known.last_seen,
                fingerprint: known.fingerprint ?? host.fingerprint,
                discovered_via: known.discovered_via
              }
            : host;
          const presentHosts = upsertHost(presentHostsOf(state), mergedHost);
          return applyRecords(state, records, presentHosts, {}, false);
        });
        finishHostScan(host.open_ports.length);
        scanEvents.emit({
          type: 'deep-scan-done',
          ip,
          openPorts: host.open_ports.length,
          reachable: host.reachable
        });
      } catch (error) {
        finishHostScan(null);
        if (deepScanCancelled) {
          scanEvents.emit({ type: 'deep-scan-cancelled', ip });
          return;
        }
        scanEvents.emit({
          type: 'deep-scan-failed',
          ip,
          message: errorMessage(error, 'Failed to scan host ports')
        });
      }
    }
  };
}

export const scanStore = createScanStore();
