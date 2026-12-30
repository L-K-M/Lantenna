// Stable identity for hosts across DHCP changes. Favorites, custom names
// and hidden flags belong to a device, not to the address it happens to use
// today: a unicast MAC address is the identity when known (including
// locally administered, randomised addresses, which are per-device on the
// network), and an IP address is the fallback for hosts without one.
//
// The records here are persisted under one new localStorage key while the
// legacy IP-keyed keys stay written as a projection, so an older Lantenna
// still reads its file.

import type { DeviceFingerprint, Host, PortInfo } from '#lib/types.ts';

export const LEGACY_FAVORITE_IPS_KEY = 'lantenna.favoriteIps';
export const LEGACY_FAVORITE_HOSTS_KEY = 'lantenna.favoriteHosts';
export const LEGACY_HIDDEN_IPS_KEY = 'lantenna.hiddenIps';
export const LEGACY_CUSTOM_NAMES_KEY = 'lantenna.customNames';

/** One key, so a quota failure leaves either the old records or the new. */
export const DEVICE_STORAGE_KEY = 'lantenna.devices';

/** Bounded like the other stored lists; a shared MAC stays shared forever. */
const MAX_SHARED_MACS = 4096;

export interface DeviceRecords {
  /** Identity keys of favorite devices. */
  favoriteIds: string[];
  hiddenIds: string[];
  /** Identity key -> custom name. */
  customNames: Record<string, string>;
  /** Identity key -> last snapshot seen (used for stale favorites). */
  favoriteSnapshots: Record<string, Host>;
  /** Identity key -> last known IPv4 address (for legacy mirrors). */
  lastKnownIps: Record<string, string>;
  /** MAC identities seen on two or more hosts at once (repeaters, dual-address devices). */
  sharedMacs: string[];
}

export interface HostProjection {
  hosts: Host[];
  favoriteIps: string[];
  hiddenIps: string[];
  staleFavoriteIps: string[];
  customNames: Record<string, string>;
}

export interface ReconcileResult extends HostProjection {
  records: DeviceRecords;
  /** Row IP -> identity key, including stale favorite rows. */
  identitiesByIp: Record<string, string>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isIpv4(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function ipNumber(ip: string): number {
  const parts = ip.split('.').map((part) => Number(part));
  if (parts.length !== 4 || parts.some((part) => Number.isNaN(part))) return Number.MAX_SAFE_INTEGER;
  return parts[0] * 256 ** 3 + parts[1] * 256 ** 2 + parts[2] * 256 + parts[3];
}

function uniqueSortedIps(ips: readonly string[]): string[] {
  return Array.from(new Set(ips)).sort((a, b) => ipNumber(a) - ipNumber(b));
}

function sortedObject<T>(entries: readonly (readonly [string, T])[]): Record<string, T> {
  return Object.fromEntries([...entries].sort(([a], [b]) => a.localeCompare(b)));
}

/**
 * Uppercase colon-separated form of a valid unicast MAC address, or null.
 * Rejects broadcast, multicast and all-zero addresses; locally administered
 * (randomised) addresses are accepted.
 */
export function normalizeMac(mac: unknown): string | null {
  if (typeof mac !== 'string') return null;
  const parts = mac.trim().split(/[:-]/);
  if (parts.length !== 6) return null;

  const octets: number[] = [];
  for (const part of parts) {
    if (!/^[0-9a-f]{1,2}$/i.test(part)) return null;
    octets.push(Number.parseInt(part, 16));
  }

  if (octets.every((octet) => octet === 0)) return null;
  if ((octets[0] & 0x01) !== 0) return null;
  return octets.map((octet) => octet.toString(16).toUpperCase().padStart(2, '0')).join(':');
}

export function isIdentityKey(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  if (value.startsWith('mac:')) return normalizeMac(value.slice(4)) === value.slice(4);
  if (value.startsWith('ip:')) return isIpv4(value.slice(3));
  return false;
}

export function ipIdentity(ip: string): string {
  return `ip:${ip}`;
}

export function macIdentityForHost(host: Host | null | undefined): string | null {
  const mac = normalizeMac(host?.fingerprint?.mac_address);
  return mac ? `mac:${mac}` : null;
}

export function identityForHost(host: Host | null | undefined, fallbackIp = ''): string {
  const macId = macIdentityForHost(host);
  if (macId) return macId;
  const ip = host?.ip || fallbackIp;
  return isIpv4(ip) ? ipIdentity(ip) : ipIdentity(ip || '0.0.0.0');
}

/** The IP an `ip:` identity carries; null for MAC identities. */
export function identityIp(id: string): string | null {
  return id.startsWith('ip:') && isIpv4(id.slice(3)) ? id.slice(3) : null;
}

function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

function stringArray(value: unknown): string[] {
  return stringList(value);
}

function nullableString(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function sanitizePort(value: unknown): PortInfo | null {
  if (!isRecord(value)) return null;
  if (typeof value.port !== 'number' || !Number.isInteger(value.port) || value.port < 1 || value.port > 65535) {
    return null;
  }
  if (typeof value.state !== 'string') return null;
  if (value.service !== null && typeof value.service !== 'string') return null;
  if (value.banner !== null && typeof value.banner !== 'string') return null;
  return {
    port: value.port,
    state: 'open',
    service: value.service,
    banner: value.banner
  };
}

function sanitizeFingerprint(value: unknown): DeviceFingerprint | null {
  if (value === null) return null;
  if (!isRecord(value)) return null;

  const confidence =
    typeof value.confidence === 'number' && Number.isFinite(value.confidence) ? value.confidence : 0;

  return {
    mac_address: nullableString(value.mac_address),
    oui: nullableString(value.oui),
    vendor: nullableString(value.vendor),
    manufacturer: nullableString(value.manufacturer),
    model_guess: nullableString(value.model_guess),
    device_type: nullableString(value.device_type),
    os_guess: nullableString(value.os_guess),
    confidence,
    sources: stringArray(value.sources),
    notes: stringArray(value.notes),
    discovered_services: stringArray(value.discovered_services),
    last_updated: typeof value.last_updated === 'string' ? value.last_updated : ''
  };
}

/** How a stored host was found; left out when it is not one of the known ways. */
function sanitizeEvidence(value: unknown): Pick<Host, 'discovered_via'> {
  if (!isRecord(value)) return {};
  const { method, port } = value;
  if (method !== 'tcp' && method !== 'arp' && method !== 'ping') return {};
  return { discovered_via: typeof port === 'number' ? { method, port } : { method } };
}

/** A stored Host snapshot, or null when it is not safe to treat as a Host. */
export function sanitizeHostSnapshot(value: unknown, fallbackIp = ''): Host | null {
  if (!isRecord(value)) return null;
  if (!Array.isArray(value.open_ports)) return null;
  if (value.name !== null && typeof value.name !== 'string') return null;
  if (typeof value.reachable !== 'boolean') return null;
  if (typeof value.last_seen !== 'string') return null;
  if (value.fingerprint !== null && !isRecord(value.fingerprint)) return null;

  const fingerprints = value.fingerprint === null ? null : sanitizeFingerprint(value.fingerprint);
  if (value.fingerprint !== null && fingerprints === null) return null;

  const ports: PortInfo[] = [];
  for (const rawPort of value.open_ports) {
    const port = sanitizePort(rawPort);
    if (!port) return null;
    ports.push(port);
  }

  const ip = typeof value.ip === 'string' && value.ip.length > 0 ? value.ip : fallbackIp;
  if (!isIpv4(ip)) return null;

  return {
    ip,
    name: value.name,
    ...(value.name_source === undefined ? {} : { name_source: nullableString(value.name_source) }),
    ...(value.dns_name === undefined ? {} : { dns_name: nullableString(value.dns_name) }),
    reachable: value.reachable,
    open_ports: ports,
    last_seen: value.last_seen,
    fingerprint: fingerprints,
    ...sanitizeEvidence(value.discovered_via)
  };
}

function fallbackHost(ip: string): Host {
  return { ip, name: null, reachable: false, open_ports: [], last_seen: '', fingerprint: null };
}

export function emptyDeviceRecords(): DeviceRecords {
  return {
    favoriteIds: [],
    hiddenIds: [],
    customNames: {},
    favoriteSnapshots: {},
    lastKnownIps: {},
    sharedMacs: []
  };
}

export interface LegacyUserData {
  favoriteIps: readonly string[];
  favoriteHosts: unknown;
  hiddenIps: readonly string[];
  customNames: Readonly<Record<string, unknown>>;
}

/** Converts the IP-keyed localStorage values of version 1.1.0 and earlier. */
export function migrateLegacyRecords(legacy: LegacyUserData): DeviceRecords {
  const favoriteIds = new Set<string>();
  const hiddenIds = new Set<string>();
  const customNames: Record<string, string> = {};
  const favoriteSnapshots: Record<string, Host> = {};
  const lastKnownIps: Record<string, string> = {};

  const snapshotsByIp = new Map<string, Host>();
  if (isRecord(legacy.favoriteHosts)) {
    for (const [ip, raw] of Object.entries(legacy.favoriteHosts)) {
      if (!isIpv4(ip)) continue;
      const snapshot = sanitizeHostSnapshot(raw, ip);
      if (snapshot) snapshotsByIp.set(ip, { ...snapshot, ip });
    }
  }

  // A MAC seen in several stored snapshots is shared (a repeater answering
  // for several addresses, or one NAS on two addresses). Two old entries
  // must never become one record, so those addresses keep IP identities.
  const snapshotMacCounts = new Map<string, number>();
  for (const snapshot of snapshotsByIp.values()) {
    const mac = normalizeMac(snapshot.fingerprint?.mac_address);
    if (mac) snapshotMacCounts.set(mac, (snapshotMacCounts.get(mac) ?? 0) + 1);
  }
  const sharedSnapshotMacs = new Set(
    [...snapshotMacCounts.entries()].filter(([, count]) => count > 1).map(([mac]) => mac)
  );

  const idForIp = (ip: string): string | null => {
    if (!isIpv4(ip)) return null;
    const snapshot = snapshotsByIp.get(ip);
    const mac = normalizeMac(snapshot?.fingerprint?.mac_address);
    if (mac && !sharedSnapshotMacs.has(mac)) return `mac:${mac}`;
    return ipIdentity(ip);
  };

  for (const ip of legacy.favoriteIps) {
    if (typeof ip !== 'string') continue;
    const id = idForIp(ip);
    if (!id) continue;
    favoriteIds.add(id);
    lastKnownIps[id] = ip;
    const snapshot = snapshotsByIp.get(ip);
    if (snapshot) favoriteSnapshots[id] = snapshot;
  }

  for (const ip of legacy.hiddenIps) {
    if (typeof ip !== 'string') continue;
    const id = idForIp(ip);
    if (!id) continue;
    hiddenIds.add(id);
    if (!(id in lastKnownIps)) lastKnownIps[id] = ip;
  }

  for (const [ip, rawName] of Object.entries(legacy.customNames)) {
    if (typeof rawName !== 'string' || rawName.trim().length === 0) continue;
    const id = idForIp(ip);
    if (!id) continue;
    customNames[id] = rawName;
    if (!(id in lastKnownIps)) lastKnownIps[id] = ip;
  }

  return {
    favoriteIds: [...favoriteIds].sort(),
    hiddenIds: [...hiddenIds].sort(),
    customNames: sortedObject(Object.entries(customNames)),
    favoriteSnapshots: sortedObject(Object.entries(favoriteSnapshots)),
    lastKnownIps: sortedObject(Object.entries(lastKnownIps)),
    sharedMacs: [...sharedSnapshotMacs].sort().map((mac) => `mac:${mac}`)
  };
}

function identityInRecords(records: DeviceRecords, id: string): boolean {
  return (
    records.favoriteIds.includes(id) ||
    records.hiddenIds.includes(id) ||
    id in records.customNames ||
    id in records.favoriteSnapshots ||
    id in records.lastKnownIps
  );
}

export type TouchedIpField = 'favorite' | 'hidden' | 'name';
export type TouchedIpFields = ReadonlySet<TouchedIpField>;

/**
 * Merges only the fields touched while rows were provisional from an `ip:`
 * record into the existing `mac:` record of the device found at that
 * address. The rest of the IP record stays for whoever had that address.
 * A cleared name leaves the MAC record's own name.
 */
function mergeTouchedIpRecord(
  records: DeviceRecords,
  ipId: string,
  macId: string,
  touched: TouchedIpFields
): void {
  if (touched.has('favorite')) {
    const favorite = new Set(records.favoriteIds);
    if (favorite.delete(ipId)) favorite.add(macId);
    records.favoriteIds = [...favorite];
    delete records.favoriteSnapshots[ipId];
  }

  if (touched.has('hidden')) {
    const hidden = new Set(records.hiddenIds);
    if (hidden.delete(ipId)) hidden.add(macId);
    records.hiddenIds = [...hidden];
  }

  if (touched.has('name') && ipId in records.customNames) {
    records.customNames[macId] = records.customNames[ipId];
    delete records.customNames[ipId];
  }
}

/**
 * Moves a record to another identity. Only called when the target identity
 * has no record of its own: two records that both hold something of the user
 * are never merged.
 */
function moveIdentity(records: DeviceRecords, oldId: string, newId: string): void {
  if (oldId === newId || identityInRecords(records, newId)) return;

  const favorite = new Set(records.favoriteIds);
  if (favorite.delete(oldId)) favorite.add(newId);
  records.favoriteIds = [...favorite];

  const hidden = new Set(records.hiddenIds);
  if (hidden.delete(oldId)) hidden.add(newId);
  records.hiddenIds = [...hidden];

  if (oldId in records.customNames) {
    records.customNames[newId] = records.customNames[oldId];
    delete records.customNames[oldId];
  }
  if (oldId in records.favoriteSnapshots) {
    records.favoriteSnapshots[newId] = records.favoriteSnapshots[oldId];
    delete records.favoriteSnapshots[oldId];
  }
  if (oldId in records.lastKnownIps) {
    records.lastKnownIps[newId] = records.lastKnownIps[oldId];
    delete records.lastKnownIps[oldId];
  }
}

/** A shared MAC stops being an identity: its mac record moves once to the
 * IP identity of its last known address, if that address has no record yet. */
function retireMacIdentity(records: DeviceRecords, macId: string): void {
  if (!identityInRecords(records, macId)) return;
  const lastIp =
    records.lastKnownIps[macId] ?? records.favoriteSnapshots[macId]?.ip ?? identityIp(macId);
  if (!lastIp || !isIpv4(lastIp)) return;
  moveIdentity(records, macId, ipIdentity(lastIp));
}

function cleanDeviceRecords(input: DeviceRecords): DeviceRecords {
  const favoriteIds: string[] = [];
  for (const id of input.favoriteIds) {
    if (isIdentityKey(id) && !favoriteIds.includes(id)) favoriteIds.push(id);
  }
  const hiddenIds: string[] = [];
  for (const id of input.hiddenIds) {
    if (isIdentityKey(id) && !hiddenIds.includes(id)) hiddenIds.push(id);
  }

  const customNames: Record<string, string> = {};
  for (const [id, name] of Object.entries(input.customNames)) {
    if (isIdentityKey(id) && typeof name === 'string' && name.trim().length > 0) customNames[id] = name;
  }

  const favoriteSnapshots: Record<string, Host> = {};
  for (const [id, host] of Object.entries(input.favoriteSnapshots)) {
    if (!isIdentityKey(id)) continue;
    const snapshot = sanitizeHostSnapshot(host, identityIp(id) ?? '');
    if (snapshot) favoriteSnapshots[id] = snapshot;
  }

  const lastKnownIps: Record<string, string> = {};
  for (const [id, ip] of Object.entries(input.lastKnownIps)) {
    if (isIdentityKey(id) && isIpv4(ip)) lastKnownIps[id] = ip;
  }

  const sharedMacs: string[] = [];
  for (const id of input.sharedMacs ?? []) {
    if (typeof id === 'string' && id.startsWith('mac:') && isIdentityKey(id) && !sharedMacs.includes(id)) {
      sharedMacs.push(id);
    }
  }
  sharedMacs.sort();

  return {
    favoriteIds: favoriteIds.sort(),
    hiddenIds: hiddenIds.sort(),
    customNames: sortedObject(Object.entries(customNames)),
    favoriteSnapshots: sortedObject(Object.entries(favoriteSnapshots)),
    lastKnownIps: sortedObject(Object.entries(lastKnownIps)),
    sharedMacs: sharedMacs.slice(-MAX_SHARED_MACS)
  };
}

/**
 * Reconciles the persisted device records with the hosts present now.
 *
 * In an authoritative reconciliation (a completed scan, or the stored last
 * result at start):
 * - A MAC shared by two or more present hosts is remembered in `sharedMacs`
 *   and never identifies a device again; an existing `mac:` record is moved
 *   once to the IP identity of its last known address. All those hosts go by
 *   address.
 * - A unique MAC promotes an `ip:` record at that address only when no
 *   `mac:` record exists yet. If both exist, the `mac:` record is shown. A
 *   field of an `ip:` record touched while rows were provisional (from scan
 *   start until this reconciliation) is merged into the `mac:` record;
 *   untouched fields stay on the `ip:` record for whoever has that address
 *   next.
 * - Present hosts refresh favorite snapshots and last-known addresses.
 *
 * A provisional reconciliation (hosts found during a scan, a deep scan, or a
 * user action) only looks records up: it never renames or merges them, and
 * does not move snapshots or last-known addresses unless the caller set one
 * with the root action.
 *
 * Favorites that are not present show as stale rows at their last known
 * address, unless that address now belongs to a different present host.
 */
export function reconcileRecords(
  input: DeviceRecords,
  presentHosts: readonly Host[],
  options: {
    authoritative?: boolean;
    touchedIpIdentities?: ReadonlyMap<string, TouchedIpFields>;
  } = {}
): ReconcileResult {
  const authoritative = options.authoritative ?? true;
  const touchedIpIdentities = options.touchedIpIdentities ?? new Map<string, TouchedIpFields>();
  let records = cleanDeviceRecords(input);

  const presentByIp = new Map<string, Host>();
  for (const host of presentHosts) {
    if (isIpv4(host.ip) && !presentByIp.has(host.ip)) presentByIp.set(host.ip, host);
  }

  const shared = new Set(records.sharedMacs);
  if (authoritative) {
    const macCounts = new Map<string, number>();
    for (const host of presentByIp.values()) {
      const macId = macIdentityForHost(host);
      if (macId) macCounts.set(macId, (macCounts.get(macId) ?? 0) + 1);
    }
    for (const [macId, count] of macCounts) {
      if (count >= 2) shared.add(macId);
    }
    records.sharedMacs = [...shared].sort().slice(-MAX_SHARED_MACS);
    for (const macId of shared) retireMacIdentity(records, macId);
  }

  const resolvedIdByIp = new Map<string, string>();
  for (const host of presentByIp.values()) {
    const macId = macIdentityForHost(host);
    if (!macId || shared.has(macId)) {
      resolvedIdByIp.set(host.ip, ipIdentity(host.ip));
      continue;
    }

    if (identityInRecords(records, macId)) {
      // If an ip record exists too, the mac record wins. Fields touched
      // while rows were provisional carry marks made before the MAC was
      // known and are merged; everything else stays for whoever has that
      // address next.
      const ipId = ipIdentity(host.ip);
      const touched = touchedIpIdentities.get(ipId);
      if (
        authoritative &&
        touched &&
        touched.size > 0 &&
        identityInRecords(records, ipId)
      ) {
        mergeTouchedIpRecord(records, ipId, macId, touched);
      }
      resolvedIdByIp.set(host.ip, macId);
      continue;
    }

    if (authoritative) {
      const ipId = ipIdentity(host.ip);
      if (identityInRecords(records, ipId)) moveIdentity(records, ipId, macId);
      resolvedIdByIp.set(host.ip, macId);
    } else {
      // During a scan only look up: without a mac record the host resolves
      // to its ip record until the completed scan can promote it.
      resolvedIdByIp.set(host.ip, ipIdentity(host.ip));
    }
  }

  const favoriteSet = new Set(records.favoriteIds);
  const hiddenSet = new Set(records.hiddenIds);
  const customNames = { ...records.customNames };
  const snapshots = { ...records.favoriteSnapshots };
  const lastKnownIps = { ...records.lastKnownIps };

  const presentIdentityByIp = new Map<string, string>();
  const presentIdentities = new Set<string>();
  for (const host of presentByIp.values()) {
    const id = resolvedIdByIp.get(host.ip) ?? ipIdentity(host.ip);
    presentIdentityByIp.set(host.ip, id);
    presentIdentities.add(id);
    if (!authoritative) continue;
    if (favoriteSet.has(id)) snapshots[id] = host;
    if (favoriteSet.has(id) || hiddenSet.has(id) || id in customNames) lastKnownIps[id] = host.ip;
  }

  interface Row {
    host: Host;
    id: string;
    stale: boolean;
  }

  const rows = new Map<string, Row>();
  for (const host of presentByIp.values()) {
    rows.set(host.ip, { host, id: presentIdentityByIp.get(host.ip)!, stale: false });
  }

  for (const id of records.favoriteIds) {
    if (presentIdentities.has(id)) continue;
    const candidate = lastKnownIps[id] ?? identityIp(id);
    if (!candidate || !isIpv4(candidate) || rows.has(candidate)) continue;
    const snapshot = snapshots[id];
    const host = snapshot ? { ...snapshot, ip: candidate } : fallbackHost(candidate);
    rows.set(candidate, { host, id, stale: true });
  }

  const ordered = [...rows.values()].sort((a, b) => ipNumber(a.host.ip) - ipNumber(b.host.ip));
  const rowIds = new Set(ordered.map((row) => row.id));

  const favoriteIps = uniqueSortedIps(
    ordered.filter((row) => favoriteSet.has(row.id)).map((row) => row.host.ip)
  );
  const staleFavoriteIps = uniqueSortedIps(ordered.filter((row) => row.stale).map((row) => row.host.ip));

  const hiddenIpsSet = new Set(
    ordered.filter((row) => hiddenSet.has(row.id)).map((row) => row.host.ip)
  );
  for (const id of records.hiddenIds) {
    if (rowIds.has(id)) continue;
    const candidate = lastKnownIps[id] ?? identityIp(id);
    if (!candidate || !isIpv4(candidate)) continue;
    const occupant = rows.get(candidate);
    if (occupant && occupant.id !== id) continue;
    hiddenIpsSet.add(candidate);
  }

  const projectedNames: Record<string, string> = {};
  for (const row of ordered) {
    const name = customNames[row.id];
    if (name && name.trim().length > 0) projectedNames[row.host.ip] = name;
  }
  for (const [id, name] of Object.entries(customNames)) {
    if (!name || name.trim().length === 0 || rowIds.has(id)) continue;
    const candidate = lastKnownIps[id] ?? identityIp(id);
    if (!candidate || !isIpv4(candidate)) continue;
    const occupant = rows.get(candidate);
    if (occupant && occupant.id !== id) continue;
    if (candidate in projectedNames) continue;
    projectedNames[candidate] = name;
  }

  const favoriteIds = records.favoriteIds.filter((id) => favoriteSet.has(id));
  const hiddenIds = records.hiddenIds.filter((id) => hiddenSet.has(id));
  const referenced = new Set([...favoriteIds, ...hiddenIds, ...Object.keys(customNames)]);

  const nextRecords: DeviceRecords = {
    favoriteIds: [...favoriteIds].sort(),
    hiddenIds: [...hiddenIds].sort(),
    customNames: sortedObject(Object.entries(customNames)),
    favoriteSnapshots: sortedObject(
      Object.entries(snapshots).filter(([id]) => favoriteSet.has(id))
    ),
    lastKnownIps: sortedObject(
      Object.entries(lastKnownIps).filter(([id]) => referenced.has(id))
    ),
    sharedMacs: [...shared].sort().slice(-MAX_SHARED_MACS)
  };

  return {
    records: nextRecords,
    hosts: ordered.map((row) => row.host),
    favoriteIps,
    hiddenIps: uniqueSortedIps([...hiddenIpsSet]),
    staleFavoriteIps,
    customNames: sortedObject(
      Object.entries(projectedNames).sort(([a], [b]) => ipNumber(a) - ipNumber(b))
    ),
    identitiesByIp: Object.fromEntries(ordered.map((row) => [row.host.ip, row.id]))
  };
}
