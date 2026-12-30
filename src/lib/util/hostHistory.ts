// What Lantenna remembers about devices across scans: first seen, last seen,
// how many scans saw them, the IP addresses they used and the ports that
// opened or were no longer found since the previous scan of the same depth.
//
// Devices are identified like favorites and custom names: a normalised
// unicast MAC while exactly one host has it, otherwise the IP address. A MAC
// shared by several present hosts (a repeater or a NAS on two addresses) is
// remembered in `sharedMacs` and never identifies a device again. Stored in
// localStorage through storage.ts so a full or unavailable store never
// breaks a scan.

import { get, writable } from 'svelte/store';
import type { Host, PortProfile } from '#lib/types.ts';
import { formatCount, formatLongDate } from './format.ts';
import { scanStore } from './scanStore.ts';
import { readJson, writeJson } from './storage.ts';

export const HOST_HISTORY_STORAGE_KEY = 'lantenna.hostHistory';
const MAX_HISTORY_ENTRIES = 500;
const MAX_SHARED_MACS = 4096;
const MAX_NOTE_PORTS = 12;
const MAX_STORED_PORTS = 500;
const PROFILES: readonly PortProfile[] = ['quick', 'standard', 'deep'];

export interface HostHistoryEntry {
  firstSeen: string;
  lastSeen: string;
  lastIp: string;
  seenCount: number;
  /** Last ports seen per scan depth, so a Fast scan never compares with a Balanced one. */
  lastPortsByProfile: Partial<Record<PortProfile, number[]>>;
  /** At most the first 12 ports shown in the note, ascending. */
  openedPorts: number[];
  /** Total number of ports opened since the previous same-depth scan. */
  openedPortsCount?: number;
  /** At most the first 12 ports shown in the note, ascending. */
  noLongerFoundPorts: number[];
  /** Total number of ports no longer found since the previous same-depth scan. */
  noLongerFoundPortsCount?: number;
}

export interface HostHistoryDocument {
  version: 1;
  lastScanAt: string | null;
  sharedMacs: string[];
  hosts: Record<string, HostHistoryEntry>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isIpv4(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const parts = value.split('.');
  return (
    parts.length === 4 &&
    parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)
  );
}

/** Uppercase colon-separated unicast MAC, or null. Locally administered
 * (randomised) addresses are valid identities. */
function normalizeMac(mac: unknown): string | null {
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

function macIdentityForHost(host: Host | null | undefined): string | null {
  const mac = normalizeMac(host?.fingerprint?.mac_address);
  return mac ? `mac:${mac}` : null;
}

function isMacIdentity(value: unknown): value is string {
  return typeof value === 'string' && value.startsWith('mac:') && normalizeMac(value.slice(4)) === value.slice(4);
}

function isIdentityKey(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  if (value.startsWith('mac:')) return isMacIdentity(value);
  if (value.startsWith('ip:')) return isIpv4(value.slice(3));
  return false;
}

/** The address-only identity key. */
export function ipIdentity(ip: string): string {
  return `ip:${ip}`;
}

export function historyIdentity(host: Host | null | undefined, fallbackIp = ''): string {
  const mac = normalizeMac(host?.fingerprint?.mac_address);
  if (mac) return `mac:${mac}`;
  const ip = host?.ip || fallbackIp;
  return `ip:${ip}`;
}

function portList(value: unknown): number[] {
  if (!Array.isArray(value)) return [];
  const ports = new Set<number>();
  for (const item of value) {
    if (typeof item === 'number' && Number.isInteger(item) && item >= 1 && item <= 65535) {
      ports.add(item);
    }
  }
  return [...ports].sort((a, b) => a - b);
}

function portsByProfile(value: unknown): Partial<Record<PortProfile, number[]>> {
  const result: Partial<Record<PortProfile, number[]>> = {};
  if (!isRecord(value)) return result;

  for (const profile of PROFILES) {
    if (!(profile in value)) continue;
    const ports = portList(value[profile]);
    if (ports.length <= MAX_STORED_PORTS) result[profile] = ports;
  }
  return result;
}

function changeList(
  value: unknown,
  rawCount: unknown
): { shown: number[]; count: number } {
  const all = portList(value);
  const count =
    all.length > 0 &&
    typeof rawCount === 'number' &&
    Number.isInteger(rawCount) &&
    rawCount >= all.length &&
    rawCount <= 65535
      ? rawCount
      : all.length;
  return { shown: all.slice(0, MAX_NOTE_PORTS), count };
}

function timestampOf(value: string): number {
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? 0 : ms;
}

function later(left: string, right: string): string {
  return timestampOf(right) > timestampOf(left) ? right : left;
}

function emptyDocument(): HostHistoryDocument {
  return { version: 1, lastScanAt: null, sharedMacs: [], hosts: {} };
}

function sanitizeEntry(value: unknown): HostHistoryEntry | null {
  if (!isRecord(value)) return null;
  if (typeof value.firstSeen !== 'string' || typeof value.lastSeen !== 'string') return null;
  if (typeof value.lastIp !== 'string' || !isIpv4(value.lastIp)) return null;
  if (typeof value.seenCount !== 'number' || !Number.isInteger(value.seenCount) || value.seenCount < 1) {
    return null;
  }

  const opened = changeList(value.openedPorts, value.openedPortsCount);
  const noLonger = changeList(value.noLongerFoundPorts, value.noLongerFoundPortsCount);

  return {
    firstSeen: value.firstSeen,
    lastSeen: value.lastSeen,
    lastIp: value.lastIp,
    seenCount: value.seenCount,
    lastPortsByProfile: portsByProfile(value.lastPortsByProfile),
    openedPorts: opened.shown,
    openedPortsCount: opened.count,
    noLongerFoundPorts: noLonger.shown,
    noLongerFoundPortsCount: noLonger.count
  };
}

/** Validated document from parsed JSON, with unknown or bad fields dropped.
 * A document written before `sharedMacs` existed reads with an empty list. */
export function parseHistoryDocument(value: unknown): HostHistoryDocument {
  if (!isRecord(value)) return emptyDocument();

  const hosts: Record<string, HostHistoryEntry> = {};
  if (isRecord(value.hosts)) {
    for (const [id, raw] of Object.entries(value.hosts)) {
      if (!isIdentityKey(id)) continue;
      const entry = sanitizeEntry(raw);
      if (entry) hosts[id] = entry;
    }
  }

  const sharedMacs: string[] = [];
  if (Array.isArray(value.sharedMacs)) {
    for (const id of value.sharedMacs) {
      if (isMacIdentity(id) && !sharedMacs.includes(id)) sharedMacs.push(id);
    }
  }
  sharedMacs.sort();

  return {
    version: 1,
    lastScanAt: typeof value.lastScanAt === 'string' ? value.lastScanAt : null,
    sharedMacs: sharedMacs.slice(-MAX_SHARED_MACS),
    hosts
  };
}

function pruneHosts(hosts: Record<string, HostHistoryEntry>): Record<string, HostHistoryEntry> {
  const ids = Object.keys(hosts);
  if (ids.length <= MAX_HISTORY_ENTRIES) return hosts;

  ids.sort((a, b) => timestampOf(hosts[b]!.lastSeen) - timestampOf(hosts[a]!.lastSeen));
  return Object.fromEntries(ids.slice(0, MAX_HISTORY_ENTRIES).map((id) => [id, hosts[id]!]));
}

function loadHistory(): HostHistoryDocument {
  const stored = readJson(HOST_HISTORY_STORAGE_KEY, isRecord);
  return stored ? parseHistoryDocument(stored) : emptyDocument();
}

function saveHistory(document: HostHistoryDocument): void {
  writeJson(HOST_HISTORY_STORAGE_KEY, document);
}

export const hostHistory = writable<HostHistoryDocument>(loadHistory());

/**
 * Records one completed scan against the previous history. `profile` is the
 * scan depth from the scan-complete payload, so ports are only compared with
 * the previous scan of the same depth. A scan that asked for extra ports sets
 * `comparePorts` to false: it counts as seen, but its ports are no news.
 */
export function recordHosts(
  document: HostHistoryDocument,
  hosts: readonly Host[],
  scanAt: string,
  profile: PortProfile,
  comparePorts = true
): HostHistoryDocument {
  const nextHosts = { ...document.hosts };
  const shared = new Set(document.sharedMacs);

  const macCounts = new Map<string, number>();
  for (const host of hosts) {
    const macId = macIdentityForHost(host);
    if (macId) macCounts.set(macId, (macCounts.get(macId) ?? 0) + 1);
  }

  for (const [macId, count] of macCounts) {
    if (count < 2 || shared.has(macId)) continue;
    shared.add(macId);
    // A shared MAC stops identifying a device. Move an existing mac entry
    // once to the IP identity of its last address, never merging with one
    // already stored there.
    const entry = nextHosts[macId];
    if (entry) {
      const ipKey = ipIdentity(entry.lastIp);
      if (!(ipKey in nextHosts)) {
        nextHosts[ipKey] = entry;
        delete nextHosts[macId];
      }
    }
  }

  for (const host of hosts) {
    if (!host || !isIpv4(host.ip)) continue;
    const macId = macIdentityForHost(host);
    const id = macId && !shared.has(macId) ? macId : ipIdentity(host.ip);
    const ports = portList(host.open_ports.map((port) => port.port));
    const seenAt = host.last_seen || scanAt;
    const previous = nextHosts[id];

    if (previous && comparePorts && ports.length > MAX_STORED_PORTS) {
      nextHosts[id] = {
        firstSeen: previous.firstSeen,
        lastSeen: later(previous.lastSeen, seenAt),
        lastIp: host.ip,
        seenCount: previous.seenCount + 1,
        lastPortsByProfile: {},
        openedPorts: [],
        openedPortsCount: 0,
        noLongerFoundPorts: [],
        noLongerFoundPortsCount: 0
      };
      continue;
    }

    if (!previous && ports.length > MAX_STORED_PORTS) {
      nextHosts[id] = {
        firstSeen: seenAt,
        lastSeen: seenAt,
        lastIp: host.ip,
        seenCount: 1,
        lastPortsByProfile: {},
        openedPorts: [],
        openedPortsCount: 0,
        noLongerFoundPorts: [],
        noLongerFoundPortsCount: 0
      };
      continue;
    }

    if (previous) {
      const previousPorts = previous.lastPortsByProfile[profile];
      const previousSet = previousPorts === undefined ? null : new Set(previousPorts);
      const portSet = new Set(ports);
      const openedAll =
        previousPorts === undefined || previousSet === null
          ? []
          : ports.filter((port) => !previousSet.has(port));
      const noLongerAll =
        previousPorts === undefined
          ? []
          : previousPorts.filter((port) => !portSet.has(port));
      nextHosts[id] = {
        firstSeen: previous.firstSeen,
        lastSeen: later(previous.lastSeen, seenAt),
        lastIp: host.ip,
        seenCount: previous.seenCount + 1,
        lastPortsByProfile: comparePorts
          ? { ...previous.lastPortsByProfile, [profile]: ports }
          : previous.lastPortsByProfile,
        openedPorts: comparePorts ? openedAll.slice(0, MAX_NOTE_PORTS) : previous.openedPorts,
        openedPortsCount: comparePorts ? openedAll.length : previous.openedPortsCount,
        noLongerFoundPorts: comparePorts ? noLongerAll.slice(0, MAX_NOTE_PORTS) : previous.noLongerFoundPorts,
        noLongerFoundPortsCount: comparePorts ? noLongerAll.length : previous.noLongerFoundPortsCount
      };
    } else {
      nextHosts[id] = {
        firstSeen: seenAt,
        lastSeen: seenAt,
        lastIp: host.ip,
        seenCount: 1,
        lastPortsByProfile: comparePorts ? { [profile]: ports } : {},
        openedPorts: [],
        openedPortsCount: 0,
        noLongerFoundPorts: [],
        noLongerFoundPortsCount: 0
      };
    }
  }

  return {
    version: 1,
    lastScanAt: document.lastScanAt ? later(document.lastScanAt, scanAt) : scanAt,
    sharedMacs: [...shared].sort().slice(-MAX_SHARED_MACS),
    hosts: pruneHosts(nextHosts)
  };
}

/** The history notes shown in the Fingerprint pane, or null when unseen. */
export function historyNotesFor(
  document: HostHistoryDocument,
  host: Host | null | undefined
): string | null {
  if (!host) return null;

  const macId = macIdentityForHost(host);
  const shared = macId !== null && document.sharedMacs.includes(macId);
  let id: string;
  let entry: HostHistoryEntry | undefined;

  if (macId && !shared && document.hosts[macId]) {
    id = macId;
    entry = document.hosts[macId];
  } else {
    id = ipIdentity(host.ip);
    entry = document.hosts[id];
  }
  if (!entry) return null;

  const prefix = id.startsWith('ip:') ? 'This address was first seen' : 'First seen';
  const times = entry.seenCount === 1 ? 'once' : `${entry.seenCount} times`;
  const lines = [`${prefix} ${formatLongDate(entry.firstSeen)}; seen ${times}.`];

  const changed = (
    label: string,
    ports: number[],
    count: number
  ): string | null => {
    if (count <= 0) return null;
    const shown = ports.slice(0, MAX_NOTE_PORTS).join(', ');
    const hidden = Math.max(0, count - Math.min(ports.length, MAX_NOTE_PORTS));
    return hidden > 0 ? `${label} ${shown} and ${formatCount(hidden)} more` : `${label} ${shown}`;
  };
  const changes = [
    changed('opened', entry.openedPorts, entry.openedPortsCount ?? entry.openedPorts.length),
    changed(
      'no longer found',
      entry.noLongerFoundPorts,
      entry.noLongerFoundPortsCount ?? entry.noLongerFoundPorts.length
    )
  ].filter((change): change is string => change !== null);

  if (changes.length > 0) {
    lines.push(`Ports changed since the previous scan: ${changes.join('; ')}.`);
  }

  return lines.join('\n');
}

/**
 * Records a completed scan into the history store, unless a scan at the same
 * or a newer time was already recorded. Returns whether it saved anything.
 */
export function recordCompletedScan(
  hosts: readonly Host[],
  scanAt: string,
  profile: PortProfile,
  comparePorts = true
): boolean {
  const document = get(hostHistory);
  const newer =
    document.lastScanAt === null || timestampOf(scanAt) > timestampOf(document.lastScanAt);
  if (!newer) return false;

  const next = recordHosts(document, hosts, scanAt, profile, comparePorts);
  hostHistory.set(next);
  saveHistory(next);
  return true;
}

/** Removes all host entries; the next distinct scan starts fresh, while
 * loading the same stored scan again does not immediately repopulate it. */
export function clearHostHistory(): void {
  const document = get(hostHistory);
  const next: HostHistoryDocument = {
    version: 1,
    lastScanAt: document.lastScanAt,
    sharedMacs: [],
    hosts: {}
  };
  hostHistory.set(next);
  saveHistory(next);
}

/**
 * Watches scanStore for completed, non-cancelled scans and records the hosts
 * present in them. Returns its disposer.
 */
export function installHostHistory(): () => void {
  let wasBusy = get(scanStore).loading || get(scanStore).scanning;

  return scanStore.subscribe((state) => {
    const busy = state.loading || state.scanning;
    if (wasBusy && !busy && state.lastScanAt && !state.lastScanCancelled) {
      const stale = new Set(state.staleFavoriteIps);
      // A custom range leaves the other rows in the list: they were not seen.
      const seen = state.lastScanHostIps ? new Set(state.lastScanHostIps) : null;
      const present = state.hosts.filter((host) => !stale.has(host.ip) && (seen === null || seen.has(host.ip)));
      const extraPorts = state.lastScanExtraPorts ?? '';
      recordCompletedScan(present, state.lastScanAt, state.lastScanProfile ?? 'standard', extraPorts === '');
    }
    wasBusy = busy;
  });
}
