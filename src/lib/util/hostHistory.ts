// What Lantenna remembers about devices across scans: first seen, last seen,
// how many scans saw them, the IPs they used and the ports that opened or
// closed since the previous scan. Keyed like favorites and custom names: a
// normalised unicast MAC when known, else the IP address. Stored in
// localStorage through storage.ts so a full or unavailable store never
// breaks a scan.

import { get, writable } from 'svelte/store';
import type { Host } from '#lib/types.ts';
import { formatLongDate } from './format.ts';
import { scanStore } from './scanStore.ts';
import { readJson, writeJson } from './storage.ts';

export const HOST_HISTORY_STORAGE_KEY = 'lantenna.hostHistory';
const MAX_HISTORY_ENTRIES = 500;

export interface HostHistoryEntry {
  firstSeen: string;
  lastSeen: string;
  lastIp: string;
  seenCount: number;
  lastPorts: number[];
  openedPorts: number[];
  closedPorts: number[];
}

export interface HostHistoryDocument {
  version: 1;
  lastScanAt: string | null;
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

function timestampOf(value: string): number {
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? 0 : ms;
}

function later(left: string, right: string): string {
  return timestampOf(right) > timestampOf(left) ? right : left;
}

function emptyDocument(): HostHistoryDocument {
  return { version: 1, lastScanAt: null, hosts: {} };
}

function sanitizeEntry(value: unknown): HostHistoryEntry | null {
  if (!isRecord(value)) return null;
  if (typeof value.firstSeen !== 'string' || typeof value.lastSeen !== 'string') return null;
  if (typeof value.lastIp !== 'string' || !isIpv4(value.lastIp)) return null;
  if (typeof value.seenCount !== 'number' || !Number.isInteger(value.seenCount) || value.seenCount < 1) {
    return null;
  }

  return {
    firstSeen: value.firstSeen,
    lastSeen: value.lastSeen,
    lastIp: value.lastIp,
    seenCount: value.seenCount,
    lastPorts: portList(value.lastPorts),
    openedPorts: portList(value.openedPorts),
    closedPorts: portList(value.closedPorts)
  };
}

/** Validated document from parsed JSON, with unknown or bad fields dropped. */
export function parseHistoryDocument(value: unknown): HostHistoryDocument {
  if (!isRecord(value)) return emptyDocument();

  const hosts: Record<string, HostHistoryEntry> = {};
  if (isRecord(value.hosts)) {
    for (const [id, raw] of Object.entries(value.hosts)) {
      if (typeof id !== 'string' || id.length === 0) continue;
      const entry = sanitizeEntry(raw);
      if (entry) hosts[id] = entry;
    }
  }

  return {
    version: 1,
    lastScanAt: typeof value.lastScanAt === 'string' ? value.lastScanAt : null,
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

/** Records one completed scan against the previous history. */
export function recordHosts(
  document: HostHistoryDocument,
  hosts: readonly Host[],
  scanAt: string
): HostHistoryDocument {
  const nextHosts = { ...document.hosts };

  for (const host of hosts) {
    if (!host || !isIpv4(host.ip)) continue;
    const id = historyIdentity(host);
    const ports = portList(host.open_ports.map((port) => port.port));
    const seenAt = host.last_seen || scanAt;
    const previous = nextHosts[id];

    if (previous) {
      nextHosts[id] = {
        firstSeen: previous.firstSeen,
        lastSeen: later(previous.lastSeen, seenAt),
        lastIp: host.ip,
        seenCount: previous.seenCount + 1,
        lastPorts: ports,
        openedPorts: ports.filter((port) => !previous.lastPorts.includes(port)),
        closedPorts: previous.lastPorts.filter((port) => !ports.includes(port))
      };
    } else {
      nextHosts[id] = {
        firstSeen: seenAt,
        lastSeen: seenAt,
        lastIp: host.ip,
        seenCount: 1,
        lastPorts: ports,
        openedPorts: [],
        closedPorts: []
      };
    }
  }

  return {
    version: 1,
    lastScanAt: document.lastScanAt ? later(document.lastScanAt, scanAt) : scanAt,
    hosts: pruneHosts(nextHosts)
  };
}

/** The history notes shown in the Fingerprint pane, or null when unseen. */
export function historyNotesFor(
  document: HostHistoryDocument,
  host: Host | null | undefined
): string | null {
  if (!host) return null;
  const entry = document.hosts[historyIdentity(host)];
  if (!entry) return null;

  const times = entry.seenCount === 1 ? 'once' : `${entry.seenCount} times`;
  const lines = [`First seen ${formatLongDate(entry.firstSeen)}; seen ${times}.`];

  if (entry.openedPorts.length > 0 || entry.closedPorts.length > 0) {
    const changes: string[] = [];
    if (entry.openedPorts.length > 0) changes.push(`opened ${entry.openedPorts.join(', ')}`);
    if (entry.closedPorts.length > 0) changes.push(`closed ${entry.closedPorts.join(', ')}`);
    lines.push(`Ports changed since the previous scan: ${changes.join('; ')}.`);
  }

  return lines.join('\n');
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
      const document = get(hostHistory);
      const newer =
        document.lastScanAt === null || timestampOf(state.lastScanAt) > timestampOf(document.lastScanAt);
      if (newer) {
        const stale = new Set(state.staleFavoriteIps);
        const present = state.hosts.filter((host) => !stale.has(host.ip));
        const next = recordHosts(document, present, state.lastScanAt);
        hostHistory.set(next);
        saveHistory(next);
      }
    }
    wasBusy = busy;
  });
}
