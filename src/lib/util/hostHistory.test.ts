import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Host } from '#lib/types.ts';
import {
  HOST_HISTORY_STORAGE_KEY,
  historyIdentity,
  historyNotesFor,
  hostHistory,
  parseHistoryDocument,
  recordHosts
} from './hostHistory';

function host(ip: string, mac: string | null = null, ports: number[] = []): Host {
  return {
    ip,
    name: null,
    reachable: true,
    open_ports: ports.map((port) => ({ port, state: 'open', service: null, banner: null })),
    last_seen: '2026-09-27T13:00:00Z',
    fingerprint:
      mac === null
        ? null
        : {
            mac_address: mac,
            oui: mac.slice(0, 8),
            vendor: null,
            manufacturer: null,
            model_guess: null,
            device_type: null,
            os_guess: null,
            confidence: 40,
            sources: [],
            notes: [],
            discovered_services: [],
            last_updated: '2026-09-27T13:00:00Z'
          }
  };
}

function empty() {
  return { version: 1 as const, lastScanAt: null, hosts: {} };
}

beforeEach(() => {
  localStorage.clear();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('host history', () => {
  it('records first seen, last seen, sighting count and port changes', () => {
    const printer = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', [80, 631]);
    const first = recordHosts(empty(), [printer], '2026-09-27T13:00:00Z');
    const id = historyIdentity(printer);

    expect(first.hosts[id]).toEqual({
      firstSeen: '2026-09-27T13:00:00Z',
      lastSeen: '2026-09-27T13:00:00Z',
      lastIp: '192.168.1.31',
      seenCount: 1,
      lastPorts: [80, 631],
      openedPorts: [],
      closedPorts: []
    });
    expect(historyNotesFor(first, printer)).toBe('First seen Sep 27, 2026, 3:00 PM; seen once.');

    const moved = { ...printer, ip: '192.168.1.50', last_seen: '2026-09-28T13:00:00Z' };
    const withChange = {
      ...moved,
      open_ports: [
        { port: 22, state: 'open' as const, service: 'ssh', banner: null },
        { port: 80, state: 'open' as const, service: 'http', banner: null }
      ]
    };
    const second = recordHosts(first, [withChange], '2026-09-28T13:00:00Z');

    expect(second.hosts[id]).toMatchObject({
      firstSeen: '2026-09-27T13:00:00Z',
      lastSeen: '2026-09-28T13:00:00Z',
      lastIp: '192.168.1.50',
      seenCount: 2,
      lastPorts: [22, 80],
      openedPorts: [22],
      closedPorts: [631]
    });
    expect(historyNotesFor(second, withChange)).toContain('seen 2 times');
    expect(historyNotesFor(second, withChange)).toContain(
      'Ports changed since the previous scan: opened 22; closed 631.'
    );
  });

  it('keeps entries for hosts that were not in the next scan', () => {
    const printer = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', [80]);
    const first = recordHosts(empty(), [printer], '2026-09-27T13:00:00Z');
    const second = recordHosts(first, [host('192.168.1.10')], '2026-09-28T13:00:00Z');

    expect(second.hosts[historyIdentity(printer)]?.lastSeen).toBe('2026-09-27T13:00:00Z');
    expect(second.hosts[historyIdentity(printer)]?.seenCount).toBe(1);
  });

  it('keys locally administered MAC addresses as device identities', () => {
    const phone = host('192.168.1.40', '5A:12:34:56:78:9A');
    expect(historyIdentity(phone)).toBe('mac:5A:12:34:56:78:9A');
    expect(historyIdentity(host('192.168.1.40'))).toBe('ip:192.168.1.40');
  });

  it('drops malformed stored entries without throwing', () => {
    const parsed = parseHistoryDocument({
      version: 1,
      lastScanAt: '2026-09-27T13:00:00Z',
      hosts: {
        'mac:AA:BB:CC:DD:EE:01': {
          firstSeen: '2026-09-27T13:00:00Z',
          lastSeen: '2026-09-27T13:00:00Z',
          lastIp: '192.168.1.1',
          seenCount: 2,
          lastPorts: [80, 'bad', 99999],
          openedPorts: null,
          closedPorts: [22]
        },
        'mac:AA:BB:CC:DD:EE:02': { firstSeen: 7, lastSeen: 'x' },
        broken: 'not an object'
      }
    });

    expect(Object.keys(parsed.hosts)).toEqual(['mac:AA:BB:CC:DD:EE:01']);
    expect(parsed.hosts['mac:AA:BB:CC:DD:EE:01']).toMatchObject({
      lastPorts: [80],
      openedPorts: [],
      closedPorts: [22]
    });
    expect(parseHistoryDocument('garbage')).toEqual(empty());
  });

  it('does not replace a newer scan with an older timestamp', () => {
    const printer = host('192.168.1.31', 'AA:BB:CC:DD:EE:31');
    const newer = recordHosts(empty(), [printer], '2026-09-28T13:00:00Z');
    expect(newer.lastScanAt).toBe('2026-09-28T13:00:00Z');
    const older = recordHosts(newer, [printer], '2026-09-27T13:00:00Z');
    expect(older.lastScanAt).toBe('2026-09-28T13:00:00Z');
  });

  it('stores history under its own localStorage key', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const printer = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', [80]);
    localStorage.setItem(HOST_HISTORY_STORAGE_KEY, '{bad json');
    expect(parseHistoryDocument(JSON.parse('{}'))).toEqual(empty());
    expect(warn).not.toHaveBeenCalled();
    const next = recordHosts(empty(), [printer], '2026-09-27T13:00:00Z');
    const previous = hostHistory;
    expect(previous).toBeDefined();
    expect(next.hosts[historyIdentity(printer)]).toBeDefined();
  });
});
