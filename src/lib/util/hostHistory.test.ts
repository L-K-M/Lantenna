import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Host } from '#lib/types.ts';
import { formatLongDate } from './format.ts';
import {
  HOST_HISTORY_STORAGE_KEY,
  clearHostHistory,
  historyIdentity,
  historyNotesFor,
  hostHistory,
  parseHistoryDocument,
  recordCompletedScan,
  recordHosts
} from './hostHistory';
import { get } from 'svelte/store';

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
  return { version: 1 as const, lastScanAt: null, sharedMacs: [], hosts: {} };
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
    const first = recordHosts(empty(), [printer], '2026-09-27T13:00:00Z', 'standard');
    const id = historyIdentity(printer);

    expect(first.hosts[id]).toEqual({
      firstSeen: '2026-09-27T13:00:00Z',
      lastSeen: '2026-09-27T13:00:00Z',
      lastIp: '192.168.1.31',
      seenCount: 1,
      lastPortsByProfile: { standard: [80, 631] },
      openedPorts: [],
      openedPortsCount: 0,
      noLongerFoundPorts: [],
      noLongerFoundPortsCount: 0
    });
    expect(historyNotesFor(first, printer)).toBe(
      `First seen ${formatLongDate('2026-09-27T13:00:00Z')}; seen once.`
    );

    const moved = { ...printer, ip: '192.168.1.50', last_seen: '2026-09-28T13:00:00Z' };
    const withChange = {
      ...moved,
      open_ports: [
        { port: 22, state: 'open' as const, service: 'ssh', banner: null },
        { port: 80, state: 'open' as const, service: 'http', banner: null }
      ]
    };
    const second = recordHosts(first, [withChange], '2026-09-28T13:00:00Z', 'standard');

    expect(second.hosts[id]).toMatchObject({
      firstSeen: '2026-09-27T13:00:00Z',
      lastSeen: '2026-09-28T13:00:00Z',
      lastIp: '192.168.1.50',
      seenCount: 2,
      openedPorts: [22],
      openedPortsCount: 1,
      noLongerFoundPorts: [631],
      noLongerFoundPortsCount: 1
    });
    expect(historyNotesFor(second, withChange)).toContain('seen 2 times');
    expect(historyNotesFor(second, withChange)).toContain(
      'Ports changed since the previous scan: opened 22; no longer found 631.'
    );
  });

  it('compares ports only with the last scan of the same depth', () => {
    const balanced = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', [8081, 9090]);
    const id = historyIdentity(balanced);
    const first = recordHosts(empty(), [balanced], '2026-09-27T13:00:00Z', 'standard');

    const fast = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', [80]);
    const afterFast = recordHosts(first, [fast], '2026-09-27T14:00:00Z', 'quick');
    expect(afterFast.hosts[id]).toMatchObject({
      lastPortsByProfile: { standard: [8081, 9090], quick: [80] },
      openedPorts: [],
      noLongerFoundPorts: []
    });
    expect(historyNotesFor(afterFast, fast)).toBe(
      `First seen ${formatLongDate('2026-09-27T13:00:00Z')}; seen 2 times.`
    );

    const balancedAgain = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', [8081]);
    const final = recordHosts(afterFast, [balancedAgain], '2026-09-27T15:00:00Z', 'standard');
    expect(final.hosts[id]).toMatchObject({
      lastPortsByProfile: { standard: [8081], quick: [80] },
      openedPorts: [],
      noLongerFoundPorts: [9090]
    });
    expect(historyNotesFor(final, balancedAgain)).toContain(
      'no longer found 9090.'
    );
  });

  it('counts a scan with extra ports as seen without calling those ports opened or gone', () => {
    const nas = (ports: number[]) => host('192.168.1.20', 'AA:BB:CC:DD:EE:20', ports);
    const id = historyIdentity(nas([]));
    const first = recordHosts(empty(), [nas([80, 443])], '2026-09-27T13:00:00Z', 'standard');
    const extra = recordHosts(first, [nas([80, 443, 8123])], '2026-09-28T13:00:00Z', 'standard', false);
    expect(extra.hosts[id]).toMatchObject({
      seenCount: 2,
      openedPorts: [],
      noLongerFoundPorts: [],
      lastPortsByProfile: { standard: [80, 443] }
    });
    const after = recordHosts(extra, [nas([80, 443])], '2026-09-29T13:00:00Z', 'standard');
    expect(after.hosts[id]).toMatchObject({ seenCount: 3, openedPorts: [], noLongerFoundPorts: [] });
  });

  it('keeps hosts behind one repeater separate and remembers the shared MAC', () => {
    const shared = '02:11:22:33:44:55';
    const h31 = host('192.168.1.31', shared, [80]);
    const h32 = host('192.168.1.32', shared, [80]);
    const h33 = host('192.168.1.33', shared, [80]);
    const first = recordHosts(empty(), [h31, h32, h33], '2026-09-27T13:00:00Z', 'standard');

    expect(first.sharedMacs).toEqual(['mac:02:11:22:33:44:55']);
    expect(Object.keys(first.hosts).sort()).toEqual([
      'ip:192.168.1.31',
      'ip:192.168.1.32',
      'ip:192.168.1.33'
    ]);
    for (const id of Object.keys(first.hosts)) {
      expect(first.hosts[id]).toMatchObject({
        seenCount: 1,
        openedPorts: [],
        noLongerFoundPorts: []
      });
    }

    const second = recordHosts(first, [h31, h32, h33], '2026-09-28T13:00:00Z', 'standard');
    expect(second.sharedMacs).toEqual(['mac:02:11:22:33:44:55']);
    for (const id of Object.keys(second.hosts)) {
      expect(second.hosts[id]).toMatchObject({
        seenCount: 2,
        openedPorts: [],
        noLongerFoundPorts: []
      });
    }
  });

  it('retires a shared MAC even if an address entry already exists', () => {
    const first = host('192.168.1.31', '02:11:22:33:44:55');
    const second = host('192.168.1.32', '02:11:22:33:44:55');
    const byAddress = recordHosts(empty(), [host(first.ip)], '2026-09-26T13:00:00Z', 'standard');
    const single = recordHosts(byAddress, [first], '2026-09-27T13:00:00Z', 'standard');
    const shared = recordHosts(single, [first, second], '2026-09-28T13:00:00Z', 'standard');
    expect(shared.hosts[historyIdentity(first)]).toBeUndefined();
    expect(shared.hosts['ip:192.168.1.31']?.seenCount).toBe(2);
  });

  it('applies the history limit when loading an oversized document', () => {
    const entry = recordHosts(empty(), [host('10.0.0.1')], '2026-09-27T13:00:00Z', 'standard');
    const hosts = Object.fromEntries(Array.from({ length: 501 }, (_, i) => {
      const lastIp = `10.0.${Math.floor(i / 256)}.${i % 256}`;
      return [`ip:${lastIp}`, { ...entry.hosts['ip:10.0.0.1'], lastIp }];
    }));
    expect(Object.keys(parseHistoryDocument({ ...entry, hosts }).hosts)).toHaveLength(500);
  });

  it('labels address-only entries as addresses, not devices', () => {
    const anonymous = host('192.168.1.10', null, [80]);
    const withMac = host('192.168.1.20', 'AA:BB:CC:DD:EE:20', [80]);
    const document = recordHosts(empty(), [anonymous, withMac], '2026-09-27T13:00:00Z', 'standard');

    expect(historyNotesFor(document, anonymous)).toBe(
      `This address was first seen ${formatLongDate('2026-09-27T13:00:00Z')}; seen once.`
    );
    expect(historyNotesFor(document, withMac)).toBe(
      `First seen ${formatLongDate('2026-09-27T13:00:00Z')}; seen once.`
    );
  });

  it('keeps entries for hosts that were not in the next scan', () => {
    const printer = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', [80]);
    const first = recordHosts(empty(), [printer], '2026-09-27T13:00:00Z', 'standard');
    const second = recordHosts(empty(), [host('192.168.1.10')], '2026-09-28T13:00:00Z', 'standard');
    const third = recordHosts(first, [host('192.168.1.10')], '2026-09-28T13:00:00Z', 'standard');

    expect(second.hosts[historyIdentity(printer)]).toBeUndefined();
    expect(third.hosts[historyIdentity(printer)]).toMatchObject({ seenCount: 1 });
  });

  it('keys locally administered MAC addresses as device identities', () => {
    const phone = host('192.168.1.40', '5A:12:34:56:78:9A');
    expect(historyIdentity(phone)).toBe('mac:5A:12:34:56:78:9A');
    expect(historyIdentity(host('192.168.1.40'))).toBe('ip:192.168.1.40');
  });

  it('shows at most 12 changed ports per kind and stores only what the note shows plus counts', () => {
    const printer = host('192.168.1.31', 'AA:BB:CC:DD:EE:31');
    const id = historyIdentity(printer);
    const start = recordHosts(empty(), [printer], '2026-09-27T13:00:00Z', 'standard');
    const widePorts = Array.from({ length: 100 }, (_, index) => 8000 + index);
    const wide = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', widePorts);
    const opened = recordHosts(start, [wide], '2026-09-28T13:00:00Z', 'standard');

    expect(opened.hosts[id]).toMatchObject({
      openedPorts: widePorts.slice(0, 12),
      openedPortsCount: 100,
      noLongerFoundPorts: [],
      noLongerFoundPortsCount: 0
    });
    expect(opened.hosts[id]!.openedPorts).toHaveLength(12);
    expect(opened.hosts[id]!.lastPortsByProfile.standard).toHaveLength(100);
    expect(historyNotesFor(opened, wide)).toContain(
      'Ports changed since the previous scan: opened 8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009, 8010, 8011 and 88 more.'
    );

    const closed = recordHosts(opened, [printer], '2026-09-29T13:00:00Z', 'standard');
    expect(closed.hosts[id]).toMatchObject({
      openedPorts: [],
      openedPortsCount: 0,
      noLongerFoundPorts: widePorts.slice(0, 12),
      noLongerFoundPortsCount: 100
    });
    expect(historyNotesFor(closed, printer)).toContain(
      'no longer found 8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009, 8010, 8011 and 88 more.'
    );

    const oneMore = host(
      '192.168.1.31',
      'AA:BB:CC:DD:EE:31',
      Array.from({ length: 13 }, (_, index) => index + 1)
    );
    const singleton = recordHosts(start, [oneMore], '2026-09-28T13:00:00Z', 'standard');
    expect(singleton.hosts[id]!.openedPorts).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    expect(singleton.hosts[id]!.openedPortsCount).toBe(13);
    expect(historyNotesFor(singleton, oneMore)).toContain('opened 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 and 1 more.');
  });

  it('keeps no port list and no changes for a device with more than 500 open ports', () => {
    const printer = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', [80]);
    const id = historyIdentity(printer);
    const before = recordHosts(empty(), [printer], '2026-09-27T13:00:00Z', 'standard');
    const manyPorts = Array.from({ length: 501 }, (_, index) => index + 1);
    const many = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', manyPorts);
    const big = recordHosts(before, [many], '2026-09-28T13:00:00Z', 'standard');

    expect(big.hosts[id]).toMatchObject({
      seenCount: 2,
      lastPortsByProfile: {},
      openedPorts: [],
      openedPortsCount: 0,
      noLongerFoundPorts: [],
      noLongerFoundPortsCount: 0
    });
    expect(big.hosts[id]!.lastPortsByProfile).toEqual({});
    expect(historyNotesFor(big, many)).not.toContain('Ports changed');

    const small = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', [22, 80]);
    const after = recordHosts(big, [small], '2026-09-29T13:00:00Z', 'standard');
    expect(after.hosts[id]).toMatchObject({
      lastPortsByProfile: { standard: [22, 80] },
      openedPorts: [],
      openedPortsCount: 0,
      noLongerFoundPorts: [],
      noLongerFoundPortsCount: 0
    });
    expect(historyNotesFor(after, small)).not.toContain('Ports changed');

    const later = recordHosts(after, [printer], '2026-09-30T13:00:00Z', 'standard');
    expect(historyNotesFor(later, printer)).toContain('no longer found 22.');
  });

  it('ignores non-identity host keys such as __proto__', () => {
    const entry = {
      firstSeen: '2026-09-27T13:00:00Z',
      lastSeen: '2026-09-27T13:00:00Z',
      lastIp: '192.168.1.1',
      seenCount: 1,
      lastPortsByProfile: {},
      openedPorts: [],
      noLongerFoundPorts: []
    };
    const parsed = parseHistoryDocument(
      JSON.parse(
        JSON.stringify({
          version: 1,
          lastScanAt: null,
          sharedMacs: [],
          hosts: {
            ['__proto__']: entry,
            constructor: entry,
            'mac:aa:bb:cc:dd:ee:01': entry,
            'mac:AA-BB-CC-DD-EE-01': entry,
            'mac:AA:BB:CC:DD:EE:01': { ...entry, lastIp: '192.168.1.2' },
            'ip:192.168.1.2/24': entry,
            'ip:192.168.1.2': { ...entry, lastIp: '192.168.1.3' }
          }
        })
      )
    );

    expect(Object.getPrototypeOf(parsed.hosts)).toBe(Object.prototype);
    expect(Object.keys(parsed.hosts).sort()).toEqual(['ip:192.168.1.2', 'mac:AA:BB:CC:DD:EE:01']);
    expect(parsed.hosts['mac:AA:BB:CC:DD:EE:01']!.lastIp).toBe('192.168.1.2');
    expect(parsed.hosts['ip:192.168.1.2']!.lastIp).toBe('192.168.1.3');
  });

  it('drops malformed stored entries without throwing and reads missing sharedMacs', () => {
    const parsed = parseHistoryDocument({
      version: 1,
      lastScanAt: '2026-09-27T13:00:00Z',
      hosts: {
        'mac:AA:BB:CC:DD:EE:01': {
          firstSeen: '2026-09-27T13:00:00Z',
          lastSeen: '2026-09-27T13:00:00Z',
          lastIp: '192.168.1.1',
          seenCount: 2,
          lastPortsByProfile: { standard: [80, 'bad', 99999], quick: 'nope' },
          openedPorts: null,
          noLongerFoundPorts: [22]
        },
        'mac:AA:BB:CC:DD:EE:02': { firstSeen: 7, lastSeen: 'x' },
        'ip:192.168.1.2': {
          firstSeen: '2026-09-27T13:00:00Z',
          lastSeen: '2026-09-27T13:00:00Z',
          lastIp: '192.168.1.2',
          seenCount: 1,
          lastPortsByProfile: {
            standard: Array.from({ length: 501 }, (_, index) => index + 1),
            quick: [80]
          },
          openedPorts: Array.from({ length: 20 }, (_, index) => 1000 + index),
          noLongerFoundPorts: [22, 23]
        },
        broken: 'not an object'
      },
      sharedMacs: ['mac:02:11:22:33:44:55', 'ip:192.168.1.1', 7]
    });

    expect(parsed.sharedMacs).toEqual(['mac:02:11:22:33:44:55']);
    expect(Object.keys(parsed.hosts).sort()).toEqual(['ip:192.168.1.2', 'mac:AA:BB:CC:DD:EE:01']);
    expect(parsed.hosts['mac:AA:BB:CC:DD:EE:01']).toMatchObject({
      lastPortsByProfile: { standard: [80] },
      openedPorts: [],
      openedPortsCount: 0,
      noLongerFoundPorts: [22],
      noLongerFoundPortsCount: 1
    });
    expect(parsed.hosts['ip:192.168.1.2']).toMatchObject({
      lastPortsByProfile: { quick: [80] },
      openedPorts: Array.from({ length: 12 }, (_, index) => 1000 + index),
      openedPortsCount: 20,
      noLongerFoundPorts: [22, 23],
      noLongerFoundPortsCount: 2
    });
    expect(parseHistoryDocument('garbage')).toEqual(empty());
    const older = parseHistoryDocument({ version: 1, lastScanAt: null, hosts: {} });
    expect(older.sharedMacs).toEqual([]);
  });

  it('loads a stored document of the previous shape at start without breaking', async () => {
    localStorage.setItem(
      HOST_HISTORY_STORAGE_KEY,
      JSON.stringify({
        version: 1,
        lastScanAt: '2026-09-27T13:00:00Z',
        hosts: {
          'ip:192.168.1.31': {
            firstSeen: '2026-09-27T13:00:00Z',
            lastSeen: '2026-09-27T13:00:00Z',
            lastIp: '192.168.1.31',
            seenCount: 2,
            lastPortsByProfile: { standard: [80, 631] },
            openedPorts: Array.from({ length: 30 }, (_, index) => 8000 + index),
            noLongerFoundPorts: []
          }
        }
      })
    );
    vi.resetModules();
    const loaded = await import('./hostHistory');
    const entry = get(loaded.hostHistory).hosts['ip:192.168.1.31']!;
    expect(entry.openedPorts).toHaveLength(12);
    expect(entry.openedPortsCount).toBe(30);
    expect(entry.noLongerFoundPorts).toEqual([]);
    expect(entry.noLongerFoundPortsCount).toBe(0);
    const printer = host('192.168.1.31', null, [80, 631]);
    expect(loaded.historyNotesFor(get(loaded.hostHistory), printer)).toContain(
      'opened 8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009, 8010, 8011 and 18 more.'
    );
  });

  it('does not replace a newer scan with an older timestamp', () => {
    const printer = host('192.168.1.31', 'AA:BB:CC:DD:EE:31');
    const newer = recordHosts(empty(), [printer], '2026-09-28T13:00:00Z', 'standard');
    expect(newer.lastScanAt).toBe('2026-09-28T13:00:00Z');
    const older = recordHosts(newer, [printer], '2026-09-27T13:00:00Z', 'standard');
    expect(older.lastScanAt).toBe('2026-09-28T13:00:00Z');
  });

  it('records a scan, reloads the module and finds the entry again', async () => {
    const printer = host('192.168.1.31', 'AA:BB:CC:DD:EE:31', [80]);
    const id = historyIdentity(printer);
    expect(recordCompletedScan([printer], '2026-09-27T13:00:00Z', 'standard')).toBe(true);
    expect(recordCompletedScan([printer], '2026-09-27T13:00:00Z', 'standard')).toBe(false);

    vi.resetModules();
    const reloaded = await import('./hostHistory');
    expect(get(reloaded.hostHistory).hosts[id]).toMatchObject({
      seenCount: 1,
      lastIp: '192.168.1.31'
    });

    reloaded.clearHostHistory();
    vi.resetModules();
    const cleared = await import('./hostHistory');
    expect(get(cleared.hostHistory).hosts).toEqual({});
    expect(localStorage.getItem(HOST_HISTORY_STORAGE_KEY)).toContain('"hosts":{}');
  });
});
