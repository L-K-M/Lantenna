import { describe, expect, it } from 'vitest';
import type { Host } from '#lib/types.ts';
import {
  identityForHost,
  ipIdentity,
  isIdentityKey,
  migrateLegacyRecords,
  normalizeMac,
  reconcileRecords,
  sanitizeHostSnapshot
} from './deviceIdentity';

function host(ip: string, mac: string | null = null, name: string | null = null): Host {
  return {
    ip,
    name,
    reachable: true,
    open_ports: [],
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
            sources: ['arp-table'],
            notes: [],
            discovered_services: [],
            last_updated: '2026-09-27T13:00:00Z'
          }
  };
}

describe('normalizeMac', () => {
  it('uppercases and pads colon and dash separated addresses', () => {
    expect(normalizeMac('aa-bb-cc-00-11-22')).toBe('AA:BB:CC:00:11:22');
    expect(normalizeMac('a:b:c:0:1:2')).toBe('0A:0B:0C:00:01:02');
  });

  it('accepts locally administered addresses used by phones and VMs', () => {
    expect(normalizeMac('5A:12:34:56:78:9A')).toBe('5A:12:34:56:78:9A');
    expect(normalizeMac('02:42:AC:11:00:02')).toBe('02:42:AC:11:00:02');
  });

  it('rejects broadcast, multicast, all-zero and malformed addresses', () => {
    expect(normalizeMac('FF:FF:FF:FF:FF:FF')).toBeNull();
    expect(normalizeMac('01:00:5E:00:00:01')).toBeNull();
    expect(normalizeMac('00:00:00:00:00:00')).toBeNull();
    expect(normalizeMac('AA:BB:CC:00:11')).toBeNull();
    expect(normalizeMac('not-a-mac')).toBeNull();
    expect(normalizeMac(null)).toBeNull();
  });
});

describe('identity keys', () => {
  it('uses a normalised MAC when present, else the IP', () => {
    expect(identityForHost(host('192.168.1.20', 'aa:bb:cc:dd:ee:ff'))).toBe('mac:AA:BB:CC:DD:EE:FF');
    expect(identityForHost(host('192.168.1.20', '5A:12:34:56:78:9A'))).toBe('mac:5A:12:34:56:78:9A');
    expect(identityForHost(host('192.168.1.20'), '192.168.1.20')).toBe('ip:192.168.1.20');
  });

  it('validates identity keys', () => {
    expect(isIdentityKey('mac:AA:BB:CC:DD:EE:FF')).toBe(true);
    expect(isIdentityKey('ip:192.168.1.20')).toBe(true);
    expect(isIdentityKey('mac:aa:bb:cc:dd:ee:ff')).toBe(false);
    expect(isIdentityKey('mac:FF:FF:FF:FF:FF:FF')).toBe(false);
    expect(isIdentityKey('ip:999.1.1.1')).toBe(false);
    expect(isIdentityKey('192.168.1.20')).toBe(false);
  });
});

describe('stored snapshots', () => {
  it('accepts a valid Host and rejects shapes that would break the list', () => {
    const valid = host('192.168.1.31', 'AA:BB:CC:DD:EE:FF', 'printer');
    expect(sanitizeHostSnapshot(JSON.parse(JSON.stringify(valid)), '192.168.1.31')).toEqual(valid);

    const noPorts = { ...valid, open_ports: 'bad' };
    expect(sanitizeHostSnapshot(noPorts, '192.168.1.31')).toBeNull();

    const badPort = { ...valid, open_ports: [{ port: -1, state: 'open', service: null, banner: null }] };
    expect(sanitizeHostSnapshot(badPort, '192.168.1.31')).toBeNull();

    const badFingerprint = { ...valid, fingerprint: { ...valid.fingerprint, sources: 'nope' } };
    // Missing arrays become empty lists instead of crashing later code.
    const sanitized = sanitizeHostSnapshot(badFingerprint, '192.168.1.31');
    expect(sanitized?.fingerprint?.sources).toEqual([]);

    expect(sanitizeHostSnapshot('a string', '192.168.1.31')).toBeNull();
    expect(sanitizeHostSnapshot({ ...valid, reachable: 'yes' }, '192.168.1.31')).toBeNull();
  });
});

describe('legacy migration', () => {
  it('migrates the IP-keyed values of version 1.1.0, using snapshot MACs when known', () => {
    const printer = host('192.168.1.31', 'AA:BB:CC:DD:EE:31');
    const records = migrateLegacyRecords({
      favoriteIps: ['192.168.1.31', '192.168.1.61'],
      favoriteHosts: {
        '192.168.1.31': printer,
        '192.168.1.61': { ...host('192.168.1.61'), open_ports: 'corrupt' },
        '192.168.1.99': host('192.168.1.99')
      },
      hiddenIps: ['192.168.1.101'],
      customNames: { '192.168.1.31': 'Office Printer', '192.168.1.101': 'TV' }
    });

    expect(records.favoriteIds).toEqual(['ip:192.168.1.61', 'mac:AA:BB:CC:DD:EE:31']);
    expect(records.hiddenIds).toEqual(['ip:192.168.1.101']);
    expect(records.customNames).toEqual({
      'ip:192.168.1.101': 'TV',
      'mac:AA:BB:CC:DD:EE:31': 'Office Printer'
    });
    expect(records.favoriteSnapshots['mac:AA:BB:CC:DD:EE:31']).toEqual(printer);
    expect(records.favoriteSnapshots['ip:192.168.1.61']).toBeUndefined();
  });

  it('keeps IP identities when no snapshot or MAC proves the device', () => {
    const records = migrateLegacyRecords({
      favoriteIps: ['192.168.1.5'],
      favoriteHosts: {},
      hiddenIps: ['192.168.1.6'],
      customNames: { '192.168.1.7': 'Laptop' }
    });

    expect(records.favoriteIds).toEqual(['ip:192.168.1.5']);
    expect(records.hiddenIds).toEqual(['ip:192.168.1.6']);
    expect(records.customNames['ip:192.168.1.7']).toBe('Laptop');
  });
});

describe('reconcileRecords', () => {
  it('follows a device to its new address after a DHCP swap', () => {
    const nas = host('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
    const phone = host('192.168.1.20', 'AA:BB:CC:DD:EE:20', 'phone');
    const first = reconcileRecords(
      {
        favoriteIds: [identityForHost(nas)],
        hiddenIds: [identityForHost(nas)],
        customNames: { [identityForHost(nas)]: 'NAS' },
        favoriteSnapshots: { [identityForHost(nas)]: nas },
        lastKnownIps: { [identityForHost(nas)]: nas.ip }
      },
      [nas, phone]
    );

    expect(first.favoriteIps).toEqual(['192.168.1.10']);

    const movedNas = { ...nas, ip: '192.168.1.20' };
    const movedPhone = { ...phone, ip: '192.168.1.10' };
    const second = reconcileRecords(first.records, [movedPhone, movedNas]);

    expect(second.favoriteIps).toEqual(['192.168.1.20']);
    expect(second.hiddenIps).toEqual(['192.168.1.20']);
    expect(second.customNames).toEqual({ '192.168.1.20': 'NAS' });
    expect(second.staleFavoriteIps).toEqual([]);
  });

  it('promotes an IP identity to the MAC once a present host reveals it', () => {
    const anonymous = host('192.168.1.30');
    const records = {
      favoriteIds: [ipIdentity('192.168.1.30')],
      hiddenIds: [],
      customNames: { [ipIdentity('192.168.1.30')]: 'Rack' },
      favoriteSnapshots: { [ipIdentity('192.168.1.30')]: anonymous },
      lastKnownIps: { [ipIdentity('192.168.1.30')]: '192.168.1.30' }
    };

    const result = reconcileRecords(records, [host('192.168.1.30', 'AA:BB:CC:DD:EE:30')]);

    expect(result.records.favoriteIds).toEqual(['mac:AA:BB:CC:DD:EE:30']);
    expect(result.records.customNames).toEqual({ 'mac:AA:BB:CC:DD:EE:30': 'Rack' });
    expect(result.favoriteIps).toEqual(['192.168.1.30']);
    expect(result.customNames).toEqual({ '192.168.1.30': 'Rack' });
  });

  it('shows a stale favorite at its last address but not hidden/custom labels on the new occupant', () => {
    const nas = host('192.168.1.10', 'AA:BB:CC:DD:EE:10', 'nas');
    const phone = host('192.168.1.10', 'AA:BB:CC:DD:EE:20', 'phone');
    const id = identityForHost(nas);
    const result = reconcileRecords(
      {
        favoriteIds: [id],
        hiddenIds: [id],
        customNames: { [id]: 'NAS' },
        favoriteSnapshots: { [id]: nas },
        lastKnownIps: { [id]: '192.168.1.10' }
      },
      [phone]
    );

    // The favorite's address is occupied by the phone: no stale row at the
    // phone's address, and none of the NAS's labels attach to it.
    expect(result.hosts.map((item) => item.ip)).toEqual(['192.168.1.10']);
    expect(result.favoriteIps).toEqual([]);
    expect(result.hiddenIps).toEqual([]);
    expect(result.customNames).toEqual({});

    const free = reconcileRecords(result.records, []);
    expect(free.staleFavoriteIps).toEqual(['192.168.1.10']);
    expect(free.customNames).toEqual({ '192.168.1.10': 'NAS' });
  });

  it('moves a locally administered MAC identity across addresses too', () => {
    const phone = host('192.168.1.40', '5A:12:34:56:78:9A', 'phone');
    const id = identityForHost(phone);
    expect(id).toBe('mac:5A:12:34:56:78:9A');
    const first = reconcileRecords(
      {
        favoriteIds: [id],
        hiddenIds: [],
        customNames: { [id]: 'My Phone' },
        favoriteSnapshots: { [id]: phone },
        lastKnownIps: { [id]: phone.ip }
      },
      [phone]
    );

    const moved = { ...phone, ip: '192.168.1.77' };
    const second = reconcileRecords(first.records, [moved]);
    expect(second.favoriteIps).toEqual(['192.168.1.77']);
    expect(second.customNames).toEqual({ '192.168.1.77': 'My Phone' });
  });
});
