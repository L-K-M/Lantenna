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
    const seen = { method: 'tcp', port: 443 } as const;
    expect(sanitizeHostSnapshot({ ...valid, discovered_via: seen }, '192.168.1.31')).toEqual({ ...valid, discovered_via: seen });
    expect(sanitizeHostSnapshot({ ...valid, discovered_via: { method: 'guess' } }, '192.168.1.31')).toEqual(valid);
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

  it('does not merge two old entries whose snapshots share one MAC', () => {
    const shared = '02:11:22:33:44:55';
    const a = host('192.168.1.31', shared);
    const c = host('192.168.1.33', shared);
    const records = migrateLegacyRecords({
      favoriteIps: ['192.168.1.31', '192.168.1.33'],
      favoriteHosts: { '192.168.1.31': a, '192.168.1.33': c },
      hiddenIps: ['192.168.1.33'],
      customNames: { '192.168.1.31': 'Printer', '192.168.1.32': 'Living Room TV' }
    });

    expect(records.favoriteIds).toEqual(['ip:192.168.1.31', 'ip:192.168.1.33']);
    expect(records.customNames).toEqual({
      'ip:192.168.1.31': 'Printer',
      'ip:192.168.1.32': 'Living Room TV'
    });

    const result = reconcileRecords(records, [a, host('192.168.1.32', shared), c]);
    expect(result.favoriteIps).toEqual(['192.168.1.31', '192.168.1.33']);
    expect(result.hiddenIps).toEqual(['192.168.1.33']);
    expect(result.customNames).toEqual({
      '192.168.1.31': 'Printer',
      '192.168.1.32': 'Living Room TV'
    });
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
        lastKnownIps: { [identityForHost(nas)]: nas.ip },
        sharedMacs: []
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
      lastKnownIps: { [ipIdentity('192.168.1.30')]: '192.168.1.30' },
      sharedMacs: []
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
        lastKnownIps: { [id]: '192.168.1.10' },
        sharedMacs: []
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

  it('retires a shared MAC to address identities and remembers it', () => {
    const shared = '02:11:22:33:44:55';
    const h31 = host('192.168.1.31', shared);
    const h32 = host('192.168.1.32', shared);
    const h33 = host('192.168.1.33', shared);
    const records = migrateLegacyRecords({
      favoriteIps: ['192.168.1.31'],
      favoriteHosts: { '192.168.1.31': h31 },
      hiddenIps: ['192.168.1.33'],
      customNames: { '192.168.1.31': 'Printer', '192.168.1.32': 'Living Room TV' }
    });

    const result = reconcileRecords(records, [h31, h33, h32]);
    expect(result.favoriteIps).toEqual(['192.168.1.31']);
    expect(result.hiddenIps).toEqual(['192.168.1.33']);
    expect(result.customNames).toEqual({
      '192.168.1.31': 'Printer',
      '192.168.1.32': 'Living Room TV'
    });
    expect(result.records.sharedMacs).toEqual(['mac:02:11:22:33:44:55']);
    expect(result.records.favoriteIds).toEqual(['ip:192.168.1.31']);
    expect(result.identitiesByIp['192.168.1.31']).toBe('ip:192.168.1.31');
    expect(result.identitiesByIp['192.168.1.32']).toBe('ip:192.168.1.32');
    expect(result.identitiesByIp['192.168.1.33']).toBe('ip:192.168.1.33');
  });

  it('never merges a mac and an ip record that both hold user data', () => {
    const macId = 'mac:AA:BB:CC:DD:EE:30';
    const ipId = 'ip:192.168.1.30';
    const record = host('192.168.1.30', 'AA:BB:CC:DD:EE:30');
    const result = reconcileRecords(
      {
        favoriteIds: [macId, ipId],
        hiddenIds: [],
        customNames: { [macId]: 'Sweet Home', [ipId]: 'Old Name' },
        favoriteSnapshots: {},
        lastKnownIps: { [macId]: '192.168.1.30', [ipId]: '192.168.1.30' },
        sharedMacs: []
      },
      [record]
    );

    expect(result.identitiesByIp['192.168.1.30']).toBe(macId);
    expect(result.customNames).toEqual({ '192.168.1.30': 'Sweet Home' });
    expect(result.records.favoriteIds).toEqual([ipId, macId].sort());
    expect(result.records.customNames[ipId]).toBe('Old Name');
  });

  it('looks records up without renaming during a scan', () => {
    const record = host('192.168.1.30', 'AA:BB:CC:DD:EE:30');
    const result = reconcileRecords(
      {
        favoriteIds: ['ip:192.168.1.30'],
        hiddenIds: [],
        customNames: { 'ip:192.168.1.30': 'Rack' },
        favoriteSnapshots: {},
        lastKnownIps: { 'ip:192.168.1.30': '192.168.1.30' },
        sharedMacs: []
      },
      [record],
      { authoritative: false }
    );

    expect(result.records.favoriteIds).toEqual(['ip:192.168.1.30']);
    expect(result.identitiesByIp['192.168.1.30']).toBe('ip:192.168.1.30');
  });

  it('does not give a later repeater the labels of other devices sharing its MAC', () => {
    const shared = '02:11:22:33:44:55';
    const repeater = host('192.168.1.2', shared, 'ap');
    const h31 = host('192.168.1.31', shared);
    const h32 = host('192.168.1.32', shared);
    const id = identityForHost(repeater);
    const records = {
      favoriteIds: [id],
      hiddenIds: [],
      customNames: { [id]: 'Repeater' },
      favoriteSnapshots: { [id]: repeater },
      lastKnownIps: { [id]: '192.168.1.2' },
      sharedMacs: []
    };

    const joined = reconcileRecords(records, [repeater, h31, h32]);
    expect(joined.favoriteIps).toEqual(['192.168.1.2']);
    expect(joined.customNames).toEqual({ '192.168.1.2': 'Repeater' });
    expect(joined.identitiesByIp['192.168.1.31']).toBe('ip:192.168.1.31');
    expect(joined.identitiesByIp['192.168.1.32']).toBe('ip:192.168.1.32');

    const labeled = reconcileRecords(
      {
        ...joined.records,
        favoriteIds: [...joined.records.favoriteIds, 'ip:192.168.1.31'],
        hiddenIds: ['ip:192.168.1.32'],
        customNames: { ...joined.records.customNames, 'ip:192.168.1.31': 'Plug' },
        lastKnownIps: {
          ...joined.records.lastKnownIps,
          'ip:192.168.1.31': '192.168.1.31',
          'ip:192.168.1.32': '192.168.1.32'
        }
      },
      [repeater, h31, h32]
    );
    expect(labeled.favoriteIps).toEqual(['192.168.1.2', '192.168.1.31']);
    expect(labeled.customNames).toEqual({
      '192.168.1.2': 'Repeater',
      '192.168.1.31': 'Plug'
    });
    expect(labeled.hiddenIps).toEqual(['192.168.1.32']);

    // The plug stops sharing the repeater's MAC and shows its own.
    const own = {
      ...h31,
      fingerprint: { ...h31.fingerprint!, mac_address: 'AA:BB:CC:DD:EE:31', oui: 'AA:BB:CC' }
    };
    const left = reconcileRecords(labeled.records, [repeater, h32, own]);
    expect(left.identitiesByIp['192.168.1.31']).toBe('mac:AA:BB:CC:DD:EE:31');
    expect(left.favoriteIps).toEqual(['192.168.1.2', '192.168.1.31']);
    expect(left.customNames).toEqual({
      '192.168.1.2': 'Repeater',
      '192.168.1.31': 'Plug'
    });
    expect(left.records.favoriteIds).toContain('mac:AA:BB:CC:DD:EE:31');
    expect(left.records.favoriteIds).not.toContain('ip:192.168.1.31');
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
        lastKnownIps: { [id]: phone.ip },
        sharedMacs: []
      },
      [phone]
    );

    const moved = { ...phone, ip: '192.168.1.77' };
    const second = reconcileRecords(first.records, [moved]);
    expect(second.favoriteIps).toEqual(['192.168.1.77']);
    expect(second.customNames).toEqual({ '192.168.1.77': 'My Phone' });
  });
});
