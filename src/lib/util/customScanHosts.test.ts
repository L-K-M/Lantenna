import { describe, expect, it } from 'vitest';
import type { Host } from '#lib/types.ts';
import { keepCustomScanHosts } from './customScanHosts.ts';

function host(ip: string, mac: string | null = null): Host {
  return {
    ip,
    name: null,
    reachable: true,
    open_ports: [],
    last_seen: '',
    fingerprint:
      mac === null
        ? null
        : {
            mac_address: mac,
            oui: null,
            vendor: null,
            manufacturer: null,
            model_guess: null,
            device_type: null,
            os_guess: null,
            confidence: 50,
            sources: [],
            notes: [],
            discovered_services: [],
            last_updated: ''
          }
  };
}

const target = new Set(['192.168.1.10', '192.168.1.11', '192.168.1.12']);

describe('keepCustomScanHosts', () => {
  it('drops a kept host whose normalised MAC moved to an address this scan found', () => {
    const previous = [host('192.168.1.57', 'aa-bb-cc-dd-ee-ff')];
    const scanned = [host('192.168.1.12', 'AA:BB:CC:DD:EE:FF')];
    expect(keepCustomScanHosts(previous, scanned, target, new Set()).map((h) => h.ip)).toEqual([]);
  });

  it('keeps both rows when the previous list already had that MAC at two addresses', () => {
    const previous = [
      host('192.168.1.57', 'AA:BB:CC:DD:EE:FF'),
      host('192.168.1.58', 'aa:bb:cc:dd:ee:ff')
    ];
    const scanned = [host('192.168.1.12', 'AA:BB:CC:DD:EE:FF')];
    expect(keepCustomScanHosts(previous, scanned, target, new Set()).map((h) => h.ip)).toEqual([
      '192.168.1.57',
      '192.168.1.58'
    ]);
  });

  it('keeps a host with no MAC address', () => {
    const previous = [host('192.168.1.57', null)];
    const scanned = [host('192.168.1.12', 'AA:BB:CC:DD:EE:FF')];
    expect(keepCustomScanHosts(previous, scanned, target, new Set()).map((h) => h.ip)).toEqual([
      '192.168.1.57'
    ]);
  });

  it('does not keep stale favorite rows or rows inside the target', () => {
    const previous = [host('192.168.1.57'), host('192.168.1.11')];
    expect(
      keepCustomScanHosts(previous, [], target, new Set(['192.168.1.57'])).map((h) => h.ip)
    ).toEqual([]);
  });
});
