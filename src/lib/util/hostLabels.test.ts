import { describe, expect, it } from 'vitest';
import { makeFingerprint, makeHost, makePorts } from '../../test/hosts.ts';
import { hostKindLabel, hostVendorFullLabel, hostVendorLabel } from './hostLabels.ts';
import { hostMatchesQuery } from './hostSearch.ts';

describe('host labels', () => {
  it('names the Kind from type, OS or model, then Unknown or --', () => {
    expect(hostKindLabel(makeHost('10.0.0.1'))).toBe('--');
    expect(hostKindLabel(makeHost('10.0.0.1', { fingerprint: makeFingerprint() }))).toBe('Unknown');
    expect(
      hostKindLabel(makeHost('10.0.0.1', { fingerprint: makeFingerprint({ device_type: 'NAS/Storage', os_guess: 'Linux-like' }) }))
    ).toBe('NAS/Storage');
    expect(
      hostKindLabel(makeHost('10.0.0.1', { fingerprint: makeFingerprint({ os_guess: 'Linux-like', model_guess: 'DS920+' }) }))
    ).toBe('Linux-like');
    expect(
      hostKindLabel(
        makeHost('10.0.0.1', { fingerprint: makeFingerprint({ model_guess: '  HL-L2350DW\u200b ' }) })
      )
    ).toBe('HL-L2350DW');
  });

  it('names the short Vendor, with Private address and Unknown fallbacks', () => {
    const vendor = (fingerprint = null as ReturnType<typeof makeFingerprint> | null) =>
      hostVendorLabel(makeHost('10.0.0.1', { fingerprint }));

    expect(vendor(null)).toBe('--');
    expect(vendor(makeFingerprint({ vendor: 'Micro-Star INTL CO., LTD.' }))).toBe('MSI');
    expect(vendor(makeFingerprint({ manufacturer: 'Hangzhou Hikvision Digital Technology' }))).toBe('Hikvision');
    expect(vendor(makeFingerprint({ mac_address: '02:11:22:33:44:55' }))).toBe('Private address');
    expect(vendor(makeFingerprint({ mac_address: '00:11:22:33:44:55' }))).toBe('Unknown');
  });

  it('keeps the full Vendor for the inspector', () => {
    const full = (fingerprint = null as ReturnType<typeof makeFingerprint> | null) =>
      hostVendorFullLabel(makeHost('10.0.0.1', { fingerprint }));

    expect(full(null)).toBe('Unknown');
    expect(full(makeFingerprint({ vendor: 'Brother Industries, LTD.' }))).toBe('Brother Industries, LTD.');
    expect(full(makeFingerprint({ manufacturer: 'Synology Incorporated' }))).toBe('Synology Incorporated');
    expect(full(makeFingerprint({ mac_address: '02:11:22:33:44:55' }))).toBe('Private address');
  });
});

const printer = makeHost('10.0.0.31', {
  name: 'Office-Printer.local',
  open_ports: makePorts(80, [631, 'ipp'], [9100, 'jetdirect']),
  fingerprint: makeFingerprint({ vendor: 'Brother Industries, LTD.', device_type: 'Printer' })
});

const msi = makeHost('10.0.0.45', {
  name: 'DESKTOP-7Q2M4KD.lan',
  open_ports: makePorts([3389, 'rdp']),
  fingerprint: makeFingerprint({
    vendor: 'Micro-Star INTL CO., LTD.',
    device_type: 'Workstation/Server',
    os_guess: 'Windows-like'
  })
});

const privateHost = makeHost('10.0.0.77', {
  fingerprint: makeFingerprint({ mac_address: '7A:2F:4C:91:0B:E3' })
});

const router = makeHost('10.0.0.1', {
  name: 'router.lan',
  open_ports: makePorts(22, 80, [443, 'https']),
  fingerprint: makeFingerprint({ vendor: 'Ubiquiti Inc.', device_type: 'Network device' })
});

const hosts = [printer, msi, privateHost, router];

function matching(query: string): string[] {
  return hosts.filter((host) => hostMatchesQuery(host, '', query)).map((host) => host.ip);
}

describe('searching displayed labels', () => {
  it('keeps matching raw fields', () => {
    expect(matching('brother')).toEqual(['10.0.0.31']);
    expect(matching('office ipp')).toEqual(['10.0.0.31']);
    expect(matching('7a2f4c910be3')).toEqual(['10.0.0.77']);
    expect(matching('rdp')).toEqual(['10.0.0.45']);
    expect(matching('22')).toEqual(['10.0.0.1']);
    expect(matching('   ')).toEqual(['10.0.0.31', '10.0.0.45', '10.0.0.77', '10.0.0.1']);
  });

  it('finds hosts by the Vendor and Kind text the list shows', () => {
    expect(matching('msi')).toEqual(['10.0.0.45']);
    expect(matching('private address')).toEqual(['10.0.0.77']);
    expect(matching('network device')).toEqual(['10.0.0.1']);
  });

  it('finds unidentified hosts by Unknown', () => {
    expect(matching('unknown')).toEqual(['10.0.0.77']);
  });
});
