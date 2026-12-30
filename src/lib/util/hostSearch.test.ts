import { describe, expect, it } from 'vitest';
import { makeFingerprint, makeHost, makePorts } from '../../test/hosts.ts';
import { hostMatchesQuery } from './hostSearch.ts';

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

describe('host search', () => {
  it('matches raw fields as before', () => {
    expect(matching('brother')).toEqual(['10.0.0.31']);
    expect(matching('apple ssh')).toEqual([]);
    expect(matching('office ipp')).toEqual(['10.0.0.31']);
    expect(matching('7a2f4c910be3')).toEqual(['10.0.0.77']);
    expect(matching('rdp')).toEqual(['10.0.0.45']);
    expect(matching('22')).toEqual(['10.0.0.1']);
    expect(matching('   ')).toEqual(['10.0.0.31', '10.0.0.45', '10.0.0.77', '10.0.0.1']);
  });

  it('finds hosts by the Vendor and Kind text the list shows', () => {
    expect(matching('msi')).toEqual(['10.0.0.45']);
    expect(matching('private address')).toEqual(['10.0.0.77']);
    expect(matching('printer')).toEqual(['10.0.0.31']);
  });

  it('finds unidentified hosts by Unknown', () => {
    expect(matching('unknown')).toEqual(['10.0.0.77']);
  });

  it('finds hosts by exact port with port: or ports:', () => {
    expect(matching('port:22')).toEqual(['10.0.0.1']);
    expect(matching('ports:631')).toEqual(['10.0.0.31']);
    expect(matching('port:3389')).toEqual(['10.0.0.45']);
    expect(matching('port:022')).toEqual(['10.0.0.1']);
    expect(matching('port:9999')).toEqual([]);
    expect(matching('port:22 port:631')).toEqual([]);
    expect(matching('port:22 port:80')).toEqual(['10.0.0.1']);
  });

  it('ignores the word port beside another term, as the Find tips suggest', () => {
    expect(matching('port 22')).toEqual(matching('22'));
    expect(matching('ports 9100')).toEqual(['10.0.0.31']);
  });

  it('matches hosts with any open port for a bare port or ports', () => {
    expect(matching('port')).toEqual(['10.0.0.31', '10.0.0.45', '10.0.0.1']);
    expect(matching('ports')).toEqual(['10.0.0.31', '10.0.0.45', '10.0.0.1']);
    expect(matching('port port')).toEqual(['10.0.0.31', '10.0.0.45', '10.0.0.1']);
  });
});
