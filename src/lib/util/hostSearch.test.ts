import { describe, expect, it } from 'vitest';
import { makeFingerprint, makeHost, makePorts } from '../../test/hosts';
import { hostMatchesQuery } from './hostSearch';

const sshHost = makeHost('192.168.1.10', {
  name: 'nas.local',
  open_ports: makePorts([22, 'ssh'], [443, 'https']),
  fingerprint: makeFingerprint({
    mac_address: 'D2:6B:19:84:3E:0F',
    vendor: 'Apple, Inc.',
    device_type: 'Laptop',
    os_guess: 'macOS'
  })
});

const printer = makeHost('192.168.1.22', {
  name: 'Office Printer.local',
  open_ports: makePorts([80, 'http'], [631, 'ipp']),
  fingerprint: makeFingerprint({
    mac_address: '00:80:77:10:20:11',
    manufacturer: 'Brother Industries, LTD.',
    device_type: 'Printer',
    os_guess: 'Windows-like'
  })
});

const speaker = makeHost('192.168.1.30', {
  name: 'speaker.local',
  open_ports: [],
  fingerprint: makeFingerprint({
    discovered_services: ['AirPlay', 'RAOP']
  })
});

const linuxServer = makeHost('10.0.0.5', {
  name: 'docker-01.lan',
  open_ports: makePorts([22, 'ssh'], [2375, 'docker'], [9200, 'elasticsearch']),
  fingerprint: makeFingerprint({
    mac_address: 'BC:24:11:6E:3F:D1',
    vendor: 'Proxmox Server Solutions GmbH',
    device_type: 'Server/Container host',
    os_guess: 'Debian Linux'
  })
});

describe('hostMatchesQuery', () => {
  it('matches a host with port 22 for “port 22” but not an address containing 22', () => {
    expect(hostMatchesQuery(sshHost, '', 'port 22')).toBe(true);
    expect(hostMatchesQuery(printer, '', 'port 22')).toBe(false);
    expect(hostMatchesQuery(printer, '', '22')).toBe(true);
  });

  it('understands port qualifiers, lists and ranges', () => {
    expect(hostMatchesQuery(sshHost, '', 'port:22')).toBe(true);
    expect(hostMatchesQuery(sshHost, '', 'ports:443')).toBe(true);
    expect(hostMatchesQuery(sshHost, '', 'port:22,443')).toBe(true);
    expect(hostMatchesQuery(sshHost, '', 'port:20-25')).toBe(true);
    expect(hostMatchesQuery(sshHost, '', 'port:23-25')).toBe(false);
    expect(hostMatchesQuery(printer, '', 'port 20-25')).toBe(false);
    expect(hostMatchesQuery(linuxServer, '', 'port 9200')).toBe(true);
    expect(hostMatchesQuery(linuxServer, '', 'port:22 9999')).toBe(false);
  });

  it('rejects malformed or out-of-range port qualifiers', () => {
    expect(hostMatchesQuery(sshHost, '', 'port:abc')).toBe(false);
    expect(hostMatchesQuery(sshHost, '', 'port:0')).toBe(false);
    expect(hostMatchesQuery(sshHost, '', 'port:70000')).toBe(false);
    expect(hostMatchesQuery(sshHost, '', 'port:443-22')).toBe(false);
  });

  it('ignores bare “port” and “ports” that are not followed by a port list', () => {
    expect(hostMatchesQuery(printer, '', 'port')).toBe(true);
    expect(hostMatchesQuery(printer, '', 'ports')).toBe(true);
    expect(hostMatchesQuery(printer, '', 'port printer')).toBe(true);
  });

  it('matches vendor and kind qualifiers only in those fields', () => {
    expect(hostMatchesQuery(sshHost, '', 'vendor:apple')).toBe(true);
    expect(hostMatchesQuery(sshHost, '', 'vendor:brother')).toBe(false);
    expect(hostMatchesQuery(printer, '', 'vendor:brother')).toBe(true);
    expect(hostMatchesQuery(printer, '', 'kind:printer')).toBe(true);
    expect(hostMatchesQuery(printer, '', 'kind:windows')).toBe(true);
    expect(hostMatchesQuery(printer, '', 'kind:laptop')).toBe(false);
    expect(hostMatchesQuery(sshHost, '', 'kind:laptop')).toBe(true);
    expect(hostMatchesQuery(sshHost, '', 'maker:proxmox')).toBe(false);
    expect(hostMatchesQuery(linuxServer, '', 'maker:proxmox')).toBe(true);
  });

  it('supports the other field qualifiers and custom names', () => {
    expect(hostMatchesQuery(sshHost, 'Basement NAS', 'name:basement')).toBe(true);
    expect(hostMatchesQuery(sshHost, 'Basement NAS', 'name:nas.local')).toBe(true);
    expect(hostMatchesQuery(sshHost, '', 'os:macos')).toBe(true);
    expect(hostMatchesQuery(sshHost, '', 'mac:d26b19')).toBe(true);
    expect(hostMatchesQuery(sshHost, '', 'mac:D2:6B:19')).toBe(true);
    expect(hostMatchesQuery(sshHost, '', 'service:ssh')).toBe(true);
    expect(hostMatchesQuery(sshHost, '', 'service:ftp')).toBe(false);
    expect(hostMatchesQuery(sshHost, '', 'ip:192.168.1.10')).toBe(true);
  });

  it('finds announced services with plain and service: searches', () => {
    expect(hostMatchesQuery(speaker, '', 'airplay')).toBe(true);
    expect(hostMatchesQuery(speaker, '', 'service:airplay')).toBe(true);
    expect(hostMatchesQuery(speaker, '', 'service:raop')).toBe(true);
    expect(hostMatchesQuery(speaker, '', 'service:ssh')).toBe(false);
    expect(hostMatchesQuery(sshHost, '', 'service:ssh')).toBe(true);
  });

  it('does not treat inherited object names as field names', () => {
    for (const query of ['constructor:x', '__proto__:x', 'toString:x', 'hasOwnProperty:y']) {
      expect(() => hostMatchesQuery(printer, '', query)).not.toThrow();
      expect(hostMatchesQuery(printer, '', query)).toBe(false);
    }
  });

  it('keeps unqualified terms matching across fields', () => {
    expect(hostMatchesQuery(sshHost, '', 'apple ssh')).toBe(true);
    expect(hostMatchesQuery(printer, '', 'brother ipp')).toBe(true);
    expect(hostMatchesQuery(linuxServer, '', 'debian docker')).toBe(true);
    expect(hostMatchesQuery(printer, '', 'apple')).toBe(false);
  });
});
