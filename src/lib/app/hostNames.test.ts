import { expect, it } from 'vitest';
import type { Host } from '#lib/types.ts';
import { customNameFor, detectedNameSource, iconName, knownName, listName, nameSourceLabel } from './hostNames';

function host(name: string | null): Host {
  return { ip: '192.168.1.31', name, reachable: true, open_ports: [], last_seen: '', fingerprint: null };
}

it('reads a custom name only when it has text', () => {
  const names = { '192.168.1.31': '  Office Printer ', '192.168.1.32': '   ' };

  expect(customNameFor(names, '192.168.1.31')).toBe('Office Printer');
  expect(customNameFor(names, '192.168.1.32')).toBeNull();
  expect(customNameFor(names, '192.168.1.33')).toBeNull();
});

it('names hosts as the list, the icons and the menus do', () => {
  const detected = host('BRN30055C123456.local');
  const unnamed = host(null);

  expect(listName(detected, 'Printer')).toBe('Printer');
  expect(listName(detected, null)).toBe('BRN30055C123456.local');
  expect(listName(unnamed, null)).toBe('Unknown');

  expect(iconName(detected, null)).toBe('BRN30055C123456');
  expect(iconName(unnamed, null)).toBe('192.168.1.31');

  expect(knownName(detected, 'Printer')).toBe('Printer');
  expect(knownName(detected, null)).toBe('BRN30055C123456.local');
  expect(knownName(unnamed, null)).toBeNull();
});

it('always lets a name the user gave win over a detected name', () => {
  const detected = { ...host('Office Laser Printer'), name_source: 'mdns' };

  expect(listName(detected, 'Printer')).toBe('Printer');
  expect(iconName(detected, 'Printer')).toBe('Printer');
  expect(knownName(detected, 'Printer')).toBe('Printer');
});


it('shows where a detected name came from', () => {
  expect(nameSourceLabel('mdns')).toBe('mDNS');
  expect(nameSourceLabel('upnp')).toBe('UPnP');
  expect(nameSourceLabel('netbios')).toBe('NetBIOS');
  expect(nameSourceLabel('http-title')).toBe('web page title');
  expect(nameSourceLabel('reverse-dns')).toBe('reverse DNS');
  expect(nameSourceLabel(undefined)).toBeNull();

  expect(detectedNameSource({ ...host('Studio Mac'), name_source: 'mdns' })).toBe('mDNS');
  expect(detectedNameSource(host('BRN30055C123456.local'))).toBe('Unknown');
  expect(detectedNameSource(host(null))).toBe('None');
});
