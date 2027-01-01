import { describe, expect, it } from 'vitest';
import type { Host } from '#lib/types.ts';
import { makeFingerprint, makeHost, makePorts } from '../../test/hosts.ts';
import {
  ACCEPT_EVERY_PORT_MIN,
  FAST_SCAN_PORTS,
  acceptsEveryPort,
  getHostIcon,
  matchesHint
} from './hostIcons.ts';

function kindOf(over: Partial<Host>, customName = ''): string {
  return getHostIcon(makeHost('10.0.0.1', over), customName).kind;
}

describe('device icons', () => {
  it.each(['Android TV', 'Google TV', 'Chromecast'])('shows %s running Android as media', (name) => {
    expect(kindOf({ name, fingerprint: makeFingerprint({ os_guess: 'Android' }) })).toBe('media');
  });

  it('keeps the ordinary device kinds', () => {
    expect(kindOf({ name: 'Driveway-Camera', open_ports: makePorts(554) })).toBe('camera');
    expect(kindOf({ name: 'pikvm', open_ports: makePorts(5900) })).toBe('kvm');
    expect(kindOf({ open_ports: makePorts(623) })).toBe('kvm');
    expect(kindOf({ name: 'router.lan' })).toBe('router');
    expect(kindOf({ fingerprint: makeFingerprint({ device_type: 'Network appliance' }) })).toBe('router');
    expect(kindOf({ name: 'iPhone.local', open_ports: makePorts(62078) })).toBe('mobile');
    expect(kindOf({ fingerprint: makeFingerprint({ device_type: 'Printer' }) })).toBe('printer');
    expect(kindOf({ name: 'Apple-TV.local' })).toBe('media');
    expect(kindOf({ name: 'office-macbook' })).toBe('pc-mac');
    expect(kindOf({ fingerprint: makeFingerprint({ os_guess: 'Windows-like' }) })).toBe('pc-windows');
    expect(kindOf({ fingerprint: makeFingerprint({ device_type: 'NAS/Storage' }) })).toBe('server');
    expect(kindOf({ fingerprint: makeFingerprint({ device_type: 'IoT device' }) })).toBe('iot');
    expect(kindOf({ fingerprint: makeFingerprint({ os_guess: 'Ubuntu Linux' }) })).toBe('pc-linux');
    expect(kindOf({})).toBe('pc-generic');
  });

  it('does not make a Mac with Screen Sharing a KVM device', () => {
    const mac = {
      name: 'Johns-MacBook-Pro.local',
      open_ports: makePorts([5900, 'vnc'], [5901, 'vnc']),
      fingerprint: makeFingerprint({
        vendor: 'Apple, Inc.',
        device_type: 'Apple device',
        os_guess: 'Apple OS family'
      })
    };
    expect(kindOf(mac)).toBe('pc-mac');
    expect(kindOf({ ...mac, name: null })).toBe('pc-mac');
    expect(getHostIcon(makeHost('10.0.0.2', mac), 'Office Mac').kind).toBe('pc-mac');

    // VNC alone on a Linux host stays Linux, not KVM.
    expect(
      kindOf({
        name: 'desktop.linux',
        open_ports: makePorts([5900, 'vnc']),
        fingerprint: makeFingerprint({ os_guess: 'Ubuntu Linux' })
      })
    ).toBe('pc-linux');
  });

  it('recognises iOS, iPadOS and Android devices from their OS', () => {
    expect(kindOf({ fingerprint: makeFingerprint({ os_guess: 'iOS' }) })).toBe('mobile');
    expect(kindOf({ name: 'Kitchen', fingerprint: makeFingerprint({ os_guess: 'Apple iOS' }) })).toBe('mobile');
    expect(kindOf({ fingerprint: makeFingerprint({ os_guess: 'iPadOS' }) })).toBe('mobile');
    expect(kindOf({ fingerprint: makeFingerprint({ os_guess: 'Android' }) })).toBe('mobile');
    expect(kindOf({ fingerprint: makeFingerprint({ os_guess: 'Android (Linux)' }) })).toBe('mobile');
  });

  it('shows an Apple device as a Mac without a Mac-like name', () => {
    const apple = {
      fingerprint: makeFingerprint({
        vendor: 'Apple, Inc.',
        device_type: 'Apple device',
        os_guess: 'Apple OS family'
      })
    };
    expect(kindOf(apple)).toBe('pc-mac');
    expect(kindOf({ fingerprint: makeFingerprint({ os_guess: 'macOS' }) })).toBe('pc-mac');
  });

  it('keeps a name hint from making a BIOS box a mobile device', () => {
    expect(
      kindOf({ name: 'bios-server', fingerprint: makeFingerprint({ os_guess: 'Ubuntu Linux' }) })
    ).toBe('pc-linux');
  });
});

describe('hint matching', () => {
  it('matches whole words and phrases, not parts of words', () => {
    expect(matchesHint('Silo', 'ilo')).toBe(false);
    expect(matchesHint('Praxis', 'axis')).toBe(false);
    expect(matchesHint('Patriot', 'iot')).toBe(false);
    expect(matchesHint('Headphones', 'phone')).toBe(false);
    expect(matchesHint('Machine', 'mac')).toBe(false);
    expect(matchesHint('BIOS', 'ios')).toBe(false);
    expect(matchesHint('Activity Board', 'tv')).toBe(false);
    expect(matchesHint('macOS', 'mac')).toBe(false);

    expect(matchesHint('silo', 'silo')).toBe(true);
    expect(matchesHint('AXIS P3265', 'axis')).toBe(true);
    expect(matchesHint('macOS 15', 'macos')).toBe(true);
    expect(matchesHint('Wi-Fi 6', 'wi fi')).toBe(true);
  });

  it('matches a model number directly behind the hint', () => {
    expect(matchesHint('rtx1200', 'rtx')).toBe(true);
    expect(matchesHint('Deco X20', 'deco x')).toBe(true);
    expect(matchesHint('RT-AX88U', 'rt ax')).toBe(true);
    expect(matchesHint('WiFi6', 'wifi')).toBe(true);
    expect(matchesHint('iPhone15,2', 'iphone')).toBe(true);
    expect(matchesHint('MacBookPro18,3', 'macbookpro')).toBe(true);
  });

  it('applies the rule to real device names in both directions', () => {
    expect(kindOf({ name: 'Silo' })).toBe('pc-generic');
    expect(kindOf({ name: 'Praxis' })).toBe('pc-generic');
    expect(kindOf({ name: 'Patriot' })).toBe('pc-generic');
    expect(kindOf({ name: 'Headphones' })).toBe('pc-generic');
    expect(kindOf({ name: 'Activity Board' })).toBe('pc-generic');
    expect(kindOf({ fingerprint: makeFingerprint({ os_guess: 'BIOS' }) })).toBe('pc-generic');

    expect(kindOf({ name: 'AXIS-P3265' })).toBe('camera');
    expect(kindOf({ name: 'iLO5' })).toBe('kvm');
    expect(kindOf({ name: 'RT-AX88U' })).toBe('router');
    expect(kindOf({ name: 'RT-AC68U' })).toBe('router');
    expect(kindOf({ name: 'RT-BE96U' })).toBe('router');
    expect(kindOf({ name: 'Deco X20' })).toBe('router');
    expect(kindOf({ name: 'WiFi6' })).toBe('router');
    expect(kindOf({ name: 'FRITZ!Box 7590' })).toBe('router');
    expect(kindOf({ name: 'RouterOS device' })).toBe('router');
    expect(kindOf({ name: 'ShellyPlus1PM' })).toBe('iot');
    expect(kindOf({ name: 'SmartTV' })).toBe('media');
    expect(kindOf({ name: 'MacBookPro18,3' })).toBe('pc-mac');
    expect(kindOf({ fingerprint: makeFingerprint({ model_guess: 'MacBookPro18,3' }) })).toBe('pc-mac');
    expect(kindOf({ fingerprint: makeFingerprint({ os_guess: 'FreeBSD' }) })).toBe('pc-linux');
  });
});

describe('accept-every-port trap', () => {
  const quickPorts = (...ports: number[]) => makePorts(...ports);

  it('ignores port evidence only at 26 of the 29 Fast-scan ports', () => {
    expect(FAST_SCAN_PORTS).toHaveLength(29);
    expect(ACCEPT_EVERY_PORT_MIN).toBe(26);
    expect(acceptsEveryPort(makeHost('10.0.0.1', { open_ports: quickPorts(...FAST_SCAN_PORTS.slice(0, 25)) }))).toBe(false);
    expect(acceptsEveryPort(makeHost('10.0.0.1', { open_ports: quickPorts(...FAST_SCAN_PORTS.slice(0, 26)) }))).toBe(true);
  });

  it('does not mistake a real home server for a trap', () => {
    const server = makeHost('10.0.0.5', {
      open_ports: makePorts(
        [445, 'smb'],
        [5000, 'upnp/http'],
        [32400, 'plex'],
        [3306, 'mysql'],
        [6379, 'redis'],
        [1883, 'mqtt'],
        [8554, 'rtsp'],
        [9100, 'jetdirect']
      )
    });
    expect(acceptsEveryPort(server)).toBe(false);
    expect(kindOf(server)).toBe('camera'); // 8554 still counts
  });

  it('ignores every port of an accept-all host, keeping name and maker hints', () => {
    const ports = makePorts(...FAST_SCAN_PORTS, 623);
    const trap = makeHost('10.0.0.24', {
      open_ports: ports,
      fingerprint: makeFingerprint()
    });
    expect(acceptsEveryPort(trap)).toBe(true);
    expect(kindOf(trap)).toBe('pc-generic');

    expect(kindOf({ ...trap, name: 'Hallway Camera' })).toBe('camera');
    expect(
      kindOf({ ...trap, fingerprint: makeFingerprint({ vendor: 'Brother Industries, LTD.' }) })
    ).toBe('printer');
  });
});
