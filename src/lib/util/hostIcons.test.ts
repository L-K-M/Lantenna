import { describe, expect, it } from 'vitest';
import type { Host } from '#lib/types.ts';
import { makeFingerprint, makeHost, makePorts } from '../../test/hosts.ts';
import { getHostIcon } from './hostIcons.ts';

function kindOf(over: Partial<Host>, customName = ''): string {
  return getHostIcon(makeHost('10.0.0.1', over), customName).kind;
}

describe('device icons', () => {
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
