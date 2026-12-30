import { describe, expect, it } from 'vitest';
import { makeFingerprint, makeHost, makePorts } from '../../test/hosts';
import { getHostIcon } from './hostIcons';

function kindOf(host: Parameters<typeof getHostIcon>[0], customName = ''): string {
  return getHostIcon(host, customName).kind;
}

describe('host icons follow the evidence', () => {
  it('keeps a Mac with Screen Sharing as an Apple host', () => {
    const mac = makeHost('192.168.1.12', {
      name: 'Studio Mac',
      open_ports: makePorts(22, 445, 5900),
      fingerprint: makeFingerprint({
        vendor: 'Apple, Inc.',
        device_type: 'Apple device',
        os_guess: 'Apple OS family',
        model_guess: 'Mac (Mac16,10)'
      })
    });

    expect(kindOf(mac)).toBe('pc-mac');
  });

  it('still shows PiKVM as a KVM device', () => {
    const pikvm = makeHost('192.168.1.28', {
      name: 'pikvm.home.arpa',
      open_ports: makePorts(22, 80, 443, 5900, 623),
      fingerprint: makeFingerprint({ vendor: 'Raspberry Pi Trading Ltd' })
    });

    expect(kindOf(pikvm)).toBe('kvm');
  });

  it('shows an iOS device without iPhone in its name as mobile', () => {
    const iphone = makeHost('192.168.1.13', {
      name: 'Studio Handset',
      open_ports: makePorts(62078),
      fingerprint: makeFingerprint({
        device_type: 'Mobile device',
        os_guess: 'Apple iOS/iPadOS family'
      })
    });

    expect(kindOf(iphone)).toBe('mobile');
  });

  it('falls back to an Android icon for Android without a name hint', () => {
    const android = makeHost('192.168.1.14', {
      name: 'handset',
      fingerprint: makeFingerprint({ os_guess: 'Android 14' })
    });

    expect(kindOf(android)).toBe('mobile');
  });

  it('uses the Apple icon for a generic Apple device', () => {
    const apple = makeHost('192.168.1.40', {
      fingerprint: makeFingerprint({ vendor: 'Apple, Inc.', device_type: 'Apple device' })
    });

    expect(kindOf(apple)).toBe('pc-mac');
  });

  it('does not call the every-port trap a camera or KVM', () => {
    const trap = makeHost('192.168.1.24', {
      open_ports: makePorts(
        21, 22, 23, 53, 80, 110, 135, 139, 143, 443, 445, 515, 548, 554, 623, 631, 1883, 3389,
        5000, 5001, 5900, 7000, 8000, 8009, 8080, 8123, 8443, 9100, 32400, 62078
      )
    });

    expect(kindOf(trap)).toBe('pc-generic');
  });

  it('matches short words only as whole words', () => {
    const patriot = makeHost('192.168.1.50', {
      name: 'Patriot Server',
      fingerprint: makeFingerprint({ os_guess: 'Linux-like' })
    });
    expect(kindOf(patriot)).toBe('pc-linux');

    const activity = makeHost('192.168.1.51', {
      name: 'Activity Board',
      fingerprint: makeFingerprint({ vendor: 'Acme' })
    });
    expect(kindOf(activity)).toBe('pc-generic');
  });
});
