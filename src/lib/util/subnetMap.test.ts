import { describe, expect, it } from 'vitest';
import type { NetworkInterface } from '#lib/types.ts';
import { addressAt, hostIndex, subnetBlockFor } from './subnetMap';

function iface(ip: string, subnet: string): NetworkInterface {
  return { name: 'en0', ip, cidr: Number(subnet.split('/')[1]), subnet, host_count: 254, is_default_route: true };
}

describe('subnetBlockFor', () => {
  it('uses the /24 block around the interface address', () => {
    expect(subnetBlockFor(iface('192.168.1.23', '192.168.1.0/24'))).toEqual({
      base: '192.168.1',
      label: '192.168.1.0/24',
      note: null,
      localIp: '192.168.1.23'
    });
  });

  it('notes the interface subnet when it is larger or smaller than the /24', () => {
    expect(subnetBlockFor(iface('10.20.4.17', '10.20.0.0/16'))).toMatchObject({
      base: '10.20.4',
      label: '10.20.4.0/24',
      note: '10.20.0.0/16'
    });
    expect(subnetBlockFor(iface('192.168.1.23', '192.168.1.0/26'))?.note).toBe('192.168.1.0/26');
  });

  it('has no block without a valid interface address', () => {
    expect(subnetBlockFor(null)).toBeNull();
    expect(subnetBlockFor(iface('not-an-ip', '192.168.1.0/24'))).toBeNull();
    expect(subnetBlockFor(iface('192.168.1.999', '192.168.1.0/24'))).toBeNull();
  });
});

describe('addresses', () => {
  const block = subnetBlockFor(iface('192.168.1.23', '192.168.1.0/24'))!;

  it('puts 256 addresses in the block', () => {
    expect(addressAt(block, 0)).toBe('192.168.1.0');
    expect(addressAt(block, 23)).toBe('192.168.1.23');
    expect(addressAt(block, 255)).toBe('192.168.1.255');
  });

  it('maps addresses back to cells and ignores other subnets', () => {
    expect(hostIndex(block, '192.168.1.91')).toBe(91);
    expect(hostIndex(block, '192.168.1.255')).toBe(255);
    expect(hostIndex(block, '192.168.2.1')).toBeNull();
    expect(hostIndex(block, '192.168.1.256')).toBeNull();
    expect(hostIndex(block, '192.168.1.1x')).toBeNull();
  });
});
