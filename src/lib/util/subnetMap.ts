import type { NetworkInterface } from '#lib/types.ts';

/** A /24 block around an interface's address, shown as a 16 x 16 map.
 * Larger subnets use the /24 that contains the interface; smaller ones
 * still show that /24 so there are always 256 cells. */
export interface SubnetBlock {
  /** First three octets, without the trailing dot ("192.168.1"). */
  readonly base: string;
  /** The block in CIDR form ("192.168.1.0/24"). */
  readonly label: string;
  /** The interface's own subnet when it differs from this /24. */
  readonly note: string | null;
  /** The interface's own address, marked on the map. */
  readonly localIp: string;
}

export function subnetBlockFor(iface: NetworkInterface | null): SubnetBlock | null {
  if (iface === null) return null;

  const octets = iface.ip.split('.').map((part) => Number(part));
  if (octets.length !== 4 || octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) {
    return null;
  }

  const base = `${octets[0]}.${octets[1]}.${octets[2]}`;
  const label = `${base}.0/24`;
  return {
    base,
    label,
    note: iface.subnet === label ? null : iface.subnet,
    localIp: iface.ip
  };
}

/** The address at 0-based cell `index` (0..255) of a /24 block. */
export function addressAt(block: SubnetBlock, index: number): string {
  return `${block.base}.${index}`;
}

/** The cell index of `ip` in `block`, or null when it is outside. */
export function hostIndex(block: SubnetBlock, ip: string): number | null {
  const prefix = `${block.base}.`;
  if (!ip.startsWith(prefix)) return null;

  const rest = ip.slice(prefix.length);
  if (!/^\d{1,3}$/.test(rest)) return null;
  const octet = Number(rest);
  return octet >= 0 && octet <= 255 ? octet : null;
}
