// Hosts kept after a custom-range scan: known hosts outside the scanned
// target that this scan did not find and that are not stale favorites.
// A kept host whose normalised MAC belongs to a host found by this scan
// has moved and is dropped, unless the previous list already had that MAC
// at two or more addresses (one device with several addresses).

import type { Host } from '#lib/types.ts';
import { normalizeMac } from './deviceIdentity';

export { normalizeMac };

function macOf(host: Host): string | null {
  return normalizeMac(host.fingerprint?.mac_address);
}

export function keepCustomScanHosts(
  previousHosts: readonly Host[],
  scannedHosts: readonly Host[],
  targetIps: ReadonlySet<string>,
  staleFavoriteIps: ReadonlySet<string>
): Host[] {
  const scannedIps = new Set(scannedHosts.map((host) => host.ip));
  const scannedMacs = new Set<string>();
  for (const host of scannedHosts) {
    const mac = macOf(host);
    if (mac !== null) scannedMacs.add(mac);
  }

  const previousMacIps = new Map<string, Set<string>>();
  for (const host of previousHosts) {
    const mac = macOf(host);
    if (mac === null) continue;
    let ips = previousMacIps.get(mac);
    if (!ips) {
      ips = new Set();
      previousMacIps.set(mac, ips);
    }
    ips.add(host.ip);
  }

  const kept: Host[] = [];
  for (const host of previousHosts) {
    if (targetIps.has(host.ip) || scannedIps.has(host.ip) || staleFavoriteIps.has(host.ip)) continue;
    const mac = macOf(host);
    if (mac !== null && scannedMacs.has(mac) && (previousMacIps.get(mac)?.size ?? 0) < 2) continue;
    kept.push(host);
  }
  return kept;
}
