// Display labels shared by the host list and the Find field, so that
// searching for what a row shows (its Kind or Vendor text) finds it.
// Pure over a Host; the host model builds its columns from these.

import type { Host } from '#lib/types.ts';
import { EMPTY_VALUE, normalizeDisplayText, shortVendorName } from './format.ts';
import { isPrivateMac } from './mac.ts';

/** Kind column: the device type, else the OS guess, else the model
 * guess (normalized); "Unknown" when fingerprinted without any, "--"
 * without a fingerprint. */
export function hostKindLabel(host: Host): string {
  const fp = host.fingerprint;
  if (!fp) return EMPTY_VALUE;
  return normalizeDisplayText(fp.device_type || fp.os_guess || fp.model_guess || '') || 'Unknown';
}

/** Vendor column: the short vendor name, else "Private address" (a
 * locally administered MAC), else "Unknown"; "--" without a
 * fingerprint. */
export function hostVendorLabel(host: Host): string {
  const fp = host.fingerprint;
  if (!fp) return EMPTY_VALUE;

  const raw = fp.vendor || fp.manufacturer;
  const short = raw ? shortVendorName(normalizeDisplayText(raw)) : '';
  if (short) return short;
  return isPrivateMac(fp.mac_address) ? 'Private address' : 'Unknown';
}

/** The full vendor name for the inspector: vendor, else manufacturer,
 * else "Private address", else "Unknown". */
export function hostVendorFullLabel(host: Host): string {
  const fp = host.fingerprint;
  return fp?.vendor || fp?.manufacturer || (isPrivateMac(fp?.mac_address) ? 'Private address' : 'Unknown');
}
