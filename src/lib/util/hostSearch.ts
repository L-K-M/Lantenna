import type { Host } from '#lib/types.ts';
import { EMPTY_VALUE } from './format.ts';
import { hostKindLabel, hostVendorLabel } from './hostLabels.ts';

function searchableText(host: Host, customName: string): string {
  const fp = host.fingerprint;
  const mac = fp?.mac_address || '';
  const kind = hostKindLabel(host);
  const vendor = hostVendorLabel(host);

  return [
    host.ip,
    host.name,
    customName,
    // The Name cell says "Unknown" when neither name exists.
    customName || host.name ? '' : 'Unknown',
    fp?.vendor,
    fp?.manufacturer,
    kind === EMPTY_VALUE ? '' : kind,
    vendor === EMPTY_VALUE ? '' : vendor,
    fp?.model_guess,
    fp?.device_type,
    fp?.os_guess,
    mac,
    mac.replace(/[:-]/g, ''),
    ...(fp?.discovered_services || []),
    ...host.open_ports.map((port) => port.service)
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
}

/**
 * Whether a host matches the filter box. Every whitespace-separated term must
 * match something the row shows: the address, a name, the short or full
 * vendor, kind or OS, model, MAC (with or without separators), a service
 * name, or an open port number. So "apple ssh" finds Apple devices with
 * SSH, "22" finds port 22 as well as addresses containing 22, and the
 * displayed labels ("MSI", "Private address", "Unknown") are searchable too.
 */
export function hostMatchesQuery(host: Host, customName: string, query: string): boolean {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) {
    return true;
  }

  const text = searchableText(host, customName);
  const ports = new Set(host.open_ports.map((port) => String(port.port)));

  return terms.every((term) => ports.has(term) || text.includes(term));
}
