import type { Host } from '#lib/types.ts';
import { EMPTY_VALUE } from './format.ts';
import { hostKindLabel, hostVendorLabel } from './hostLabels.ts';

const PORT_WORDS: ReadonlySet<string> = new Set(['port', 'ports']);
const PORT_TERM = /^ports?:(\d+)$/;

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
 * name, or an open port number.
 *
 * `port:22` or `ports:22` asks for an open port 22 exactly. A bare `port` or
 * `ports` beside other terms is ignored, so "port 22" works like "22"; on
 * its own it matches hosts with at least one open port.
 */
export function hostMatchesQuery(host: Host, customName: string, query: string): boolean {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) {
    return true;
  }

  const text = searchableText(host, customName);
  const ports = new Set(host.open_ports.map((port) => String(port.port)));
  const onlyPortWords = terms.every((term) => PORT_WORDS.has(term));

  return terms.every((term) => {
    if (PORT_WORDS.has(term)) {
      return onlyPortWords ? host.open_ports.length > 0 : true;
    }

    const port = PORT_TERM.exec(term);
    if (port) {
      return ports.has(String(Number(port[1])));
    }

    return ports.has(term) || text.includes(term);
  });
}
