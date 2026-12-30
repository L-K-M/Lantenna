import type { Host } from '#lib/types.ts';

type FieldName = 'vendor' | 'kind' | 'os' | 'name' | 'mac' | 'ip' | 'service';

type QueryTerm =
  | { readonly kind: 'text'; readonly value: string }
  | { readonly kind: 'port'; readonly ranges: readonly (readonly [number, number])[] }
  | { readonly kind: 'field'; readonly field: FieldName; readonly value: string }
  | { readonly kind: 'unmatchable' };

const FIELD_ALIASES: ReadonlyMap<string, FieldName> = new Map([
  ['vendor', 'vendor'],
  ['maker', 'vendor'],
  ['manufacturer', 'vendor'],
  ['kind', 'kind'],
  ['type', 'kind'],
  ['os', 'os'],
  ['name', 'name'],
  ['host', 'name'],
  ['mac', 'mac'],
  ['oui', 'mac'],
  ['ip', 'ip'],
  ['address', 'ip'],
  ['service', 'service']
]);

const PORT_PREFIXES = new Set(['port', 'ports']);

/** `22`, `22,443`, `22-25` or `22,443-445` as inclusive port ranges, or
 * null when the value isn't a port list at all. */
function parsePortRanges(value: string): [number, number][] | null {
  const parts = value.split(',').filter((part) => part.length > 0);
  if (parts.length === 0) return null;

  const ranges: [number, number][] = [];
  for (const part of parts) {
    const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part);
    if (!match) return null;

    const start = Number(match[1]);
    const end = match[2] === undefined ? start : Number(match[2]);
    if (start < 1 || start > 65535 || end < 1 || end > 65535 || start > end) return null;
    ranges.push([start, end]);
  }

  return ranges;
}

function parseTokens(query: string): QueryTerm[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const terms: QueryTerm[] = [];

  for (let i = 0; i < words.length; i++) {
    const word = words[i];

    if (PORT_PREFIXES.has(word)) {
      const next = words[i + 1];
      const ranges = next === undefined ? null : parsePortRanges(next);
      if (ranges !== null) {
        terms.push({ kind: 'port', ranges });
        i += 1;
      }
      // A bare "port" or "ports" before something that isn't a port
      // number is a stop word, so "port 22" and "22" agree.
      continue;
    }

    const colon = word.indexOf(':');
    if (colon > 0) {
      const fieldWord = word.slice(0, colon);
      let value = word.slice(colon + 1);

      if (PORT_PREFIXES.has(fieldWord)) {
        if (value === '') {
          const next = words[i + 1];
          if (next !== undefined) {
            value = next;
            i += 1;
          }
        }
        const ranges = parsePortRanges(value);
        terms.push(ranges === null ? { kind: 'unmatchable' } : { kind: 'port', ranges });
        continue;
      }

      const field = FIELD_ALIASES.get(fieldWord);
      if (field !== undefined) {
        if (value === '' && words[i + 1] !== undefined) {
          value = words[i + 1];
          i += 1;
        }
        if (value === '') {
          terms.push({ kind: 'unmatchable' });
        } else {
          terms.push({
            kind: 'field',
            field,
            value: field === 'mac' ? value.replace(/[:-]/g, '') : value
          });
        }
        continue;
      }
    }

    terms.push({ kind: 'text', value: word });
  }

  return terms;
}

function searchableText(host: Host, customName: string): string {
  const fp = host.fingerprint;
  const mac = fp?.mac_address || '';

  return [
    host.ip,
    host.name,
    customName,
    fp?.vendor,
    fp?.manufacturer,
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

function fieldValues(host: Host, customName: string, field: FieldName): string[] {
  const fp = host.fingerprint;

  switch (field) {
    case 'vendor':
      return [fp?.vendor || '', fp?.manufacturer || ''];
    case 'kind':
      return [fp?.device_type || '', fp?.os_guess || '', fp?.model_guess || ''];
    case 'os':
      return [fp?.os_guess || ''];
    case 'name':
      return [customName, host.name || ''];
    case 'mac':
      return [(fp?.mac_address || '').replace(/[:-]/g, '')];
    case 'ip':
      return [host.ip];
    case 'service':
      return [
        ...(fp?.discovered_services || []),
        ...host.open_ports.map((port) => port.service || '')
      ];
  }
}

function termMatches(host: Host, customName: string, text: string, ports: ReadonlySet<string>, term: QueryTerm): boolean {
  switch (term.kind) {
    case 'text':
      return ports.has(term.value) || text.includes(term.value);
    case 'port':
      return host.open_ports.some((port) =>
        term.ranges.some(([start, end]) => port.port >= start && port.port <= end)
      );
    case 'field': {
      const values = fieldValues(host, customName, term.field).map((value) => value.toLowerCase());
      return values.some((value) => value.includes(term.value));
    }
    case 'unmatchable':
      return false;
  }
}

/**
 * Whether a host matches the filter box. Every whitespace-separated term must
 * match something: the address, a name, vendor, type, OS, model, MAC (with or
 * without separators), a service name (announced by the device or named on an
 * open port), or exactly an open port number. So "apple ssh" finds Apple
 * devices with SSH, and "22" finds port 22 as well as addresses containing 22.
 *
 * Qualifiers narrow a term to one field: `port:22`, `port:22,443`,
 * `port:1000-2000`, `vendor:apple`, `kind:printer`, `os:linux`, `name:nas`,
 * `mac:aa:bb` or `service:ssh` (which searches announced services as well as
 * names on open ports). A bare `port` or `ports` before a port list means the
 * same as the `port:` qualifier ("port 22"), and is otherwise ignored.
 */
export function hostMatchesQuery(host: Host, customName: string, query: string): boolean {
  const terms = parseTokens(query);
  if (terms.length === 0) {
    return true;
  }

  const text = searchableText(host, customName);
  const ports = new Set(host.open_ports.map((port) => String(port.port)));

  return terms.every((term) => termMatches(host, customName, text, ports, term));
}
