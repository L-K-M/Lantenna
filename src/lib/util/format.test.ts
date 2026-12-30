// Owner: unit D (spec 8.4). The scaffold's cases for the shared wording
// helpers; the long-date option is checked against en-US and de-CH.
import { expect, it } from 'vitest';
import {
  reachableText,
  formatClock,
  formatCount,
  formatLongDate,
  formatRelativeTime,
  formatWhen,
  normalizeSpaces,
  plural
} from './format';

const ODD_SPACES = /[  ]/;

it('counts with en-US grouping and the right noun', () => {
  expect(formatCount(2048)).toBe('2,048');
  expect(plural(1, 'host')).toBe('1 host');
  expect(plural(0, 'host')).toBe('0 hosts');
  expect(plural(4096, 'address', 'addresses')).toBe('4,096 addresses');
  expect(plural(2, 'hidden', 'hidden')).toBe('2 hidden');
});

it('replaces the spaces no Osmium strike has', () => {
  expect(normalizeSpaces('3:42 PM, today')).toBe('3:42 PM, today');
  expect(formatClock(new Date(2026, 8, 27, 15, 42))).not.toMatch(ODD_SPACES);
});

it('says when the last scan ran in local calendar days', () => {
  const now = new Date(2026, 8, 27, 0, 30);
  const at = (d: Date) => `at ${formatClock(d)}`;
  const today = new Date(2026, 8, 27, 0, 5);
  const yesterday = new Date(2026, 8, 26, 23, 59);
  const earlier = new Date(2026, 8, 25, 15, 42);
  const lastYear = new Date(2025, 8, 25, 15, 42);

  expect(formatWhen(today.toISOString(), now)).toBe(`today ${at(today)}`);
  expect(formatWhen(yesterday.toISOString(), now)).toBe(`yesterday ${at(yesterday)}`);

  const onEarlier = formatWhen(earlier.toISOString(), now);
  expect(onEarlier).toMatch(/^on .+ at /);
  expect(onEarlier.endsWith(at(earlier))).toBe(true);
  expect(onEarlier).not.toContain('2026');
  expect(formatWhen(lastYear.toISOString(), now)).toContain('2025');

  for (const text of [onEarlier, formatWhen(lastYear.toISOString(), now)]) {
    expect(text).not.toMatch(ODD_SPACES);
  }
  expect(formatWhen('not a date', now)).toBe('--');
});

it('marks unknown dates with --', () => {
  expect(formatLongDate('')).toBe('--');
  expect(formatLongDate('garbage')).toBe('--');
  expect(formatRelativeTime('', Date.now())).toBe('--');
  expect(formatRelativeTime('garbage', Date.now())).toBe('--');

  const long = formatLongDate(new Date(2026, 8, 27, 15, 42).toISOString());
  expect(long).toContain('2026');
  expect(long).not.toMatch(ODD_SPACES);
  expect(formatLongDate('garbage', { omitCurrentYear: true, now: new Date(2026, 0, 1), locale: 'en-US' })).toBe('--');
});

it('drops the current year for the narrow Last Seen, in the locale order', () => {
  const iso = new Date(2026, 11, 30, 9, 37).toISOString();
  const sameYear = new Date(2026, 5, 1, 12);

  expect(formatLongDate(iso, { omitCurrentYear: true, now: sameYear, locale: 'en-US' })).toBe('Dec 30, 9:37 AM');
  expect(formatLongDate(iso, { omitCurrentYear: true, now: sameYear, locale: 'de-CH' })).toBe('30.12., 09:37');
  expect(formatLongDate(iso, { omitCurrentYear: false, now: sameYear, locale: 'en-US' })).toBe(
    'Dec 30, 2026, 9:37 AM'
  );
  expect(formatLongDate(iso, { now: sameYear, locale: 'de-CH' })).toBe('30.12.2026, 09:37');
});

it('keeps the full date in another year even when omitting the current year', () => {
  const iso = new Date(2026, 11, 30, 9, 37).toISOString();
  const otherYear = new Date(2025, 11, 30, 9, 37);

  expect(formatLongDate(iso, { omitCurrentYear: true, now: otherYear, locale: 'en-US' })).toBe(
    'Dec 30, 2026, 9:37 AM'
  );
  expect(formatLongDate(iso, { omitCurrentYear: true, now: otherYear, locale: 'de-CH' })).toBe(
    '30.12.2026, 09:37'
  );
  expect(formatLongDate(iso, { omitCurrentYear: true, now: new Date(2026, 0, 1), locale: 'en-US' })).toBe(
    'Dec 30, 9:37 AM'
  );
});

it('words reachability and its evidence without overstating it', () => {
  const openPort = (port: number) => ({ port, state: 'open' as const, service: null, banner: null });
  const base = { reachable: true, open_ports: [] };

  expect(reachableText({ ...base, open_ports: [openPort(443)], discovered_via: { method: 'tcp', port: 443 } }, false)).toBe(
    'Yes (answered on port 443)'
  );
  expect(reachableText({ ...base, open_ports: [openPort(62078)], discovered_via: { method: 'tcp', port: 22 } }, false)).toBe(
    'Yes (answered on port 62078)'
  );
  expect(reachableText({ ...base, open_ports: [openPort(62078), openPort(80)], discovered_via: { method: 'arp' } }, false)).toBe(
    'Yes (answered on port 80)'
  );
  expect(reachableText({ ...base, discovered_via: { method: 'tcp', port: 21 } }, false)).toBe(
    'Yes (answered, but no port is open)'
  );
  expect(reachableText({ ...base, discovered_via: { method: 'tcp' } }, false)).toBe('Yes (answered, but no port is open)');
  expect(reachableText({ ...base, discovered_via: { method: 'ping' } }, false)).toBe('Yes (answered a ping)');
  expect(reachableText({ ...base, discovered_via: { method: 'arp' } }, false)).toBe('Yes (no port answered, ARP only)');
  expect(reachableText({ ...base, open_ports: [openPort(80)] }, false)).toBe('Yes');
  expect(reachableText({ ...base, reachable: false, discovered_via: { method: 'arp' } }, false)).toBe('No');
  expect(reachableText({ ...base, reachable: false, discovered_via: { method: 'arp' } }, true)).toBe(
    'No (not found in the last scan)'
  );
});
