import type { HostRow } from './hostModel';
import { formatRelativeTime, normalizeDisplayText, normalizeSpaces } from '#lib/util/format.ts';

const HOST_LIST_HEADER = ['Name', 'IP Address', 'Status', 'Kind', 'Vendor', 'Ports', 'Last Seen'];

/** A value for a one-cell-per-line export: tabs and line breaks would
 * break the table's shape, and device names are untrusted. */
function oneLine(text: string): string {
  return text.replace(/[\t\r\n]+/g, ' ');
}

/** A cell a spreadsheet would otherwise evaluate as a formula (a device
 * can name itself `=HYPERLINK(...)`): an apostrophe makes it text.
 * "No value" (`--`) is left alone. */
function spreadsheetText(text: string): string {
  const value = oneLine(text);
  if (value === '--') return value;
  return /^[=+\-@]/.test(value.trimStart()) ? `'${value}` : value;
}

/** Every open port number, ascending and unique: unlike the list's
 * six-plus-"N" cell, an export is complete. */
function fullPorts(row: HostRow): string {
  const ports = Array.from(new Set(row.host.open_ports.map((port) => port.port))).sort((a, b) => a - b);
  return ports.join(', ');
}

function tsvCells(row: HostRow, now: number): string[] {
  return [
    row.listName,
    row.ip,
    row.status,
    row.kind,
    row.vendor,
    fullPorts(row),
    normalizeSpaces(formatRelativeTime(row.host.last_seen, now))
  ].map(spreadsheetText);
}

/** Edit > Copy Host List: the listed rows in display order as
 * tab-separated text, the cells as the list shows them except that
 * every open port is included. */
export function hostListTsv(rows: readonly HostRow[], now: number): string {
  const lines = [HOST_LIST_HEADER.join('\t'), ...rows.map((row) => tsvCells(row, now).join('\t'))];
  return lines.join('\n');
}

function csvCell(value: string): string {
  const text = spreadsheetText(value);
  return /[",]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

/** Edit > Copy Host List as CSV: RFC 4180-style CSV with the same
 * columns as the text export. Last Seen is the stored ISO 8601 time, so
 * a spreadsheet keeps the exact moment. */
export function hostListCsv(rows: readonly HostRow[]): string {
  const lines = [
    HOST_LIST_HEADER.map(csvCell).join(','),
    ...rows.map((row) =>
      [
        row.listName,
        row.ip,
        row.status,
        row.kind,
        row.vendor,
        fullPorts(row),
        row.host.last_seen || ''
      ]
        .map(csvCell)
        .join(',')
    )
  ];
  return lines.join('\r\n');
}

function jsonName(row: HostRow): string | null {
  const name = row.customName ?? row.host.name ?? '';
  return name.trim() === '' ? null : name;
}

function jsonKind(row: HostRow): string | null {
  const fp = row.host.fingerprint;
  if (!fp) return null;
  return normalizeDisplayText(fp.device_type || fp.os_guess || fp.model_guess || '') || null;
}

function jsonVendor(row: HostRow): string | null {
  const fp = row.host.fingerprint;
  const raw = fp?.vendor || fp?.manufacturer || '';
  return normalizeDisplayText(raw) || null;
}

/** Edit > Copy Host List as JSON: a readable snapshot with the fields
 * the list shows plus the MAC address and each port's service and
 * banner, so scripts and spreadsheets need not parse the text view. */
export function hostListJson(rows: readonly HostRow[], now: number): string {
  const hosts = rows.map((row) => ({
    name: jsonName(row),
    ip: row.ip,
    status: row.status || null,
    kind: jsonKind(row),
    vendor: jsonVendor(row),
    mac: row.host.fingerprint?.mac_address ?? null,
    ports: row.host.open_ports.map((port) => ({
      port: port.port,
      service: port.service,
      banner: port.banner
    })),
    lastSeen: row.host.last_seen || null
  }));

  return JSON.stringify({ generatedAt: new Date(now).toISOString(), hosts }, null, 2);
}

export interface SurveyMeta {
  /** ISO 8601 time the report was made. */
  readonly generatedAt: string;
  readonly interfaceName: string | null;
  readonly addresses?: string;
  readonly retained?: boolean;
  readonly subnet: string | null;
  /** When the displayed scan finished, or null if none is recorded. */
  readonly lastScanAt: string | null;
  readonly cancelled: boolean;
}

const HTML_ESCAPES: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;'
};

/** Escape untrusted device text for HTML. Device names, vendors and
 * banners can contain anything, so every interpolation goes through
 * this. */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => HTML_ESCAPES[character] ?? character);
}

function htmlCell(value: string): string {
  return escapeHtml(oneLine(value));
}

function surveyTime(iso: string | null): string {
  if (!iso) return '--';
  const timestamp = Date.parse(iso);
  if (Number.isNaN(timestamp)) return '--';

  const date = new Date(timestamp);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function htmlDate(iso: string | null): string {
  return htmlCell(surveyTime(iso));
}

const RULE = '='.repeat(78);

/** A standalone, print-friendly version of the current list. It is a
 * plain document with no scripts or external resources: the sheet is
 * centered on screen and fills the page with repeated table headers and
 * rows that avoid page breaks when printed. */
export function networkSurveyHtml(rows: readonly HostRow[], meta: SurveyMeta): string {
  const interfaceLine =
    meta.interfaceName !== null && meta.subnet !== null
      ? `${meta.interfaceName} (${meta.subnet})`
      : meta.interfaceName ?? meta.subnet ?? '--';
  const generated = htmlDate(meta.generatedAt);
  const lastScan = meta.lastScanAt ? `${htmlDate(meta.lastScanAt)}${meta.cancelled ? ' (stopped early)' : ''}` : '--';

  const bodyRows = rows
    .map((row) => {
      const ports = fullPorts(row) || '--';
      return [
        '<tr>',
        `<td>${htmlCell(row.listName)}</td>`,
        `<td>${htmlCell(row.ip)}</td>`,
        `<td>${htmlCell(row.status || '--')}</td>`,
        `<td>${htmlCell(row.kind)}</td>`,
        `<td>${htmlCell(row.vendor)}</td>`,
        `<td>${htmlCell(ports)}</td>`,
        `<td>${htmlDate(row.host.last_seen || null)}</td>`,
        '</tr>'
      ].join('');
    })
    .join('\n      ');

  const headers = HOST_LIST_HEADER.map((title) => `<th scope="col">${escapeHtml(title)}</th>`).join('');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lantenna Network Survey</title>
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 32px 16px;
    background: #e8e8e8;
    color: #000;
    font: 13px/1.45 "Courier New", Courier, monospace;
  }
  .sheet {
    max-width: 960px;
    margin: 0 auto;
    padding: 32px;
    background: #fff;
    border: 1px solid #000;
    box-shadow: 4px 4px 0 #888;
  }
  h1 {
    margin: 0 0 6px;
    font-size: 18px;
    letter-spacing: 0.12em;
  }
  .rule {
    overflow: hidden;
    white-space: pre;
    font-size: 12px;
    line-height: 1.2;
  }
  .meta {
    padding: 10px 0;
  }
  .meta div {
    overflow-wrap: anywhere;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    table-layout: fixed;
    margin-top: 16px;
    font-size: 11px;
  }
  th, td {
    padding: 4px 4px;
    text-align: left;
    vertical-align: top;
    overflow-wrap: anywhere;
  }
  th {
    border-bottom: 1px solid #000;
    font-size: 10px;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    white-space: nowrap;
  }
  td {
    border-bottom: 1px solid #ddd;
  }
  td:nth-child(2), td:nth-child(3), td:nth-child(7) {
    white-space: nowrap;
  }
  .foot {
    margin-top: 12px;
    color: #555;
    font-size: 11px;
  }
  @media print {
    @page { margin: 14mm; }
    body {
      padding: 0;
      background: #fff;
      font-size: 10pt;
    }
    .sheet {
      max-width: none;
      margin: 0;
      padding: 0;
      border: 0;
      box-shadow: none;
    }
    table { font-size: 8pt; }
    thead { display: table-header-group; }
    tr { break-inside: avoid; }
  }
</style>
</head>
<body>
<article class="sheet">
  <h1>LANTENNA NETWORK SURVEY</h1>
  <div class="rule">${RULE}</div>
  <div class="meta">
    <div>Network: ${htmlCell(interfaceLine)}</div>
    ${meta.addresses ? `<div>Addresses: ${htmlCell(meta.addresses)}</div>` : ''}
    ${meta.retained ? '<div>Includes hosts from earlier scans.</div>' : ''}
    <div>Generated: ${generated}</div>
    <div>Last scan: ${lastScan}</div>
    <div>Hosts: ${rows.length}</div>
  </div>
  <div class="rule">${RULE}</div>
  <table>
    <colgroup>
      <col style="width: 18%">
      <col style="width: 13%">
      <col style="width: 8%">
      <col style="width: 16%">
      <col style="width: 12%">
      <col style="width: 18%">
      <col style="width: 15%">
    </colgroup>
    <thead><tr>${headers}</tr></thead>
    <tbody>
      ${bodyRows}
    </tbody>
  </table>
  <div class="rule">${RULE}</div>
  <div class="foot">Made with Lantenna. Host names, vendors and banners come from the devices on the network.</div>
</article>
</body>
</html>
`;
}
