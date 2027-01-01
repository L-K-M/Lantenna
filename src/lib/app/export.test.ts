import { describe, expect, it } from 'vitest';
import { fingerprint, host, hostRow } from '#lib/components/hostRow.fixture.ts';
import { makePorts } from '../../test/hosts';
import { escapeHtml, hostListCsv, hostListJson, hostListTsv, networkSurveyHtml } from './export';

const NOW = Date.parse('2026-09-27T15:42:00Z');

const rich = hostRow(
  host({
    ip: '192.168.1.50',
    name: 'lab-host.local',
    last_seen: '2026-09-27T13:42:00Z',
    open_ports: makePorts(21, 22, 23, 80, 443, 445, 631, 9100),
    fingerprint: fingerprint({
      vendor: 'Acme, Inc.',
      manufacturer: null,
      device_type: 'Linux server',
      os_guess: null,
      model_guess: null,
      mac_address: '30:05:5C:12:34:56'
    })
  }),
  { customName: 'A, "quoted" host', status: 'New', kind: 'Linux server', vendor: 'Acme, Inc.' }
);

const quiet = hostRow(
  host({ ip: '192.168.1.77', name: null, last_seen: '', open_ports: [], fingerprint: null }),
  {
    customName: null,
    listName: 'Unknown',
    kind: '--',
    vendor: '--',
    status: ''
  }
);

describe('hostListTsv', () => {
  it('writes every open port, not the list cell’s six-plus-N summary', () => {
    const text = hostListTsv([rich], NOW);
    expect(text.split('\n')).toEqual([
      'Name\tIP Address\tStatus\tKind\tVendor\tPorts\tLast Seen',
      'A, "quoted" host\t192.168.1.50\tNew\tLinux server\tAcme, Inc.\t21, 22, 23, 80, 443, 445, 631, 9100\t2 h ago'
    ]);
  });

  it('flattens tabs and line breaks from device text', () => {
    const messy = hostRow(host({ ip: '192.168.1.2', name: 'line\nbreak\tname' }));
    expect(hostListTsv([messy], NOW).split('\n')[1]).toContain('line break name');
  });

  it('protects formulas after flattening leading whitespace in a device name', () => {
    const row = hostRow(host({ ip: '192.168.1.5' }), { listName: '\t =1+1' });
    expect(hostListTsv([row], NOW).split('\n')[1].split('\t')[0]).toBe("'  =1+1");
    expect(hostListCsv([row]).split('\r\n')[1].split(',')[0]).toBe("'  =1+1");
  });

  it('prefixes a cell that starts like a spreadsheet formula', () => {
    for (const name of ['=SUM(A1)', '+1+1', '-1+1', '@SUM(A1)']) {
      const row = hostRow(host({ ip: '192.168.1.5', name }), { listName: name });
      const tsv = hostListTsv([row], NOW).split('\n')[1];
      expect(tsv.split('\t')[0], name).toBe(`'${name}`);
      const csv = hostListCsv([row]).split('\r\n')[1];
      expect(csv.split(',')[0], name).toBe(`'${name}`);
    }
  });
});

describe('hostListCsv', () => {
  it('quotes commas and quotes, and keeps the exact last-seen time', () => {
    const lines = hostListCsv([rich, quiet]).split('\r\n');
    expect(lines).toEqual([
      'Name,IP Address,Status,Kind,Vendor,Ports,Last Seen',
      '"A, ""quoted"" host",192.168.1.50,New,Linux server,"Acme, Inc.","21, 22, 23, 80, 443, 445, 631, 9100",2026-09-27T13:42:00Z',
      'Unknown,192.168.1.77,,--,--,,'
    ]);
  });

  it('keeps each host on one line even with line breaks in a name', () => {
    const messy = hostRow(host({ ip: '192.168.1.2', name: 'two\nlines' }));
    expect(hostListCsv([messy]).split('\r\n')).toHaveLength(2);
  });

  it('prefixes a cell that starts like a spreadsheet formula, keeping --', () => {
    for (const name of ['=SUM(A1)', '+1+1', '-1+1', '@SUM(A1)']) {
      const row = hostRow(host({ ip: '192.168.1.5', name }), { listName: name });
      expect(hostListCsv([row]).split('\r\n')[1].split(',')[0], name).toBe(`'${name}`);
    }
    expect(hostListCsv([quiet]).split('\r\n')[1]).toBe('Unknown,192.168.1.77,,--,--,,');
  });
});

describe('hostListJson', () => {
  it('contains the list fields plus ports and MAC', () => {
    const parsed = JSON.parse(hostListJson([rich, quiet], NOW));
    expect(parsed.generatedAt).toBe(new Date(NOW).toISOString());
    expect(parsed.hosts).toHaveLength(2);
    expect(parsed.hosts[0]).toMatchObject({
      name: 'A, "quoted" host',
      ip: '192.168.1.50',
      status: 'New',
      kind: 'Linux server',
      vendor: 'Acme, Inc.',
      mac: '30:05:5C:12:34:56',
      lastSeen: '2026-09-27T13:42:00Z'
    });
    expect(parsed.hosts[0].ports).toHaveLength(8);
    expect(parsed.hosts[0].ports[0]).toEqual({ port: 21, service: null, banner: null });
    expect(parsed.hosts[1]).toMatchObject({
      name: null,
      kind: null,
      vendor: null,
      status: null,
      lastSeen: null,
      ports: []
    });
  });

  it('keeps a device that is really called Unknown as a string', () => {
    const literal = hostRow(
      host({
        ip: '192.168.1.99',
        name: 'Unknown',
        fingerprint: fingerprint({
          vendor: 'Unknown',
          manufacturer: null,
          device_type: 'Unknown',
          os_guess: null,
          model_guess: null
        })
      })
    );
    const parsed = JSON.parse(hostListJson([literal], NOW));
    expect(parsed.hosts[0]).toMatchObject({ name: 'Unknown', kind: 'Unknown', vendor: 'Unknown' });
  });
});

describe('networkSurveyHtml', () => {
  const meta = {
    generatedAt: new Date(NOW).toISOString(),
    interfaceName: 'en0',
    subnet: '192.168.1.0/24',
    lastScanAt: '2026-09-27T13:42:00Z',
    cancelled: false
  };

  it('is a printable page with all hosts and every port', () => {
    const html = networkSurveyHtml([rich, quiet], meta);
    expect(html.startsWith('<!doctype html>')).toBe(true);
    expect(html).toContain('@media print');
    expect(html).toContain('en0 (192.168.1.0/24)');
    expect(html).toContain('21, 22, 23, 80, 443, 445, 631, 9100');
    expect(html).toContain('A, &quot;quoted&quot; host');
    expect(html).toContain('192.168.1.77');
  });

  it('escapes device text anywhere it appears in the page', () => {
    const hostile = hostRow(
      host({ ip: '192.168.1.66', name: '<script>alert(1)</script>', last_seen: '' }),
      { listName: '<script>alert(1)</script>', vendor: '& Co.', kind: '<b>Kind</b>' }
    );
    const html = networkSurveyHtml([hostile], meta);
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).not.toContain('<b>Kind</b>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('&amp; Co.');
    expect(html).toContain('&lt;b&gt;Kind&lt;/b&gt;');
    expect(escapeHtml(`<&>"'`)).toBe('&lt;&amp;&gt;&quot;&#39;');
  });
});
