import type { Host, PortInfo } from '#lib/types.ts';

export type CautionId = 'telnet' | 'ftp' | 'docker' | 'redis' | 'mongodb' | 'elasticsearch' | 'vnc' | 'rdp';

export interface HostCaution {
  readonly id: CautionId;
  /** The service the hint is about, for labels and future views. */
  readonly title: string;
  /** One calm sentence describing what to check. */
  readonly detail: string;
}

function servicesOf(host: Host): PortInfo[] {
  return [...host.open_ports].sort((a, b) => a.port - b.port);
}

function matches(
  port: PortInfo,
  ports: readonly number[],
  serviceNames: readonly string[]
): boolean {
  if (ports.includes(port.port)) return true;

  const service = (port.service || '').toLowerCase();
  return serviceNames.some((name) => service === name);
}

interface CautionRule {
  readonly id: CautionId;
  readonly title: string;
  readonly detail: string;
  readonly ports: readonly number[];
  readonly services: readonly string[];
}

const RULES: readonly CautionRule[] = [
  {
    id: 'telnet',
    title: 'Telnet',
    detail: 'Telnet sends passwords in the clear.',
    ports: [23, 2323],
    services: ['telnet']
  },
  {
    id: 'ftp',
    title: 'FTP',
    detail: 'FTP sends passwords in the clear.',
    ports: [21, 2121],
    services: ['ftp']
  },
  {
    id: 'docker',
    title: 'Docker API',
    detail: 'Docker on 2375 usually needs no login.',
    ports: [2375],
    services: ['docker']
  },
  {
    id: 'redis',
    title: 'Redis',
    detail: 'Check that Redis requires a password.',
    ports: [6379],
    services: ['redis']
  },
  {
    id: 'mongodb',
    title: 'MongoDB',
    detail: 'Check that MongoDB requires a password.',
    ports: [27017],
    services: ['mongodb']
  },
  {
    id: 'elasticsearch',
    title: 'Elasticsearch',
    detail: 'Check that Elasticsearch requires a password.',
    ports: [9200],
    services: ['elasticsearch']
  },
  {
    id: 'vnc',
    title: 'Screen sharing',
    detail: 'Use a strong password for screen sharing.',
    ports: [5900, 5901, 5902],
    services: ['vnc']
  },
  {
    id: 'rdp',
    title: 'Remote Desktop',
    detail: 'Check that Remote Desktop needs a password.',
    ports: [3389],
    services: ['rdp']
  }
];

/**
 * Services on `host` that are worth a look, in ascending port order.
 * These are hints, not alarms: a service here may be perfectly fine on a
 * trusted network, but it commonly ships without a password or encryption.
 */
export function hostCautions(host: Host): HostCaution[] {
  const services = servicesOf(host);
  const found: { caution: HostCaution; port: number }[] = [];

  for (const rule of RULES) {
    const match = services.find((port) => matches(port, rule.ports, rule.services));
    if (match) {
      found.push({
        caution: { id: rule.id, title: rule.title, detail: rule.detail },
        port: match.port
      });
    }
  }

  found.sort((a, b) => a.port - b.port);
  return found.map((item) => item.caution);
}
