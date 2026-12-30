import { describe, expect, it } from 'vitest';
import { makeHost, makePorts } from '../../test/hosts';
import { hostCautions } from './hostSecurity';

const cautions = (...ports: (number | [number, string])[]) =>
  hostCautions(makeHost('10.0.0.1', { open_ports: makePorts(...ports) }));

describe('hostCautions', () => {
  it('finds services worth a look from their port numbers', () => {
    expect(cautions(23, 21, 2375, 6379, 27017, 9200, 5900, 3389).map((c) => c.id)).toEqual([
      'ftp',
      'telnet',
      'docker',
      'rdp',
      'vnc',
      'redis',
      'elasticsearch',
      'mongodb'
    ]);
    expect(cautions(23)[0]).toEqual({
      id: 'telnet',
      title: 'Telnet',
      detail: 'Telnet sends passwords in the clear.'
    });
  });

  it('also recognizes the service names on unusual ports', () => {
    expect(cautions([2323, 'telnet'], [2121, 'ftp'], [2375, 'docker']).map((c) => c.id)).toEqual([
      'ftp',
      'telnet',
      'docker'
    ]);
    expect(cautions([6379, 'redis'], [27017, 'mongodb'], [9200, 'elasticsearch']).map((c) => c.id)).toEqual([
      'redis',
      'elasticsearch',
      'mongodb'
    ]);
    expect(cautions([5900, 'vnc'], [3389, 'rdp']).map((c) => c.id)).toEqual(['rdp', 'vnc']);
  });

  it('does not flag ordinary or TLS-protected services', () => {
    expect(cautions(22, 80, 443, 445, 631, 3306, 5432, 2376, 8443)).toEqual([]);
    expect(cautions([20, 'ftp-data'])).toEqual([]);
    expect(cautions()).toEqual([]);
  });

  it('mentions each service once and orders hints by port', () => {
    expect(cautions(5901, [6380, 'redis'], 23, [6379, 'redis']).map((c) => c.id)).toEqual([
      'telnet',
      'vnc',
      'redis'
    ]);
  });
});
