// Owner: unit C (spec 8.4): the Fingerprint panel's fields, confidence
// meter and read-only sources-and-notes view (2.7).
import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/svelte';
import { fingerprint, host, hostRow } from './hostRow.fixture';
import InfoFingerprint, { confidenceLabel, confidencePercent, notesText } from './InfoFingerprint.svelte';

function value(label: string): string | null | undefined {
  return screen.getByText(`${label}:`).nextElementSibling?.textContent;
}

function notesView(): HTMLTextAreaElement {
  return screen.getByRole('textbox', { name: 'Sources and notes' }) as HTMLTextAreaElement;
}

describe('notes text', () => {
  it('lists the sources, a blank line, then one note per line', () => {
    expect(notesText(fingerprint())).toBe(
      'Sources: arp-table, mdns\n\nmDNS service: _ipp._tcp\nPrinter service detected via mDNS'
    );
    expect(notesText(fingerprint({ notes: [] }))).toBe('Sources: arp-table, mdns');
    expect(notesText(fingerprint({ sources: [] }))).toBe(
      'mDNS service: _ipp._tcp\nPrinter service detected via mDNS'
    );
  });

  it('says the host is not identified yet without a fingerprint', () => {
    expect(notesText(null)).toBe('Not identified yet.');
    expect(notesText(fingerprint({ sources: [], notes: [] }))).toBe('Not identified yet.');
  });

  it('appends host history after the fingerprint notes', () => {
    expect(notesText(fingerprint({ notes: [] }), 'First seen Sep 27, 2026, 3:00 PM; seen once.')).toBe(
      'Sources: arp-table, mdns\n\nFirst seen Sep 27, 2026, 3:00 PM; seen once.'
    );
  });

  it('rounds and bounds the confidence', () => {
    expect(confidencePercent(fingerprint({ confidence: 86.6 }))).toBe(87);
    expect(confidencePercent(fingerprint({ confidence: 140 }))).toBe(100);
    expect(confidencePercent(fingerprint({ confidence: Number.NaN }))).toBe(0);
  });

  it('describes confidence as Low, Medium or High', () => {
    expect(confidenceLabel(0)).toBe('Low');
    expect(confidenceLabel(49)).toBe('Low');
    expect(confidenceLabel(50)).toBe('Medium');
    expect(confidenceLabel(79)).toBe('Medium');
    expect(confidenceLabel(80)).toBe('High');
    expect(confidenceLabel(100)).toBe('High');
  });
});

describe('the panel', () => {
  it('shows the prompt without a selection', () => {
    render(InfoFingerprint, { props: { row: null } });
    expect(screen.getByText('Select a host to see its information.').hidden).toBe(false);
    expect((document.querySelector('.lan-body') as HTMLElement).hidden).toBe(true);
  });

  it('shows the guesses, the confidence meter and the notes', () => {
    render(InfoFingerprint, { props: { row: hostRow() } });

    expect(value('Type')).toBe('Printer');
    expect(value('OS')).toBe('Linux-like');
    expect(value('Model')).toBe('HL-L2350DW');

    const meter = screen.getByRole('meter', { name: 'Confidence' });
    expect(meter.getAttribute('aria-valuenow')).toBe('87');
    expect(meter.getAttribute('aria-valuemax')).toBe('100');
    expect(meter.getAttribute('aria-valuetext')).toBe('High');
    expect(meter.style.getPropertyValue('--osm-value')).toBe('0.87');
    expect(value('Confidence')).toBe('High');
    expect(screen.queryByText('87%')).toBeNull();

    const notes = notesView();
    expect(notes.readOnly).toBe(true);
    expect(notes.value).toBe(notesText(fingerprint()));
  });

  it.each([
    [Number.NaN, '0', 'Low'],
    [-1, '0', 'Low'],
    [140, '100', 'High']
  ] as const)('keeps the spoken and visible labels in sync for score %s', (confidence, score, label) => {
    render(InfoFingerprint, { props: { row: hostRow(host({ fingerprint: fingerprint({ confidence }) })) } });
    const meter = screen.getByRole('meter', { name: 'Confidence' });
    expect(meter.getAttribute('aria-valuenow')).toBe(score);
    expect(meter.getAttribute('aria-valuetext')).toBe(label);
    expect(value('Confidence')).toBe(label);
  });

  it('shows Medium and Low for mid and weak scores', async () => {
    const { rerender } = render(InfoFingerprint, {
      props: { row: hostRow(host({ fingerprint: fingerprint({ confidence: 64 }) })) }
    });
    expect(value('Confidence')).toBe('Medium');
    expect(screen.getByRole('meter').getAttribute('aria-valuetext')).toBe('Medium');

    await rerender({ row: hostRow(host({ fingerprint: fingerprint({ confidence: 10 }) })) });
    expect(value('Confidence')).toBe('Low');
    expect(screen.getByRole('meter').getAttribute('aria-valuetext')).toBe('Low');
  });

  it('says Unknown and n/a without a fingerprint, with no meter', () => {
    render(InfoFingerprint, { props: { row: hostRow(host({ fingerprint: null })) } });

    expect(value('Type')).toBe('Unknown');
    expect(value('OS')).toBe('Unknown');
    expect(value('Model')).toBe('Unknown');
    expect(value('Confidence')).toBe('n/a');
    expect(screen.queryByRole('meter')).toBeNull();
    expect(notesView().value).toBe('Not identified yet.');
  });

  it('follows the selection into the notes view', async () => {
    const { rerender } = render(InfoFingerprint, { props: { row: hostRow() } });
    await rerender({ row: hostRow(host({ fingerprint: fingerprint({ sources: ['arp-table'], notes: [] }) })) });
    expect(notesView().value).toBe('Sources: arp-table');
  });
});
