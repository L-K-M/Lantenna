import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import { refuseStorage } from './storage.fixture';

let warn: ReturnType<typeof vi.spyOn>;
let restoreStorage: (() => void) | null = null;

beforeEach(() => {
  localStorage.clear();
  warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
});

afterEach(() => {
  restoreStorage?.();
  restoreStorage = null;
  vi.restoreAllMocks();
});

async function fresh() {
  vi.resetModules();
  return await import('./privacySettings');
}

it('requires explicit maker consent and defaults updates to on only for a missing key', async () => {
  const settings = await fresh();
  expect(get(settings.lookUpMakersOnline)).toBe(false);
  expect(get(settings.checkUpdatesAutomatically)).toBe(true);

  localStorage.setItem('lantenna.lookUpMakersOnline', 'garbage');
  localStorage.setItem('lantenna.checkUpdatesAutomatically', '');
  const again = await fresh();
  expect(get(again.lookUpMakersOnline)).toBe(false);
  expect(get(again.checkUpdatesAutomatically)).toBe(false);
});

it('does not contact either service if saved choices are unreadable', async () => {
  restoreStorage = refuseStorage({ getItem: new DOMException('denied', 'SecurityError') });
  const settings = await fresh();
  expect(get(settings.lookUpMakersOnline)).toBe(false);
  expect(get(settings.checkUpdatesAutomatically)).toBe(false);
});

it('remembers an off choice across module reloads', async () => {
  const settings = await fresh();
  settings.setLookUpMakersOnline(false);
  settings.setCheckUpdatesAutomatically(false);
  expect(localStorage.getItem('lantenna.lookUpMakersOnline')).toBe('off');
  expect(localStorage.getItem('lantenna.checkUpdatesAutomatically')).toBe('off');

  const reloaded = await fresh();
  expect(get(reloaded.lookUpMakersOnline)).toBe(false);
  expect(get(reloaded.checkUpdatesAutomatically)).toBe(false);
});

it('turns back on and warns but does not throw when storage is full', async () => {
  const settings = await fresh();
  settings.setLookUpMakersOnline(false);
  settings.setLookUpMakersOnline(true);
  expect(localStorage.getItem('lantenna.lookUpMakersOnline')).toBe('on');

  const quota = new DOMException('full', 'QuotaExceededError');
  restoreStorage = refuseStorage({ setItem: quota });
  expect(settings.setLookUpMakersOnline(false)).toBe(false);
  expect(get(settings.lookUpMakersOnline)).toBe(false);
  expect(warn).toHaveBeenCalledWith('Lantenna couldn’t save lantenna.lookUpMakersOnline:', quota);
});
