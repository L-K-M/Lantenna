// User choices for what leaves the computer: online maker lookups and the
// automatic update check. Both default to on as before; turning one off
// stops its network requests. Choices live in localStorage through
// storage.ts, which never throws, so an unavailable or full store falls
// back to the default and an older version simply ignores the keys.

import { writable } from 'svelte/store';
import { readString, writeString } from './storage';

export const LOOK_UP_MAKERS_ONLINE_KEY = 'lantenna.lookUpMakersOnline';
export const CHECK_UPDATES_AUTOMATICALLY_KEY = 'lantenna.checkUpdatesAutomatically';

function readChoice(key: string): boolean {
  // Absent, unreadable or unknown values mean the historical default: on.
  return readString(key) !== 'off';
}

function writeChoice(key: string, enabled: boolean): void {
  writeString(key, enabled ? 'on' : 'off');
}

export const lookUpMakersOnline = writable<boolean>(readChoice(LOOK_UP_MAKERS_ONLINE_KEY));
export const checkUpdatesAutomatically = writable<boolean>(
  readChoice(CHECK_UPDATES_AUTOMATICALLY_KEY)
);

export function setLookUpMakersOnline(enabled: boolean): void {
  writeChoice(LOOK_UP_MAKERS_ONLINE_KEY, enabled);
  lookUpMakersOnline.set(enabled);
}

export function setCheckUpdatesAutomatically(enabled: boolean): void {
  writeChoice(CHECK_UPDATES_AUTOMATICALLY_KEY, enabled);
  checkUpdatesAutomatically.set(enabled);
}
