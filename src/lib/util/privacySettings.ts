import { writable } from 'svelte/store';
import { readString, writeString } from './storage';

export const LOOK_UP_MAKERS_ONLINE_KEY = 'lantenna.lookUpMakersOnline';
export const CHECK_UPDATES_AUTOMATICALLY_KEY = 'lantenna.checkUpdatesAutomatically';

// Only a missing update setting opts in. An unreadable or corrupt preference
// might mask an opt-out, so keep both services offline in that case.
export const lookUpMakersOnline = writable(readString(LOOK_UP_MAKERS_ONLINE_KEY) === 'on');
const updates = readString(CHECK_UPDATES_AUTOMATICALLY_KEY, 'off');
export const checkUpdatesAutomatically = writable(updates === null || updates === 'on');

export function setLookUpMakersOnline(enabled: boolean): boolean {
  lookUpMakersOnline.set(enabled);
  return writeString(LOOK_UP_MAKERS_ONLINE_KEY, enabled ? 'on' : 'off');
}

export function setCheckUpdatesAutomatically(enabled: boolean): boolean {
  checkUpdatesAutomatically.set(enabled);
  return writeString(CHECK_UPDATES_AUTOMATICALLY_KEY, enabled ? 'on' : 'off');
}
