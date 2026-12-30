import { expect, it } from 'vitest';
import { COLUMN_IDS } from './columns';
import {
  CHECK_UPDATES_AUTOMATICALLY_BALLOON,
  LOOK_UP_MAKERS_BALLOON,
  columnBalloon,
  openBalloon,
  scanBalloon,
  showHiddenBalloon,
  wakeBalloon
} from './balloonTexts';
import { cmdName } from './platform';

it('adds the dimmed note only for its own reason', () => {
  expect(wakeBalloon(null)).not.toContain('Not available');
  expect(wakeBalloon('noMac')).toMatch(/\n\nNot available because this host’s MAC address is unknown\.$/);
  expect(openBalloon('noTarget')).toMatch(/offers no service Lantenna can open\.$/);
  expect(showHiddenBalloon('noneHidden')).toMatch(/no hosts are hidden\.$/);
});

it('names the platform’s command key and follows the scan state', () => {
  expect(scanBalloon('idle')).toContain(`Keyboard: ${cmdName}-R.`);
  expect(scanBalloon('stop')).toMatch(/^Stop button\n\n/);
  expect(scanBalloon('stop')).toContain(`${cmdName}-period`);
  expect(scanBalloon('noInterface')).toContain('no network interface');
});

it('describes every column header', () => {
  for (const id of COLUMN_IDS) expect(columnBalloon(id)).toMatch(/ column\n\nClick here to /);
  expect(columnBalloon('ip')).toContain('sort the list by IP address.');
  expect(columnBalloon('favorite')).toMatch(/^Favorites column/);
});

it('says what the privacy check items send and to whom', () => {
  expect(LOOK_UP_MAKERS_BALLOON).toContain('sends the first half of each hardware address to maclookup.app');
  expect(LOOK_UP_MAKERS_BALLOON).toContain('Randomised (private) addresses are never sent');
  expect(LOOK_UP_MAKERS_BALLOON).toContain('Fingerbank');
  expect(CHECK_UPDATES_AUTOMATICALLY_BALLOON).toContain('asks github.com once a day');
  expect(CHECK_UPDATES_AUTOMATICALLY_BALLOON).toContain('no request');
});
