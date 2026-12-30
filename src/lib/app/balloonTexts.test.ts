import { expect, it } from 'vitest';
import { COLUMN_IDS } from './columns';
import { columnBalloon, openBalloon, scanBalloon, showHiddenBalloon, wakeBalloon, WINDOW_BALLOONS } from './balloonTexts';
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
  expect(scanBalloon('stopDeep')).toContain('Stops the deep scan. The ports from the last scan stay.');
  expect(scanBalloon('stopDeep')).toContain(`${cmdName}-period`);
  expect(scanBalloon('noInterface')).toContain('no network interface');
});

it('describes every window control', () => {
  const texts = Object.fromEntries(WINDOW_BALLOONS);
  expect(Object.keys(texts)).toEqual(['.osm-titlebar', '.osm-close', '.osm-zoom', '.osm-collapse', '.osm-grow']);
  expect(texts['.osm-close']).toContain(`Keyboard: ${cmdName}-W.`);
  expect(texts['.osm-zoom']).toContain('View menu as Zoom Window');
  expect(texts['.osm-collapse']).toContain('View menu as Collapse Window');
  for (const text of Object.values(texts)) expect(text).toMatch(/^[^\n]+\n\n\S/);
});

it('describes every column header', () => {
  for (const id of COLUMN_IDS) expect(columnBalloon(id)).toMatch(/ column\n\nClick here to /);
  expect(columnBalloon('ip')).toContain('sort the list by IP address.');
  expect(columnBalloon('favorite')).toMatch(/^Favorites column/);
  expect(columnBalloon('vendor')).toContain('looked up at maclookup.app, which gets the first half of the hardware address');
  expect(columnBalloon('vendor')).toContain('Look Up Makers Online turns this off');
});

