import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import {
  isWindowFrame,
  placeFrame,
  readWindowFrame,
  WINDOW_FRAME_KEY,
  writeWindowFrame,
  type WorkArea
} from './windowFrame';

const AREA: WorkArea = { x: 0, y: 25, w: 1440, h: 875 };
const SECOND: WorkArea = { x: 1440, y: 0, w: 1920, h: 1080 };

beforeEach(() => {
  localStorage.clear();
});

afterEach(() => {
  vi.restoreAllMocks();
});

it('accepts only finite frames with a positive size', () => {
  expect(isWindowFrame({ x: 10, y: -20, w: 1200, h: 760 })).toBe(true);
  for (const bad of [
    null,
    [],
    'frame',
    { x: 0, y: 0, w: 0, h: 760 },
    { x: 0, y: 0, w: 1200, h: -1 },
    { x: Number.NaN, y: 0, w: 1200, h: 760 },
    { x: Infinity, y: 0, w: 1200, h: 760 },
    { x: 0, y: 0, w: 1200 },
    { x: 0, y: 0, w: 1e7, h: 760 }
  ]) {
    expect(isWindowFrame(bad), JSON.stringify(bad)).toBe(false);
  }
});

it('reads and writes the stored frame, ignoring malformed values', () => {
  expect(readWindowFrame()).toBeNull();
  writeWindowFrame({ x: 100, y: 80, w: 1200, h: 760 });
  expect(readWindowFrame()).toEqual({ x: 100, y: 80, w: 1200, h: 760 });
  expect(JSON.parse(localStorage.getItem(WINDOW_FRAME_KEY)!)).toEqual({ x: 100, y: 80, w: 1200, h: 760 });

  localStorage.setItem(WINDOW_FRAME_KEY, '{"x":0,"y":0,"w":"wide","h":760}');
  expect(readWindowFrame()).toBeNull();

  localStorage.setItem(WINDOW_FRAME_KEY, '{not json');
  expect(readWindowFrame()).toBeNull();

  // Writing a malformed frame leaves the valid stored one alone.
  writeWindowFrame({ x: 100, y: 80, w: 1200, h: 760 });
  writeWindowFrame({ x: 0, y: 0, w: 0, h: 760 });
  expect(readWindowFrame()).toEqual({ x: 100, y: 80, w: 1200, h: 760 });
});

it('keeps a frame that fits inside a work area', () => {
  expect(placeFrame({ x: 100, y: 80, w: 1000, h: 700 }, [AREA], { w: 840, h: 560 })).toEqual({
    x: 100,
    y: 80,
    w: 1000,
    h: 700
  });
});

it('clamps a frame to the work area and the minimum size', () => {
  expect(placeFrame({ x: 1200, y: 900, w: 1000, h: 700 }, [AREA], { w: 840, h: 560 })).toEqual({
    x: 440,
    y: 200,
    w: 1000,
    h: 700
  });
  expect(placeFrame({ x: 100, y: 80, w: 300, h: 200 }, [AREA], { w: 840, h: 560 })).toEqual({
    x: 100,
    y: 80,
    w: 840,
    h: 560
  });
  expect(placeFrame({ x: -50, y: 0, w: 2000, h: 1000 }, [AREA], { w: 840, h: 560 })).toEqual({
    x: 0,
    y: 25,
    w: 1440,
    h: 875
  });
  // The minimum wins over a work area smaller than it.
  expect(placeFrame({ x: 0, y: 0, w: 1000, h: 700 }, [{ x: 0, y: 0, w: 600, h: 400 }], { w: 840, h: 560 })).toEqual({
    x: 0,
    y: 0,
    w: 840,
    h: 560
  });
});

it('keeps a frame on the second screen and moves a frame from a removed screen onto the nearest one', () => {
  expect(placeFrame({ x: 1600, y: 40, w: 1000, h: 700 }, [AREA, SECOND], { w: 840, h: 560 })).toEqual({
    x: 1600,
    y: 40,
    w: 1000,
    h: 700
  });

  // The second screen is gone; the frame moves into the first one.
  expect(placeFrame({ x: 3000, y: 300, w: 1000, h: 700 }, [AREA], { w: 840, h: 560 })).toEqual({
    x: 440,
    y: 200,
    w: 1000,
    h: 700
  });
});

it('returns null without any monitor', () => {
  expect(placeFrame({ x: 0, y: 0, w: 1000, h: 700 }, [], { w: 840, h: 560 })).toBeNull();
});
