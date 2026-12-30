// Owner: unit A (spec 2.10). Remembering where the window was.
//
// The saved frame is the window's outer top-left corner and inner size
// in logical pixels, the same frame the zoom box's user state keeps
// (windowManager.ts). It lives in localStorage beside the other window
// settings; the key is new in this version, so older builds ignore it.
//
// placeFrame is pure: given the saved frame, the monitors' work areas
// and the minimum size, it picks the monitor the window was on (or the
// nearest one when that screen is gone) and moves and sizes the frame
// so it is at least the minimum and stays inside that work area.

import { readJson, writeJson } from '#lib/util/storage.ts';

/** Outer top-left corner and inner size, in logical pixels. */
export interface WindowFrame {
  readonly x: number;
  readonly y: number;
  readonly w: number;
  readonly h: number;
}

/** A monitor's work area (without menu bar and task bar), logical pixels. */
export interface WorkArea {
  readonly x: number;
  readonly y: number;
  readonly w: number;
  readonly h: number;
}

export interface MinSize {
  readonly w: number;
  readonly h: number;
}

/** Where the window goes: a point inside a work area and a size. */
export interface FramePlacement {
  readonly x: number;
  readonly y: number;
  readonly w: number;
  readonly h: number;
}

export const WINDOW_FRAME_KEY = 'lantenna.windowFrame';

/** Larger than any real desktop, small enough to catch wild data. */
const MAX_COORDINATE = 100_000;
const MAX_SIZE = 100_000;

function isCoordinate(value: unknown, max: number): value is number {
  return typeof value === 'number' && Number.isFinite(value) && Math.abs(value) <= max;
}

export function isWindowFrame(value: unknown): value is WindowFrame {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const frame = value as Record<string, unknown>;
  return (
    isCoordinate(frame.x, MAX_COORDINATE) &&
    isCoordinate(frame.y, MAX_COORDINATE) &&
    isCoordinate(frame.w, MAX_SIZE) &&
    isCoordinate(frame.h, MAX_SIZE) &&
    frame.w > 0 &&
    frame.h > 0
  );
}

/** The stored frame, or null when there is none or it is malformed. */
export function readWindowFrame(): WindowFrame | null {
  const saved = readJson(WINDOW_FRAME_KEY, isWindowFrame);
  return saved ? { x: saved.x, y: saved.y, w: saved.w, h: saved.h } : null;
}

/** Store `frame`; invalid numbers are dropped rather than written. */
export function writeWindowFrame(frame: WindowFrame): void {
  if (!isWindowFrame(frame)) return;
  writeJson(WINDOW_FRAME_KEY, { x: frame.x, y: frame.y, w: frame.w, h: frame.h });
}

function overlapArea(frame: WindowFrame, area: WorkArea): number {
  const w = Math.min(frame.x + frame.w, area.x + area.w) - Math.max(frame.x, area.x);
  const h = Math.min(frame.y + frame.h, area.y + area.h) - Math.max(frame.y, area.y);
  return w > 0 && h > 0 ? w * h : 0;
}

function distanceTo(f: WindowFrame, a: WorkArea): number {
  const cx = f.x + f.w / 2;
  const cy = f.y + f.h / 2;
  const dx = cx < a.x ? a.x - cx : cx > a.x + a.w ? cx - (a.x + a.w) : 0;
  const dy = cy < a.y ? a.y - cy : cy > a.y + a.h ? cy - (a.y + a.h) : 0;
  return dx * dx + dy * dy;
}

/** The work area showing most of `frame`, or the nearest one. */
function bestArea(frame: WindowFrame, areas: readonly WorkArea[]): WorkArea {
  let best = areas[0]!;
  let bestOverlap = overlapArea(frame, best);
  if (bestOverlap > 0) {
    for (const area of areas.slice(1)) {
      const overlap = overlapArea(frame, area);
      if (overlap > bestOverlap) {
        best = area;
        bestOverlap = overlap;
      }
    }
    return best;
  }

  let bestDistance = distanceTo(frame, best);
  for (const area of areas.slice(1)) {
    const distance = distanceTo(frame, area);
    if (distance < bestDistance) {
      best = area;
      bestDistance = distance;
    }
  }
  return best;
}

/** Where `saved` goes on `areas`, or null without any work area. */
export function placeFrame(
  saved: WindowFrame,
  areas: readonly WorkArea[],
  min: MinSize
): FramePlacement | null {
  if (areas.length === 0) return null;

  const area = bestArea(saved, areas);
  const w = Math.round(Math.max(min.w, Math.min(saved.w, area.w)));
  const h = Math.round(Math.max(min.h, Math.min(saved.h, area.h)));
  const maxX = area.x + Math.max(0, area.w - w);
  const maxY = area.y + Math.max(0, area.h - h);

  return {
    x: Math.round(Math.min(Math.max(saved.x, area.x), maxX)),
    y: Math.round(Math.min(Math.max(saved.y, area.y), maxY)),
    w,
    h
  };
}
