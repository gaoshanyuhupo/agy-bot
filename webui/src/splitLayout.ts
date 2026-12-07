export interface LayoutStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export const NAV_COLLAPSED_KEY = "agy-studio-nav-collapsed";
export const WIDTH_CONFIG = {
  nav: { key: "agy-studio-nav-width", default: 208, min: 160, max: 360, reserve: 320 },
  files: { key: "agy-studio-files-width", default: 420, min: 260, max: 720, reserve: 260 },
  browser: { key: "agy-studio-browser-width", default: 460, min: 320, max: 820, reserve: 320 },
} as const;
export type WidthKind = keyof typeof WIDTH_CONFIG;
export type SplitAxis = "vertical" | "horizontal";

function readJson(key: string, storage?: LayoutStorage): unknown {
  try {
    const raw = (storage ?? window.localStorage).getItem(key);
    return raw === null ? null : JSON.parse(raw);
  } catch {
    return null;
  }
}

export function writeLayoutPreference(key: string, value: boolean | number | number[], storage?: LayoutStorage): void {
  try {
    if (typeof value === "number" && !Number.isFinite(value)) return;
    if (Array.isArray(value) && !value.every(Number.isFinite)) return;
    (storage ?? window.localStorage).setItem(key, JSON.stringify(value));
  } catch {
    // Denied/quota-exhausted storage must never break the in-memory layout.
  }
}

export function readNavCollapsed(storage?: LayoutStorage): boolean {
  return readJson(NAV_COLLAPSED_KEY, storage) === true;
}

export function readLayoutWidth(kind: WidthKind, storage?: LayoutStorage): number {
  const config = WIDTH_CONFIG[kind];
  const value = readJson(config.key, storage);
  return typeof value === "number" && Number.isFinite(value) && value >= config.min && value <= config.max
    ? value : config.default;
}

export function layoutWidthBounds(kind: WidthKind, extent: number): { min: number; max: number } {
  const config = WIDTH_CONFIG[kind];
  const size = Number.isFinite(extent) ? Math.max(0, Math.floor(extent)) : 0;
  const max = Math.max(0, Math.min(config.max, size - config.reserve,
    kind === "nav" ? Math.floor(size * 0.42) : config.max));
  // When nominal minima cannot fit, preserve the main content before the drawer.
  return { min: Math.min(config.min, max), max };
}

export function clampLayoutWidth(kind: WidthKind, width: number, extent: number): number {
  const { min, max } = layoutWidthBounds(kind, extent);
  return Math.round(Math.min(max, Math.max(min, Number.isFinite(width) ? width : WIDTH_CONFIG[kind].default)));
}

export function equalSplitRatios(count: number): number[] {
  return Array.from({ length: count }, () => 100 / count);
}

export function validSplitRatios(value: unknown, count: number): value is number[] {
  return Array.isArray(value) && value.length === count && value.every(
    (part) => typeof part === "number" && Number.isFinite(part) && part > 0 && part < 100,
  ) && Math.abs(value.reduce((total, part) => total + part, 0) - 100) < 0.01;
}

export function readSplitRatios(key: string, count: number, storage?: LayoutStorage): number[] {
  const value = readJson(key, storage);
  return validSplitRatios(value, count) ? value : equalSplitRatios(count);
}

export function minimumSplitRatio(count: number, extent: number, axis: SplitAxis = "vertical"): number {
  if (!Number.isFinite(extent) || extent <= 0) return 100 / count;
  return Math.min(100 / count, Math.max(axis === "vertical" ? 18 : 20,
    (axis === "vertical" ? 160 : 140) / extent * 100));
}

/** Lower-bound every track; physically too-small grids degrade to equal tracks. */
export function clampSplitRatios(value: number[], count: number, extent: number, axis: SplitAxis = "vertical"): number[] {
  const parts = validSplitRatios(value, count) ? value : equalSplitRatios(count);
  const min = minimumSplitRatio(count, extent, axis);
  if (parts.every((part) => part >= min) && Math.abs(parts.reduce((sum, part) => sum + part, 0) - 100) < 1e-8) return [...parts];
  const extra = parts.map((part) => Math.max(0, part - min));
  const total = extra.reduce((sum, part) => sum + part, 0);
  if (total < 0.000001) return equalSplitRatios(count);
  return extra.map((part) => min + part / total * Math.max(0, 100 - count * min));
}

/** Move only the two adjacent tracks; all other pane identities and sizes are retained. */
export function resizeSplitRatios(value: number[], index: number, delta: number, extent: number, axis: SplitAxis = "vertical"): number[] {
  const parts = clampSplitRatios(value, value.length, extent, axis);
  if (!Number.isInteger(index) || index < 0 || index >= parts.length - 1 || !Number.isFinite(delta) || !Number.isFinite(extent) || extent <= 0) return parts;
  const min = minimumSplitRatio(parts.length, extent, axis);
  const pair = parts[index] + parts[index + 1];
  const first = Math.min(pair - min, Math.max(min, parts[index] + delta / extent * 100));
  parts[index] = first;
  parts[index + 1] = pair - first;
  return parts;
}
