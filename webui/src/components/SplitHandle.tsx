import { type CSSProperties, type KeyboardEvent, type PointerEvent, useCallback, useLayoutEffect, useRef, useState } from "react";
import {
  clampLayoutWidth, clampSplitRatios, equalSplitRatios, layoutWidthBounds,
  readLayoutWidth, readSplitRatios, resizeSplitRatios, WIDTH_CONFIG, writeLayoutPreference,
  type SplitAxis, type WidthKind,
} from "../splitLayout";

export function useLayoutMeasure() {
  const [element, setElement] = useState<HTMLElement | null>(null);
  const [size, setSize] = useState({ width: 0, height: 0 });
  const ref = useCallback((node: HTMLElement | null) => setElement(node), []);
  useLayoutEffect(() => {
    if (!element) return;
    const measure = () => {
      const { width, height } = element.getBoundingClientRect();
      setSize((prev) => prev.width === width && prev.height === height ? prev : { width, height });
    };
    measure();
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measure);
    observer?.observe(element);
    window.addEventListener("resize", measure);
    return () => { observer?.disconnect(); window.removeEventListener("resize", measure); };
  }, [element]);
  return { ref, ...size };
}

export function useLayoutWidth(kind: WidthKind, extent: number) {
  const [preferred, setPreferred] = useState(() => readLayoutWidth(kind));
  const width = clampLayoutWidth(kind, preferred, extent);
  const current = useRef(width);
  current.current = width;
  const change = (value: number) => {
    const next = clampLayoutWidth(kind, value, extent);
    current.current = next;
    setPreferred(next);
    writeLayoutPreference(WIDTH_CONFIG[kind].key, next);
  };
  return {
    width, ...layoutWidthBounds(kind, extent),
    move: (delta: number) => change(current.current + delta),
    reset: () => change(WIDTH_CONFIG[kind].default),
  };
}

export function useSplitRatios(key: string, count: number, extent: number, axis: SplitAxis = "vertical") {
  const [preferred, setPreferred] = useState(() => readSplitRatios(key, count));
  const ratios = clampSplitRatios(preferred, count, extent, axis);
  const current = useRef(ratios);
  current.current = ratios;
  const change = (next: number[]) => {
    current.current = next;
    setPreferred(next);
    writeLayoutPreference(key, next);
  };
  return {
    ratios,
    move: (index: number, delta: number) => change(resizeSplitRatios(current.current, index, delta, extent, axis)),
    reset: () => change(equalSplitRatios(count)),
  };
}

const selectionLocks = new Map<string, number>();
function lockSelection(className: string): () => void {
  const root = document.documentElement;
  selectionLocks.set(className, (selectionLocks.get(className) ?? 0) + 1);
  root.classList.add(className);
  return () => {
    const count = (selectionLocks.get(className) ?? 1) - 1;
    if (count > 0) selectionLocks.set(className, count);
    else { selectionLocks.delete(className); root.classList.remove(className); }
  };
}

interface SplitHandleProps {
  label: string;
  axis?: SplitAxis;
  value: number;
  min?: number;
  max?: number;
  onDelta: (delta: number) => void;
  onReset: () => void;
  style?: CSSProperties;
  className?: string;
}

/** Pointer capture is scoped to this 14px edge, never to a pane or browser canvas. */
export function SplitHandle({ label, axis = "vertical", value, min = 0, max = 100, onDelta, onReset, style, className = "" }: SplitHandleProps) {
  const [dragging, setDragging] = useState(false);
  const active = useRef<{ id: number; last: number; element: HTMLDivElement; unlock: () => void } | null>(null);
  const latest = useRef(onDelta);
  latest.current = onDelta;
  const finish = useCallback(() => {
    const drag = active.current;
    if (!drag) return;
    active.current = null;
    drag.unlock();
    if (drag.element.hasPointerCapture(drag.id)) drag.element.releasePointerCapture(drag.id);
    setDragging(false);
  }, []);
  useLayoutEffect(() => {
    const visibility = () => { if (document.hidden) finish(); };
    window.addEventListener("blur", finish);
    window.addEventListener("resize", finish);
    document.addEventListener("visibilitychange", visibility);
    return () => {
      window.removeEventListener("blur", finish);
      window.removeEventListener("resize", finish);
      document.removeEventListener("visibilitychange", visibility);
      finish();
    };
  }, [finish]);
  const coordinate = (event: PointerEvent<HTMLDivElement>) => axis === "vertical" ? event.clientX : event.clientY;
  const end = (event: PointerEvent<HTMLDivElement>) => { if (active.current?.id === event.pointerId) finish(); };
  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const negative = axis === "vertical" ? "ArrowLeft" : "ArrowUp";
    const positive = axis === "vertical" ? "ArrowRight" : "ArrowDown";
    if (event.key === negative || event.key === positive) {
      event.preventDefault();
      onDelta((event.key === negative ? -1 : 1) * (event.shiftKey ? 32 : 8));
    } else if (event.key === "Home") { event.preventDefault(); onReset(); }
  };
  return (
    <div
      role="separator" tabIndex={0} aria-label={label} aria-orientation={axis}
      aria-valuemin={min} aria-valuemax={max} aria-valuenow={Math.round(value)}
      title={`${label}（方向键调整，双击恢复默认）`}
      className={`studio-split-handle ${className}`} style={style}
      data-axis={axis} data-dragging={dragging}
      onPointerDown={(event) => {
        if (event.button !== 0 || active.current) return;
        event.preventDefault();
        event.stopPropagation();
        event.currentTarget.focus();
        try { event.currentTarget.setPointerCapture(event.pointerId); } catch { return; }
        const className = axis === "vertical" ? "studio-split-resizing-x" : "studio-split-resizing-y";
        active.current = {
          id: event.pointerId, last: coordinate(event), element: event.currentTarget,
          unlock: lockSelection(className),
        };
        setDragging(true);
      }}
      onPointerMove={(event) => {
        const drag = active.current;
        if (!drag || drag.id !== event.pointerId) return;
        event.preventDefault();
        const next = coordinate(event);
        latest.current(next - drag.last);
        drag.last = next;
      }}
      onPointerUp={end} onPointerCancel={end} onLostPointerCapture={end}
      onBlur={finish} onKeyDown={onKeyDown} onDoubleClick={onReset}
    />
  );
}
