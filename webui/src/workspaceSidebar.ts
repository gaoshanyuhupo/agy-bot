import {
  type KeyboardEvent,
  type PointerEvent,
  useCallback,
  useLayoutEffect,
  useRef,
  useState,
} from "react";

export const PROJECT_SIDEBAR_WIDTH_STORAGE_KEY = "agy-studio-project-sidebar-width";
export const DEFAULT_PROJECT_SIDEBAR_WIDTH = 256;

export interface SidebarStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

/** Read a single non-sensitive layout preference; denied storage falls back safely. */
export function readProjectSidebarWidth(storage?: SidebarStorage): number {
  try {
    const target = storage ?? window.localStorage;
    const raw = target.getItem(PROJECT_SIDEBAR_WIDTH_STORAGE_KEY);
    if (raw === null || raw.trim() === "") return DEFAULT_PROJECT_SIDEBAR_WIDTH;
    const value = Number(raw);
    return Number.isFinite(value) && value > 0 ? Math.round(value) : DEFAULT_PROJECT_SIDEBAR_WIDTH;
  } catch {
    return DEFAULT_PROJECT_SIDEBAR_WIDTH;
  }
}

/** Persist only user-selected widths; private browsing / denied storage remains non-fatal. */
export function writeProjectSidebarWidth(width: number, storage?: SidebarStorage): void {
  if (!Number.isFinite(width) || width <= 0) return;
  try {
    const target = storage ?? window.localStorage;
    target.setItem(PROJECT_SIDEBAR_WIDTH_STORAGE_KEY, String(Math.round(width)));
  } catch {
    // Keep the in-memory layout usable when localStorage is unavailable.
  }
}

/** Preserve a usable chat stage and reserve the 14px separator hit area in every pane. */
export function clampProjectSidebarWidth(width: number, containerWidth: number): number {
  const container = Number.isFinite(containerWidth) ? Math.max(0, Math.floor(containerWidth)) : 0;
  if (container === 0) return 0;
  const chatMinimum = container >= 640 ? 280 : 130;
  const maximum = Math.max(0, Math.min(
    container,
    480,
    Math.floor(container * 0.72),
    container - chatMinimum - 14,
  ));
  // Below 264px, both nominal minima physically cannot fit: preserve chat before sidebar.
  const minimum = Math.min(120, maximum);
  const requested = Number.isFinite(width) ? width : DEFAULT_PROJECT_SIDEBAR_WIDTH;
  return Math.round(Math.min(Math.max(requested, minimum), maximum));
}

const selectionLocks = new WeakMap<HTMLElement, number>();

function lockSelection(root: HTMLElement): () => void {
  selectionLocks.set(root, (selectionLocks.get(root) ?? 0) + 1);
  root.classList.add("studio-sidebar-resizing");
  let released = false;
  return () => {
    if (released) return;
    released = true;
    const remaining = (selectionLocks.get(root) ?? 1) - 1;
    if (remaining > 0) selectionLocks.set(root, remaining);
    else {
      selectionLocks.delete(root);
      root.classList.remove("studio-sidebar-resizing");
    }
  };
}

interface SidebarDrag {
  pointerId: number;
  element: HTMLDivElement;
  lastX: number;
  unlock: () => void;
}

/** Each chat pane retains its own collapsed state; only the user's width preference is shared. */
export function useProjectSidebarResize(open: boolean) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [preferredWidth, setPreferredWidth] = useState(readProjectSidebarWidth);
  const [containerWidth, setContainerWidth] = useState(0);
  const [dragging, setDragging] = useState(false);
  const dragRef = useRef<SidebarDrag | null>(null);
  const width = clampProjectSidebarWidth(preferredWidth, containerWidth);
  const widthRef = useRef(width);
  widthRef.current = width;

  const changeWidth = useCallback((requested: number, persist: boolean) => {
    const currentContainerWidth = containerRef.current?.getBoundingClientRect().width ?? 0;
    const next = clampProjectSidebarWidth(requested, currentContainerWidth);
    widthRef.current = next;
    setPreferredWidth(next);
    if (persist) writeProjectSidebarWidth(next);
  }, []);

  const finishDrag = useCallback(() => {
    const active = dragRef.current;
    if (!active) return;
    dragRef.current = null;
    active.unlock();
    if (active.element.hasPointerCapture(active.pointerId)) {
      active.element.releasePointerCapture(active.pointerId);
    }
    writeProjectSidebarWidth(widthRef.current);
    setDragging(false);
  }, []);

  useLayoutEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const measure = () => setContainerWidth(container.getBoundingClientRect().width);
    measure();
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measure);
    observer?.observe(container);
    window.addEventListener("resize", measure);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, []);

  useLayoutEffect(() => {
    if (!open) finishDrag();
    window.addEventListener("blur", finishDrag);
    return () => {
      finishDrag();
      window.removeEventListener("blur", finishDrag);
    };
  }, [open, finishDrag]);

  const onPointerDown = (event: PointerEvent<HTMLDivElement>) => {
    if (!open || !event.isPrimary || event.button !== 0 || dragRef.current) return;
    const element = event.currentTarget;
    try {
      element.setPointerCapture(event.pointerId);
    } catch {
      return; // No capture means no safe drag lifecycle; do not take a selection lock.
    }
    event.preventDefault();
    element.focus({ preventScroll: true });
    dragRef.current = {
      pointerId: event.pointerId,
      element,
      lastX: event.clientX,
      unlock: lockSelection(element.ownerDocument.documentElement),
    };
    setDragging(true);
  };

  const onPointerMove = (event: PointerEvent<HTMLDivElement>) => {
    const active = dragRef.current;
    if (!active || active.pointerId !== event.pointerId) return;
    event.preventDefault();
    changeWidth(widthRef.current + event.clientX - active.lastX, false);
    active.lastX = event.clientX;
  };

  const onPointerEnd = (event: PointerEvent<HTMLDivElement>) => {
    if (dragRef.current?.pointerId === event.pointerId) finishDrag();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const step = event.shiftKey ? 24 : 8;
    let requested: number;
    switch (event.key) {
      case "ArrowLeft": requested = widthRef.current - step; break;
      case "ArrowRight": requested = widthRef.current + step; break;
      case "Home": requested = 120; break;
      case "End": requested = 480; break;
      default: return;
    }
    event.preventDefault();
    changeWidth(requested, true);
  };

  return {
    containerRef,
    width,
    minimum: clampProjectSidebarWidth(0, containerWidth),
    maximum: clampProjectSidebarWidth(480, containerWidth),
    dragging,
    separatorProps: {
      onPointerDown,
      onPointerMove,
      onPointerUp: onPointerEnd,
      onPointerCancel: onPointerEnd,
      onLostPointerCapture: onPointerEnd,
      onKeyDown,
      onDoubleClick: () => changeWidth(DEFAULT_PROJECT_SIDEBAR_WIDTH, true),
    },
  };
}
