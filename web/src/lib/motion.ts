const activeRollFrames = new WeakMap<Element, number>();

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return true;
  }
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

export function rollNumericText(
  element: Element | null,
  from: number,
  to: number,
  formatter: (n: number) => string,
  durationMs = 260
): void {
  if (!element) return;
  const previousFrame = activeRollFrames.get(element);
  if (previousFrame !== undefined) {
    cancelAnimationFrame(previousFrame);
    activeRollFrames.delete(element);
  }

  if (
    prefersReducedMotion() ||
    !Number.isFinite(from) ||
    !Number.isFinite(to) ||
    Math.abs(to - from) < 2
  ) {
    element.textContent = formatter(to);
    return;
  }

  const start = performance.now();
  const step = (now: number) => {
    const elapsed = now - start;
    const progress = Math.min(1, elapsed / durationMs);
    const eased = 1 - Math.pow(1 - progress, 3);
    const current = from + (to - from) * eased;
    element.textContent = formatter(progress >= 1 ? to : current);
    if (progress < 1) {
      const nextFrame = requestAnimationFrame(step);
      activeRollFrames.set(element, nextFrame);
    } else {
      activeRollFrames.delete(element);
    }
  };

  const frameId = requestAnimationFrame(step);
  activeRollFrames.set(element, frameId);
}

export class TransientTimerHub {
  private readonly timers = new Set<ReturnType<typeof setTimeout>>();

  schedule(fn: () => void, delayMs: number): ReturnType<typeof setTimeout> {
    const id = setTimeout(() => {
      this.timers.delete(id);
      fn();
    }, delayMs);
    this.timers.add(id);
    return id;
  }

  clearAll(): void {
    for (const id of this.timers) {
      clearTimeout(id);
    }
    this.timers.clear();
  }
}
