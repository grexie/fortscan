import { useSyncExternalStore } from "react";
import { formatRelativeTime } from "../codec/fip4";

let currentNowMs = Date.now();
let timer: ReturnType<typeof setInterval> | null = null;
const listeners = new Set<() => void>();

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  if (timer === null) {
    currentNowMs = Date.now();
    timer = setInterval(() => {
      currentNowMs = Date.now();
      listeners.forEach((fn) => fn());
    }, 1000);
  }
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0 && timer !== null) {
      clearInterval(timer);
      timer = null;
    }
  };
}

function getSnapshot(): number {
  return currentNowMs;
}

export function RelativeTime({
  timestampMs,
  withUtc = false,
  className,
}: {
  timestampMs: number | null | undefined;
  withUtc?: boolean;
  className?: string;
}) {
  const nowMs = useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
  if (!timestampMs) return <span className={className}>—</span>;
  const rel = formatRelativeTime(timestampMs, nowMs);
  return (
    <span className={className} title={new Date(timestampMs).toUTCString()}>
      {withUtc ? `${rel} (${new Date(timestampMs).toUTCString()})` : rel}
    </span>
  );
}
