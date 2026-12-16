import type { Clock } from "../api/client";

export const MINUTE = 60_000;

/** The server's clock as received at `receivedAt` (a `performance.now()` value). */
export interface ClockReading {
  clock: Clock;
  receivedAt: number;
}

/** Simulated time in epoch ms, carried forward from the last reading. */
export function simTimeAt({ clock, receivedAt }: ClockReading, at: number): number {
  const base = Date.parse(clock.now);
  return clock.running ? base + Math.max(0, at - receivedAt) * clock.time_scale : base;
}

/** "4:05", or "1:02:03" from an hour up. Sign is dropped. */
export function formatSpan(ms: number): string {
  const total = Math.floor(Math.abs(ms) / 1000);
  const [h, m, s] = [Math.floor(total / 3600), Math.floor(total / 60) % 60, total % 60];
  const ss = String(s).padStart(2, "0");
  return h ? `${h}:${String(m).padStart(2, "0")}:${ss}` : `${m}:${ss}`;
}

/** Seconds as "45 s", "12 min" or "2 h 5 min". */
export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const total = Math.round(seconds / 60);
  const [h, m] = [Math.floor(total / 60), total % 60];
  return [h && `${h} h`, m && `${m} min`].filter(Boolean).join(" ");
}

const MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");

/** All times in the console are simulated time, in UTC like the logs. */
export function formatTime(at: number | string): string {
  return new Date(at).toISOString().slice(11, 19);
}

export function formatDate(at: number | string): string {
  const d = new Date(at);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`;
}

/** For `<input type="datetime-local">`, which has no timezone: we mean UTC. */
export function toInput(iso: string | undefined): string {
  return iso ? new Date(iso).toISOString().slice(0, 16) : "";
}

export function fromInput(value: string): string | undefined {
  return value ? `${value.slice(0, 16)}:00Z` : undefined;
}

export interface Sla {
  /** Share of the SLA left, from 1 (just raised) to 0 (missed). */
  left: number;
  remainingMs: number;
  level: "calm" | "warning" | "missed";
}

/** Same threshold as the backend's `sla.warning` event (app/engine/sla.py). */
const WARNING_FRACTION = 0.25;

export function slaAt(alert: { raised_at: string; sla_due_at: string }, now: number): Sla {
  const due = Date.parse(alert.sla_due_at);
  const total = due - Date.parse(alert.raised_at);
  const remainingMs = due - now;
  const left = Math.min(1, Math.max(0, remainingMs / total));
  const level = remainingMs <= 0 ? "missed" : left <= WARNING_FRACTION ? "warning" : "calm";
  return { left, remainingMs, level };
}
