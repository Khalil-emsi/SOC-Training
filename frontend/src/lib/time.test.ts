import { describe, expect, test } from "vitest";
import { formatDate, formatSpan, formatTime, fromInput, simTimeAt, slaAt, toInput } from "./time";

const now = "2026-01-15T03:00:00Z";
const clock = { now, time_scale: 10, running: true, worker_alive: true, ready: true };

describe("simTimeAt", () => {
  test("runs at the simulation's speed", () => {
    expect(simTimeAt({ clock, receivedAt: 1000 }, 2500)).toBe(Date.parse(now) + 15_000);
  });
  test("stands still when paused", () => {
    const paused = { ...clock, running: false };
    expect(simTimeAt({ clock: paused, receivedAt: 1000 }, 9000)).toBe(Date.parse(now));
  });
  test("never goes back before the reading", () => {
    expect(simTimeAt({ clock, receivedAt: 1000 }, 900)).toBe(Date.parse(now));
  });
});

test("slaAt", () => {
  const alert = { raised_at: "2026-01-15T03:00:00Z", sla_due_at: "2026-01-15T03:20:00Z" };
  const at = (time: string) => slaAt(alert, Date.parse(`2026-01-15T${time}Z`));
  expect(at("03:05:00")).toEqual({ left: 0.75, remainingMs: 900_000, level: "calm" });
  expect(at("03:15:00").level).toBe("warning");
  expect(at("03:20:00")).toEqual({ left: 0, remainingMs: 0, level: "missed" });
  expect(at("04:00:00").left).toBe(0);
});

test("formats", () => {
  expect(formatSpan(245_900)).toBe("4:05");
  expect(formatSpan(-3_723_000)).toBe("1:02:03");
  expect(formatTime("2026-01-15T23:59:59.999Z")).toBe("23:59:59");
  expect(formatDate("2026-01-15T23:59:59.999Z")).toBe("15 Jan");
});

test("date inputs are read and written in UTC", () => {
  expect(toInput("2026-01-15T04:30:20+01:00")).toBe("2026-01-15T03:30");
  expect(fromInput("2026-01-15T03:30")).toBe("2026-01-15T03:30:00Z");
  expect([toInput(undefined), fromInput("")]).toEqual(["", undefined]);
});
