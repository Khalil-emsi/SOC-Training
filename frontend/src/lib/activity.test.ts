import { expect, test } from "vitest";
import type { Incident } from "../api/client";
import { buildActivity } from "./activity";

const at = (minute: number) => `2026-01-15T03:0${minute}:00Z`;

test("merges alerts, actions, notes and engine events, newest first", () => {
  const incident = {
    alerts: [{ id: 1, rule: "Failed logins", severity: "P3", raised_at: at(0) }],
    actions: [
      { action: "kill_sessions", target: "deploy", note: "n", requested_at: at(3) },
      { action: "close_true_positive", target: null, note: "n", requested_at: at(6) },
    ],
    ticket: { notes: [{ id: 1, at: at(2), author: "analyst", text: "Odd source" }] },
    timeline: [
      { at: at(0), actor: "system", kind: "alert_raised", message: "told by the alert" },
      { at: at(5), actor: "system", kind: "revealed", message: "Revealed: authorized_keys" },
      { at: at(6), actor: "analyst", kind: "analyst_status", message: "Incident closed as tp" },
    ],
  } as unknown as Incident;
  expect(buildActivity(incident).map((i) => i.text)).toEqual([
    "Close as true positive",
    "Forensics found: authorized keys",
    "Kill sessions deploy",
    "Odd source",
    "Failed logins",
  ]);
});
