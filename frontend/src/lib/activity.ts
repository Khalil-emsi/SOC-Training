import type { Alert, Incident, IncidentAction } from "../api/client";
import { actionTitle, humanize } from "./actions";

export type ActivityItem = { key: string; at: string } & (
  | { kind: "alert"; alert: Alert; text: string }
  | { kind: "action"; text: string; action: IncidentAction }
  | { kind: "note"; text: string; author: string }
  | { kind: "event"; text: string }
  | { kind: "message"; text: string; sender: string }
);

/** Entries of the engine's timeline that the alerts, actions and notes don't already tell. */
const EVENTS = new Set(["analyst_status", "business_impact", "revealed"]);

/** Everything that visibly happened in an incident, newest first. */
export function buildActivity(incident: Incident): ActivityItem[] {
  const items: ActivityItem[] = [
    ...incident.timeline
      .filter((e) => EVENTS.has(e.kind) && !e.message.startsWith("Incident closed"))
      .map((e, i) => ({
        key: `event-${i}`,
        at: e.at,
        kind: "event" as const,
        text: humanize(e.message).replace(/^Revealed:/, "Forensics found:"),
      })),
    ...incident.timeline
      .filter((e) => e.kind === "message")
      .map((e, i) => ({
        key: `message-${i}`,
        at: e.at,
        kind: "message" as const,
        text: e.message,
        sender: e.sender ?? "",
      })),
    ...incident.alerts.map((a) => ({
      key: `alert-${a.id}`,
      at: a.raised_at,
      kind: "alert" as const,
      alert: a,
      text: a.rule,
    })),
    ...incident.actions.map((a, i) => ({
      key: `action-${i}`,
      at: a.requested_at,
      kind: "action" as const,
      text: actionTitle(a),
      action: a,
    })),
    ...incident.ticket.notes.map((n) => ({
      key: `note-${n.id}`,
      at: n.at,
      kind: "note" as const,
      text: n.text,
      author: n.author,
    })),
  ];
  // Sorting is stable, so simultaneous items keep the order above before it is reversed.
  return items.sort((a, b) => Date.parse(a.at) - Date.parse(b.at)).reverse();
}
