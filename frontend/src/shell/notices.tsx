import { Link, useLocation } from "react-router";
import { SeverityBadge } from "../alerts/severity";
import { useAlerts } from "../api/alerts";
import { type Notice, useLive } from "../api/live";

const HEADINGS: Record<Notice["kind"], string> = {
  "alert.new": "New alert",
  "sla.warning": "Time is running out",
  "sla.breached": "Not opened in time",
};

/** "192.0.2.1 to srv-web-02" */
const about = ({ source, target, user }: Notice["alert"]) =>
  [source, target].filter(Boolean).join(" to ") || user;

export function Notices() {
  const { notices, dismiss } = useLive();
  const { data: alerts } = useAlerts();
  const onQueue = useLocation().pathname === "/";
  const handled = new Set(alerts?.filter((a) => a.status !== "new").map((a) => a.id));
  const current = notices.filter((n) => !handled.has(n.alert.alert_id));

  if (onQueue) {
    // The queue shows all this already, so only announce it to screen readers.
    return (
      <div aria-live="polite" className="sr-only">
        {current.map(({ key, kind, alert }) => (
          <p key={key}>{`${HEADINGS[kind]}: ${alert.severity}, ${alert.rule}, ${about(alert)}`}</p>
        ))}
      </div>
    );
  }
  return (
    <div
      aria-live="polite"
      className="pointer-events-none fixed right-4 bottom-4 left-4 grid gap-2 sm:right-auto sm:w-96"
    >
      {current.map(({ key, kind, alert }) => (
        <div
          key={key}
          className="pointer-events-auto flex items-start gap-3 rounded-lg border border-edge bg-raised p-3 shadow-xl shadow-black/40"
        >
          <SeverityBadge severity={alert.severity} />
          <Link
            to={`/incidents/${alert.incident_id}`}
            className="min-w-0 grow"
            onClick={() => dismiss(key)}
          >
            <span className="block font-semibold">{HEADINGS[kind]}</span>
            <span className="block text-muted">{alert.rule}</span>
            <span className="block">{about(alert)}</span>
          </Link>
          <button
            type="button"
            className="rounded px-1.5 text-muted hover:text-ink"
            aria-label="Dismiss"
            onClick={() => dismiss(key)}
          >
            ✕
          </button>
        </div>
      ))}
    </div>
  );
}
