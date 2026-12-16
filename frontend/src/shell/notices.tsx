import { Link, useLocation } from "react-router";
import { SeverityBadge } from "../alerts/severity";
import { useAlerts } from "../api/alerts";
import { type Notice, useLive } from "../api/live";

type AlertNotice = Extract<Notice, { alert: object }>;
const isAlert = (n: Notice): n is AlertNotice => "alert" in n;

const HEADINGS: Record<AlertNotice["kind"], string> = {
  "alert.new": "New alert",
  "sla.warning": "Time is running out",
  "sla.breached": "Not opened in time",
};

/** "192.0.2.1 to srv-web-02" */
const about = ({ source, target, user }: AlertNotice["alert"]) =>
  [source, target].filter(Boolean).join(" to ") || user;

export function Notices() {
  const { notices, dismiss } = useLive();
  const { data: alerts } = useAlerts();
  const onQueue = useLocation().pathname === "/";
  const handled = new Set(alerts?.filter((a) => a.status !== "new").map((a) => a.id));
  const current = notices.filter((n) => !isAlert(n) || !handled.has(n.alert.alert_id));
  const shown = onQueue ? current.filter((n) => !isAlert(n)) : current;

  return (
    <>
      {onQueue && (
        // The queue shows alerts already, so only announce them to screen readers.
        <div aria-live="polite" className="sr-only">
          {current.filter(isAlert).map(({ key, kind, alert }) => (
            <p
              key={key}
            >{`${HEADINGS[kind]}: ${alert.severity}, ${alert.rule}, ${about(alert)}`}</p>
          ))}
        </div>
      )}
      <div
        aria-live="polite"
        className="pointer-events-none fixed right-4 bottom-4 left-4 grid gap-2 sm:right-auto sm:w-96"
      >
        {shown.map((notice) => (
          <div
            key={notice.key}
            className="pointer-events-auto flex items-start gap-3 rounded-lg border border-edge bg-panel p-3 shadow-xl shadow-night/25"
          >
            {isAlert(notice) && <SeverityBadge severity={notice.alert.severity} />}
            <Link
              to={`/incidents/${(isAlert(notice) ? notice.alert : notice.message).incident_id}`}
              className="min-w-0 grow"
              onClick={() => dismiss(notice.key)}
            >
              {isAlert(notice) ? (
                <>
                  <span className="block font-semibold">{HEADINGS[notice.kind]}</span>
                  <span className="block text-muted">{notice.alert.rule}</span>
                  <span className="block">{about(notice.alert)}</span>
                </>
              ) : (
                <>
                  <span className="block font-semibold">Message from {notice.message.sender}</span>
                  <span className="block">{notice.message.text}</span>
                </>
              )}
            </Link>
            <button
              type="button"
              className="rounded px-1.5 text-muted hover:text-ink"
              aria-label="Dismiss"
              onClick={() => dismiss(notice.key)}
            >
              ✕
            </button>
          </div>
        ))}
      </div>
    </>
  );
}
