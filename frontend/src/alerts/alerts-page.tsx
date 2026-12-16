import { Link, useNavigate } from "react-router";
import { useAlerts } from "../api/alerts";
import type { Alert } from "../api/client";
import { useSimNow } from "../api/clock";
import { useOpenIncident } from "../api/incidents";
import { StartIncident } from "../game/start-incident";
import { toParams } from "../lib/search";
import { formatDate, formatSpan, formatTime, MINUTE, slaAt } from "../lib/time";
import { PageTitle } from "../shell/page-title";
import { AlertEntities } from "./entities";
import { SeverityBadge } from "./severity";

export function AlertsPage() {
  const { data: alerts, error } = useAlerts();
  const now = useSimNow();
  if (!alerts || now === undefined) {
    return error ? <p role="alert">{error.message}</p> : <p className="text-muted">Loading…</p>;
  }
  // The API sorts by severity, then by deadline.
  const waiting = alerts.filter((a) => a.status === "new");
  const inProgress = alerts.filter((a) => a.status === "in_progress");
  const closed = alerts
    .filter((a) => a.status === "closed")
    .sort((a, b) => Date.parse(b.raised_at) - Date.parse(a.raised_at));

  return (
    <div className="grid gap-8">
      <div className="-mb-5">
        <PageTitle title="Alerts">
          Something looked suspicious. Open an alert to find out whether it is a real attack.
        </PageTitle>
      </div>
      <section aria-labelledby="waiting">
        <Heading id="waiting" title="Waiting" count={waiting.length} />
        {waiting.length ? (
          <ul className="grid gap-3">
            {waiting.map((a) => (
              <WaitingAlert key={a.id} alert={a} now={now} />
            ))}
          </ul>
        ) : (
          <div className="card grid justify-items-start gap-4 px-5 py-6">
            <p>Nothing is waiting for you. New alerts appear here by themselves.</p>
            <StartIncident />
          </div>
        )}
      </section>

      {inProgress.length > 0 && (
        <section aria-labelledby="in-progress">
          <Heading id="in-progress" title="In progress" count={inProgress.length} />
          <AlertList alerts={inProgress} />
        </section>
      )}

      {closed.length > 0 && (
        <details>
          <summary className="w-fit text-xl font-semibold">
            Closed <span className="font-normal text-muted tabular-nums">{closed.length}</span>
          </summary>
          <div className="mt-3">
            <AlertList alerts={closed} />
          </div>
        </details>
      )}
    </div>
  );
}

function Heading({ id, title, count }: { id: string; title: string; count: number }) {
  return (
    <h2 id={id} className="mb-3 text-xl font-semibold">
      {title} <span className="font-normal text-muted tabular-nums">{count}</span>
    </h2>
  );
}

const SLA_STYLES = {
  calm: { text: "text-ink", fuse: "bg-edge" },
  warning: { text: "text-p2-text", fuse: "bg-p2" },
  missed: { text: "text-p1", fuse: "bg-p1" },
};

/** An alert nobody has opened yet. The fuse along its lower edge burns down with the SLA. */
function WaitingAlert({ alert, now }: { alert: Alert; now: number }) {
  const open = useOpenIncident();
  const navigate = useNavigate();
  const page = `/incidents/${alert.incident_id}`;
  const sla = slaAt(alert, now);
  const style = SLA_STYLES[sla.level];
  return (
    <li className="card overflow-hidden">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-3 px-4 pt-4 pb-3.5">
        <SeverityBadge severity={alert.severity} />
        <div className="min-w-60 grow basis-0">
          <h3 className="text-lg leading-6 font-semibold text-balance">
            <Link to={page} className="underline-offset-4 hover:underline">
              {alert.rule}
            </Link>
          </h3>
          <AlertEntities alert={alert} />
          <Origin alert={alert} />
        </div>
        <p className={`sm:text-right ${style.text}`}>
          <span className="wide block text-2xl leading-7 font-semibold tabular-nums">
            {formatSpan(sla.remainingMs)}
          </span>
          <span className="text-sm">{sla.level === "missed" ? "late" : "left to open"}</span>
        </p>
        <div className="flex items-center gap-4">
          <LogsLink alert={alert} />
          <button
            type="button"
            className="button-main"
            disabled={open.isPending}
            onClick={() =>
              // Not `onSuccess` of mutate: this alert may have left the list by then.
              open.mutateAsync(alert.incident_id).then(
                () => navigate(page),
                () => {}, // shown below
              )
            }
          >
            Open incident
          </button>
        </div>
        {open.error && (
          <p role="alert" className="basis-full text-p1">
            {open.error.message}
          </p>
        )}
      </div>
      <div className="h-1 bg-water" aria-hidden="true">
        <div
          className={`h-full origin-left ${style.fuse}`}
          style={{ transform: `scaleX(${sla.level === "missed" ? 1 : sla.left})` }}
        />
      </div>
    </li>
  );
}

function AlertList({ alerts }: { alerts: Alert[] }) {
  return (
    <ul className="card divide-y divide-line">
      {alerts.map((alert) => (
        <li key={alert.id} className="flex flex-wrap items-center gap-x-5 gap-y-2 px-4 py-3">
          <SeverityBadge severity={alert.severity} />
          <div className="min-w-60 grow basis-0">
            <h3 className="leading-6 font-medium">
              <Link to={`/incidents/${alert.incident_id}`} className="link">
                {alert.rule}
              </Link>
            </h3>
            <AlertEntities alert={alert} />
            <Origin alert={alert} />
          </div>
          <p className="text-sm text-muted sm:text-right">
            {alert.assignee && <span className="block text-ink">{alert.assignee}</span>}
            {openedText(alert)}
          </p>
          <LogsLink alert={alert} />
        </li>
      ))}
    </ul>
  );
}

function openedText(alert: Alert): string {
  if (!alert.acknowledged_at) return "";
  const took = Date.parse(alert.acknowledged_at) - Date.parse(alert.raised_at);
  return `opened after ${formatSpan(took)}${alert.sla_breached ? ", too late" : ""}`;
}

function Origin({ alert }: { alert: Alert }) {
  return (
    <p className="text-sm text-muted">
      {alert.incident_id}, raised {formatDate(alert.raised_at)} at {formatTime(alert.raised_at)}
    </p>
  );
}

/** The logs from shortly before the alert until now. What to look for is up to the analyst. */
function LogsLink({ alert }: { alert: Alert }) {
  const from = new Date(Date.parse(alert.raised_at) - 15 * MINUTE).toISOString();
  const params = toParams({ text: "", filters: [], last: "", from });
  return (
    <Link to={`/logs?${params}`} className="link whitespace-nowrap">
      Search logs
    </Link>
  );
}
