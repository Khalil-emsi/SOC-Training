import { Link, useParams } from "react-router";
import { SeverityBadge } from "../alerts/severity";
import type { Incident } from "../api/client";
import { useSimNow } from "../api/clock";
import { useIncident, useOpenIncident } from "../api/incidents";
import { humanize } from "../lib/actions";
import { toParams } from "../lib/search";
import { formatDate, formatSpan, formatTime, MINUTE, slaAt } from "../lib/time";
import { Activity } from "./activity";
import { CloseForm } from "./close-form";
import { Hints } from "./hints";
import { ResponseForm } from "./response-form";
import { Review } from "./review";
import { Summary } from "./summary";

const STATUS = { new: "Not opened yet", in_progress: "In progress", closed: "Closed" };

export function IncidentPage() {
  const { id = "" } = useParams();
  const { data: incident, error } = useIncident(id);
  if (!incident) {
    if (!error) return <p className="text-muted">Loading…</p>;
    return (
      <p role="alert">
        {error.message}.{" "}
        <Link to="/" className="link">
          Go to the alert queue
        </Link>
      </p>
    );
  }
  const from = new Date(Date.parse(incident.detected_at) - 15 * MINUTE).toISOString();

  return (
    // Keyed so that nothing typed for one incident is carried over to another.
    <div key={incident.id} className="grid gap-6">
      <header className="flex flex-wrap items-start gap-x-4 gap-y-2">
        <span className="pt-1">
          <SeverityBadge severity={incident.severity} />
        </span>
        <div className="min-w-60 grow basis-0">
          <h1 className="text-2xl leading-8 font-semibold text-balance">{incident.title}</h1>
          <p className="text-muted">
            {incident.id}, detected {formatDate(incident.detected_at)} at{" "}
            {formatTime(incident.detected_at)}
          </p>
        </div>
        <dl className="flex flex-wrap gap-x-8 gap-y-2">
          <Fact name="Status" value={STATUS[incident.status]} />
          {incident.assignee && <Fact name="Assigned to" value={incident.assignee} />}
          {incident.ticket.escalated && <Fact name="Escalated" value="To L2" />}
          {incident.business_impact > 0 && (
            <Fact name="Business impact" value={`${incident.business_impact} of 100`} />
          )}
        </dl>
        <Link
          to={`/logs?${toParams({ text: "", filters: [], last: "", from })}`}
          className="button self-center"
        >
          Search logs
        </Link>
      </header>

      <Opening incident={incident} />
      <Review incident={incident} />

      <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-[minmax(0,1fr)_26rem]">
        <div className="card grid gap-6 p-5 lg:order-2">
          {incident.status === "in_progress" && (
            <>
              <ResponseForm incidentId={incident.id} />
              <CloseForm incidentId={incident.id} />
            </>
          )}
          <Summary incident={incident} />
        </div>
        <div className="grid gap-8">
          <Hints incident={incident} from={from} />
          <Activity incident={incident} />
        </div>
      </div>
    </div>
  );
}

function Fact({ name, value }: { name: string; value: string }) {
  return (
    <div>
      <dt className="text-sm text-muted">{name}</dt>
      <dd className="font-medium">{value}</dd>
    </div>
  );
}

/** Says when the incident needs opening, acknowledging or reopening, and does it. */
function Opening({ incident }: { incident: Incident }) {
  const open = useOpenIncident();
  const now = useSimNow();
  const waiting = incident.alerts.filter((a) => a.status === "new");
  const [alert] = waiting;

  let text: string;
  let button: string;
  if (incident.status === "new" && alert) {
    const sla = now === undefined ? undefined : slaAt(alert, now);
    text = "Nobody is working on this yet.";
    if (sla?.level === "missed") {
      text += ` It should have been opened ${formatSpan(sla.remainingMs)} ago.`;
    } else if (sla) {
      text += ` ${formatSpan(sla.remainingMs)} left to open it.`;
    }
    button = "Open incident";
  } else if (incident.status === "closed") {
    const { classification, closed_at } = incident.ticket;
    text = alert
      ? `New alert since you closed this: ${alert.rule}.`
      : `Closed as ${humanize(classification ?? "")}${closed_at ? ` at ${formatTime(closed_at)}` : ""}.`;
    button = "Reopen incident";
  } else if (alert) {
    text = `New alert on this incident: ${alert.rule}.`;
    button = "Acknowledge";
  } else {
    return null;
  }

  return (
    <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 card px-5 py-3">
      <p className={alert ? "font-semibold" : ""}>{text}</p>
      <button
        type="button"
        className={alert ? "button-main" : "button"}
        disabled={open.isPending}
        onClick={() => open.mutate(incident.id)}
      >
        {button}
      </button>
      {open.error && (
        <p role="alert" className="basis-full text-p1">
          {open.error.message}
        </p>
      )}
    </div>
  );
}
