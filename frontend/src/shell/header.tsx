import { type ReactNode, useEffect } from "react";
import { NavLink } from "react-router";
import { useAlerts } from "../api/alerts";
import { useClock, useSimNow } from "../api/clock";
import { useLive } from "../api/live";
import { formatDate, formatTime } from "../lib/time";
import { SimulationMenu } from "./simulation-menu";

export function Header() {
  const { data: alerts } = useAlerts();
  const waiting = alerts?.filter((a) => a.status === "new").length ?? 0;
  const inProgress = alerts?.filter((a) => a.status === "in_progress") ?? [];
  const incidents = [...new Set(inProgress.map((a) => a.incident_id))].sort();

  useEffect(() => {
    document.title = waiting ? `(${waiting}) Halcyon SOC` : "Halcyon SOC";
  }, [waiting]);

  return (
    <header className="border-b border-line bg-panel">
      <div className="mx-auto flex max-w-[100rem] flex-wrap items-center gap-x-8 gap-y-3 px-4 py-3 sm:px-6">
        <span className="wide text-lg font-semibold">Halcyon SOC</span>
        <nav className="flex flex-wrap gap-1">
          <Tab to="/">
            Alerts
            {waiting > 0 && (
              <span className="ml-2 rounded-full bg-ink px-2 text-sm font-semibold text-water tabular-nums">
                {waiting}
                <span className="sr-only"> waiting</span>
              </span>
            )}
          </Tab>
          {/* The way back to the ticket after a detour through the logs. */}
          {incidents.map((id) => (
            <Tab key={id} to={`/incidents/${id}`}>
              {id}
            </Tab>
          ))}
          <Tab to="/logs">Logs</Tab>
          <Tab to="/assets">Assets</Tab>
        </nav>
        <div className="ml-auto flex flex-wrap items-center gap-x-5 gap-y-2">
          <SimClock />
          <SimulationMenu />
        </div>
      </div>
      <Problem />
    </header>
  );
}

function Tab({ to, children }: { to: string; children: ReactNode }) {
  return (
    <NavLink
      to={to}
      end
      className={({ isActive }) =>
        `rounded-md px-3 py-1.5 font-medium ${isActive ? "bg-raised text-ink" : "text-muted hover:text-ink"}`
      }
    >
      {children}
    </NavLink>
  );
}

function SimClock() {
  const { data } = useClock();
  const now = useSimNow();
  if (!data || now === undefined) return null;
  const { running, time_scale } = data.clock;
  return (
    <div className="flex items-baseline gap-3" title="Simulated time">
      <span className="text-sm text-muted">
        {running ? (time_scale === 1 ? "Real-time speed" : `${time_scale}× speed`) : "Paused"}
      </span>
      <span className="text-sm text-muted">{formatDate(now)}</span>
      <time
        dateTime={new Date(now).toISOString()}
        className={`wide text-2xl font-semibold tabular-nums ${running ? "" : "text-muted"}`}
      >
        {formatTime(now)}
      </time>
      <span className="-ml-1.5 text-sm text-muted">UTC</span>
    </div>
  );
}

/** Anything that makes what is on screen out of date. */
function Problem() {
  const { data, error } = useClock();
  const { connected } = useLive();
  let problem: string | null = null;
  if (error) problem = error.message;
  else if (data && !data.clock.worker_alive)
    problem = "Simulated time has stopped: the worker isn't running, or is still starting up.";
  else if (data && !connected) problem = "Live updates are disconnected. Reconnecting…";
  return (
    <div role="status">
      {problem && (
        <p className="border-t border-line bg-raised">
          <span className="mx-auto block max-w-[100rem] px-4 py-2 sm:px-6">{problem}</span>
        </p>
      )}
    </div>
  );
}
