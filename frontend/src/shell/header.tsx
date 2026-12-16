import { type ReactNode, useEffect } from "react";
import { Link, useLocation } from "react-router";
import { useAlerts } from "../api/alerts";
import { useClock, useSimNow } from "../api/clock";
import { useLive } from "../api/live";
import { useMe } from "../api/player";
import { formatDate, formatTime } from "../lib/time";
import { CompanyButton, CompanyPanel } from "./company";
import {
  AdminIcon,
  AlertsIcon,
  AssetsIcon,
  GameIcon,
  IncidentIcon,
  ResultsIcon,
  SearchIcon,
} from "./icons";
import { TimeMenu, TimeMenuButton } from "./time-menu";

export function Header() {
  const { data: player } = useMe();
  const { data: alerts } = useAlerts();
  const waiting = alerts?.filter((a) => a.status === "new").length ?? 0;
  const inProgress = alerts?.filter((a) => a.status === "in_progress") ?? [];
  const incidents = [...new Set(inProgress.map((a) => a.incident_id))].sort();

  useEffect(() => {
    document.title = waiting ? `(${waiting}) Halcyon SOC` : "Halcyon SOC";
  }, [waiting]);

  return (
    <header>
      <div className="deep bg-night text-ink">
        <div className="mx-auto max-w-[90rem] px-4 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 py-3">
            <Link to="/" className="wide flex items-center gap-2.5 text-xl font-semibold">
              <img src="/favicon.svg" alt="" className="size-9" />
              Halcyon SOC
            </Link>
            <div className="flex flex-wrap items-center justify-between gap-x-5 gap-y-2 max-sm:w-full">
              <CompanyButton />
              <SimClock />
              <TimeMenuButton />
              {player && (
                <Link
                  to="/progress"
                  className="max-w-48 rounded-lg px-2 py-1 leading-5 hover:bg-raised"
                  aria-label={`${player.name}, ${player.level}: your progress`}
                >
                  <span className="block truncate font-semibold">{player.name}</span>
                  <span className="block text-sm text-muted">{player.level}</span>
                </Link>
              )}
            </div>
          </div>
          <nav aria-label="Main" className="flex gap-1 overflow-x-auto max-sm:-mx-3">
            <Tab to="/" icon={<AlertsIcon />}>
              Alerts
              {waiting > 0 && (
                <span className="rounded-full bg-p2 px-2 text-sm leading-5 font-semibold text-night tabular-nums">
                  {waiting}
                  <span className="sr-only"> waiting</span>
                </span>
              )}
            </Tab>
            {/* The way back to the ticket after a detour through the logs. */}
            {incidents.map((id) => (
              <Tab key={id} to={`/incidents/${id}`} icon={<IncidentIcon />}>
                {id}
              </Tab>
            ))}
            <Tab to="/logs" also="/pivot/" icon={<SearchIcon />}>
              Search
            </Tab>
            <Tab to="/assets" icon={<AssetsIcon />}>
              Assets
            </Tab>
            <Tab to="/results" icon={<ResultsIcon />}>
              Results
            </Tab>
            <Tab to="/game" icon={<GameIcon />}>
              Game
            </Tab>
            {player?.is_admin && (
              <Tab to="/admin" icon={<AdminIcon />}>
                Admin
              </Tab>
            )}
          </nav>
        </div>
      </div>
      <TimeMenu />
      <CompanyPanel />
      <Problem />
    </header>
  );
}

interface TabProps {
  to: string;
  /** Other pages that belong to this tab start with this. */
  also?: string;
  icon: ReactNode;
  children: ReactNode;
}

/** The open tab has the colour of the page, so that it looks attached to it. */
function Tab({ to, also, icon, children }: TabProps) {
  const { pathname } = useLocation();
  const active = pathname === to || (also !== undefined && pathname.startsWith(also));
  return (
    <Link
      to={to}
      aria-current={active ? "page" : undefined}
      className={`flex shrink-0 items-center gap-2 rounded-t-lg px-3 py-2.5 font-medium -outline-offset-2 sm:px-4 ${active ? "bg-water text-night" : "text-muted hover:bg-raised hover:text-ink"}`}
    >
      {icon}
      {children}
    </Link>
  );
}

function SimClock() {
  const { data } = useClock();
  const now = useSimNow();
  if (!data || now === undefined) return null;
  const { running, time_scale } = data.clock;
  return (
    <div className="flex items-baseline gap-2" title="Simulated time">
      <span className="mr-1 text-sm text-muted max-sm:hidden">
        {running ? (time_scale === 1 ? "Real-time speed" : `${time_scale}× speed`) : "Paused"}
      </span>
      <span className="text-muted">{formatDate(now)}</span>
      <time
        dateTime={new Date(now).toISOString()}
        className={`text-xl font-semibold tabular-nums ${running ? "" : "text-muted"}`}
      >
        {formatTime(now)}
      </time>
      <span className="text-sm text-muted">UTC</span>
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
  else if (data && !data.clock.ready)
    problem =
      "Getting your game ready: writing a day of company logs. This can take half a minute.";
  else if (data && !connected) problem = "Live updates are disconnected. Reconnecting…";
  return (
    <div role="status">
      {problem && (
        <p className="border-b border-line bg-raised">
          <span className="mx-auto block max-w-[90rem] px-4 py-2 sm:px-6">{problem}</span>
        </p>
      )}
    </div>
  );
}
