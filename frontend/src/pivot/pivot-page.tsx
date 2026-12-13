import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { api, type Bucket, type Pivot } from "../api/client";
import { humanize } from "../lib/actions";
import {
  departmentName,
  type EntityType,
  isEntityType,
  PIVOT_RANGE,
  pivotPath,
  RELATED_FIELD,
} from "../lib/entities";
import { type Filter, parseState, type SearchState, toParams } from "../lib/search";
import { formatDate, formatTime } from "../lib/time";
import { LogRow } from "../logs/log-row";
import { RangePicker } from "../logs/range-picker";
import { Histogram } from "./histogram";

const LATEST = 20;

export function PivotPage() {
  const { type, value = "" } = useParams();
  if (!isEntityType(type)) return <p>You can look up a host, a user or an IP address.</p>;
  return <PivotView key={`${type} ${value}`} type={type} value={value} />;
}

function PivotView({ type, value }: { type: EntityType; value: string }) {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const state = parseState(params, PIVOT_RANGE);
  const { last, from, to } = state;
  const { data: pivot, error } = useQuery({
    queryKey: ["pivot", type, value, last, from, to],
    queryFn: () => {
      const query = new URLSearchParams({ size: String(LATEST) });
      if (from) query.set("from", from);
      else query.set("last", last);
      if (to) query.set("to", to);
      return api.pivot(type, value, query);
    },
    placeholderData: keepPreviousData,
    refetchOnWindowFocus: false,
  });

  const setRange = (changes: Partial<SearchState>) =>
    setParams(toParams({ ...state, ...changes }, PIVOT_RANGE));
  // Events have no id. New results get new keys, so that no row stays open on another event.
  const latest = pivot?.latest.map((doc, i) => ({ key: `${pivot.end} ${i}`, doc })) ?? [];
  const self: Filter = { field: RELATED_FIELD[type], value, exclude: false };
  // The same events as here: a host also counts under its IP, which is all firewall logs have.
  const ip = type === "host" && pivot?.host?.ip;
  const search = ip
    ? { text: `${self.field}:"${value}" OR ${RELATED_FIELD.ip}:"${ip}"`, filters: [] }
    : { text: "", filters: [self] };
  const logsPath = (...filters: Filter[]) =>
    `/logs?${toParams({ ...search, filters: [...search.filters, ...filters], last, from, to })}`;

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-6">
      <header className="flex flex-wrap items-start justify-between gap-x-8 gap-y-4">
        <div>
          <h1 className="wide text-2xl leading-8 font-semibold break-all">{value}</h1>
          {pivot && <Identity pivot={pivot} />}
        </div>
        <RangePicker state={state} result={pivot} onChange={setRange} />
      </header>

      {error && (
        <p role="alert" className="rounded-lg border border-p1 px-4 py-3">
          {error.message}
        </p>
      )}
      {pivot && !error && pivot.total === 0 && (
        <p className="rounded-lg border border-line px-4 py-6 text-muted">
          No events in this time range. Try a longer one.
        </p>
      )}
      {pivot && !error && pivot.total > 0 && (
        <>
          <section aria-label="Events over time" className="rounded-lg bg-panel p-4">
            <p className="mb-3">
              <strong className="text-lg tabular-nums">{pivot.total.toLocaleString("en")}</strong>{" "}
              {pivot.total === 1 ? "event" : "events"}
              {pivot.first_seen && pivot.last_seen && (
                <span className="text-muted">
                  , first {when(pivot.first_seen)}, last {when(pivot.last_seen)}
                </span>
              )}
            </p>
            <Histogram
              buckets={pivot.timeline}
              intervalSeconds={pivot.interval_seconds}
              start={pivot.start}
              end={pivot.end}
              onZoom={(zoomFrom, zoomTo) => setRange({ from: zoomFrom, to: zoomTo })}
            />
          </section>

          <div className="grid gap-x-8 gap-y-6 sm:grid-cols-2 xl:grid-cols-4">
            <Ranking
              title="What happened"
              buckets={pivot.actions}
              href={(key) => logsPath({ field: "event.action", value: key, exclude: false })}
              label={humanize}
            />
            <Ranking
              title="Hosts"
              buckets={pivot.hosts}
              href={(k) => pivotPath("host", k, state)}
            />
            <Ranking
              title="Users"
              buckets={pivot.users}
              href={(k) => pivotPath("user", k, state)}
            />
            <Ranking
              title="IP addresses"
              buckets={pivot.ips}
              href={(k) => pivotPath("ip", k, state)}
            />
          </div>

          <section aria-labelledby="latest">
            <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-6">
              <h2 id="latest" className="text-xl font-semibold">
                Latest events
              </h2>
              <Link to={logsPath()} className="link">
                See all in the logs
              </Link>
            </div>
            <ul className="divide-y divide-line border-y border-line">
              {latest.map(({ key, doc }) => (
                <LogRow key={key} doc={doc} onFilter={(f) => navigate(logsPath(f))} />
              ))}
            </ul>
          </section>
        </>
      )}
    </div>
  );
}

const when = (at: string) => `${formatDate(at)} at ${formatTime(at)}`;

/** Who or what this is, as far as the asset inventory knows. */
function Identity({ pivot }: { pivot: Pivot }) {
  const { host, user, external } = pivot;
  if (host) {
    return (
      <div className="max-w-prose text-muted">
        <p>
          {pivot.type === "ip" && (
            <>
              <Link to={pivotPath("host", host.name)} className="link">
                {host.name}
              </Link>
              ,{" "}
            </>
          )}
          {humanize(host.role.replaceAll("-", " "))},{" "}
          <strong className="text-ink">{host.criticality}</strong> criticality
          {host.internet_facing && ", reachable from the internet"}
        </p>
        <p>
          {host.description} {host.os}, {host.ip}
          {host.owner && (
            <>
              , used by{" "}
              <Link to={pivotPath("user", host.owner)} className="link">
                {host.owner}
              </Link>
            </>
          )}
        </p>
      </div>
    );
  }
  if (user) {
    const traits = [
      user.vip && "VIP",
      user.privileged && "privileged",
      user.service_account && "service account",
    ].filter(Boolean);
    return (
      <p className="text-muted">
        {[user.display_name, user.title, `${departmentName(user.department)} department`]
          .filter(Boolean)
          .join(", ")}
        {traits.length > 0 && (
          <>
            , <strong className="text-ink">{traits.join(", ")}</strong>
          </>
        )}
      </p>
    );
  }
  if (external) {
    return (
      <p className="text-muted">
        Known external service: {external.purpose} ({external.domain})
      </p>
    );
  }
  return <p className="text-muted">Not in the asset inventory.</p>;
}

interface RankingProps {
  title: string;
  buckets: Bucket[];
  href: (key: string) => string;
  label?: (key: string) => string;
}

function Ranking({ title, buckets, href, label = (key) => key }: RankingProps) {
  return (
    <section>
      <h2 className="mb-2 font-semibold">{title}</h2>
      {buckets.length ? (
        <ul className="narrow grid gap-1">
          {buckets.map(({ key, count }) => (
            <li key={key} className="flex justify-between gap-4">
              <Link to={href(key)} className="link min-w-0 truncate">
                {label(key)}
              </Link>
              <span className="text-muted tabular-nums">{count.toLocaleString("en")}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-muted">None</p>
      )}
    </section>
  );
}
