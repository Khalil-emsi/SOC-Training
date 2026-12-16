import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { api } from "../api/client";
import { formatTime } from "../lib/time";

/** Polled slowly as well: a disruption is forgotten after a day, which nothing announces. */
const useCompany = () =>
  useQuery({ queryKey: ["company"], queryFn: api.company, refetchInterval: 60_000 });

/** How much the analyst's decisions disturb the company. Opens what colleagues say about it. */
export function CompanyButton() {
  const { data } = useCompany();
  if (!data) return null;
  const { health } = data;
  return (
    <button
      type="button"
      popoverTarget="company"
      className="flex items-center gap-2 rounded-lg px-2 py-1 hover:bg-raised"
      aria-label={`Business health ${health} of 100`}
    >
      <span className="text-sm text-muted max-md:hidden">Business health</span>
      <span aria-hidden="true" className="h-2 w-16 rounded-full bg-raised">
        <span
          className={`block h-full rounded-full ${health < 50 ? "bg-p2" : "bg-plume"}`}
          style={{ width: `${health}%` }}
        />
      </span>
      <span className="font-semibold tabular-nums">{health}</span>
    </button>
  );
}

export function CompanyPanel() {
  const { data } = useCompany();
  return (
    <section
      id="company"
      popover="auto"
      aria-labelledby="company-title"
      className="fixed inset-auto top-28 right-4 m-0 max-h-[70vh] w-96 max-w-[calc(100vw-2rem)] overflow-y-auto rounded-xl border border-line bg-panel p-4 text-ink shadow-xl shadow-night/20 sm:top-16 sm:right-6"
    >
      <h2 id="company-title" className="text-lg font-semibold">
        Business health
      </h2>
      <p className="text-muted">
        Starts at 100. It drops when your actions keep colleagues from doing their work, and
        recovers within a day.
      </p>
      {data?.messages.length ? (
        <ul className="mt-3 divide-y divide-line border-t border-line">
          {data.messages.map((m) => (
            <li key={`${m.at} ${m.text}`} className="py-2.5">
              <p className="flex justify-between gap-3">
                <span className="font-semibold">{m.sender}</span>
                <span className="text-sm text-muted tabular-nums">
                  <Link to={`/incidents/${m.incident_id}`} className="link">
                    {m.incident_id}
                  </Link>{" "}
                  {formatTime(m.at)}
                </span>
              </p>
              <p>{m.text}</p>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-3">Nobody has complained.</p>
      )}
    </section>
  );
}
