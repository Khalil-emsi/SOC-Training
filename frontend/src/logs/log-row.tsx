import { type ReactNode, useId, useState } from "react";
import { Link } from "react-router";
import { entityOf, pivotPath } from "../lib/entities";
import { type Filter, flattenDoc } from "../lib/search";
import { formatDate, formatTime } from "../lib/time";

interface LogRowProps {
  doc: Record<string, unknown>;
  onFilter: (filter: Filter) => void;
}

/** Shown on every row; the other fields are in the expanded event. */
const COLUMNS = ["host.name", "user.name", "source.ip"];
/** Not exact values, so they can't be filtered on. */
const UNFILTERABLE = new Set(["@timestamp", "message"]);

const GRID =
  "lg:grid lg:grid-cols-[9.5rem_8.5rem_8rem_8.5rem_minmax(0,1fr)] flex flex-wrap gap-x-4 px-4";

/** A card around the rows, with column names where the rows have columns. */
export function LogList({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="card overflow-hidden">
      <div
        aria-hidden="true"
        className={`${GRID} max-lg:hidden border-b border-line bg-raised/60 py-2 text-sm font-medium text-muted`}
      >
        <span className="pl-4">Time</span>
        <span>Host</span>
        <span>User</span>
        <span>Source IP</span>
        <span>Message</span>
      </div>
      <ul aria-label={label} className="divide-y divide-line">
        {children}
      </ul>
    </div>
  );
}

export function LogRow({ doc, onFilter }: LogRowProps) {
  const [open, setOpen] = useState(false);
  const detailsId = useId();
  const fields = flattenDoc(doc);
  const values = new Map(fields);
  const at = values.get("@timestamp")?.[0];
  const toggle = () => setOpen(!open);

  return (
    <li className={open ? "bg-water/60" : "hover:bg-water/60"}>
      <div className={`${GRID} py-2`}>
        <button
          type="button"
          className="flex gap-2 text-left whitespace-nowrap tabular-nums"
          aria-expanded={open}
          aria-controls={open ? detailsId : undefined}
          onClick={toggle}
        >
          <span aria-hidden="true" className={`text-muted ${open ? "rotate-90" : ""}`}>
            ›
          </span>
          {at && (
            <time dateTime={at}>
              <span className="text-muted">{formatDate(at)}</span> {formatTime(at)}
            </time>
          )}
          <span className="sr-only">{open ? "Hide all fields" : "Show all fields"}</span>
        </button>
        {COLUMNS.map((field) => {
          const value = values.get(field)?.[0];
          return value ? (
            <FilterButton key={field} field={field} value={value} onFilter={onFilter} />
          ) : (
            <span key={field} className="hidden lg:block" />
          );
        })}
        {/* A larger target for the mouse. Keyboards and screen readers have the button above. */}
        {/* biome-ignore lint/a11y/noStaticElementInteractions: see above */}
        {/* biome-ignore lint/a11y/useKeyWithClickEvents: see above */}
        <span className="narrow basis-full cursor-pointer truncate" onClick={toggle}>
          {values.get("message")?.[0]}
        </span>
      </div>
      {open && (
        <dl
          id={detailsId}
          className="grid gap-x-6 gap-y-1 border-t border-line px-4 py-4 sm:grid-cols-[14rem_minmax(0,1fr)] sm:pl-7"
        >
          {fields.map(([field, all]) => (
            <div key={field} className="contents">
              <dt className="text-muted">{field}</dt>
              <dd className="mb-2 min-w-0 sm:mb-0">
                {[...new Set(all)].map((value) =>
                  UNFILTERABLE.has(field) ? (
                    <span key={value} className="break-words">
                      {value}
                    </span>
                  ) : (
                    <span key={value} className="flex items-baseline gap-3">
                      <FilterButton wrap field={field} value={value} onFilter={onFilter} />
                      <button
                        type="button"
                        className="shrink-0 text-sm text-muted hover:text-ink hover:underline"
                        aria-label={`Exclude ${field} ${value}`}
                        onClick={() => onFilter({ field, value, exclude: true })}
                      >
                        exclude
                      </button>
                      <PivotLink field={field} value={value} />
                    </span>
                  ),
                )}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </li>
  );
}

/** Everything about a host, user or IP, whatever its role in the event. */
function PivotLink({ field, value }: { field: string; value: string }) {
  const type = entityOf(field);
  if (!type) return null;
  return (
    <Link
      to={pivotPath(type, value)}
      className="shrink-0 text-sm text-plume hover:underline"
      aria-label={`Pivot on ${type} ${value}`}
    >
      pivot
    </Link>
  );
}

interface FilterButtonProps {
  field: string;
  value: string;
  wrap?: boolean;
  onFilter: (filter: Filter) => void;
}

function FilterButton({ field, value, wrap = false, onFilter }: FilterButtonProps) {
  return (
    <button
      type="button"
      title={`Show only ${field} ${value}`}
      className={`min-w-0 text-left decoration-edge underline-offset-4 hover:underline ${wrap ? "break-all" : "truncate"}`}
      onClick={() => onFilter({ field, value, exclude: false })}
    >
      {value}
    </button>
  );
}
