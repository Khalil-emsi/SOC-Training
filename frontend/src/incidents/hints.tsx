import { Link } from "react-router";
import type { Incident } from "../api/client";
import { useShowHint } from "../api/incidents";
import { toParams } from "../lib/search";

/** Help for an analyst who is stuck, one step at a time. `from` is where searches start. */
export function Hints({ incident, from }: { incident: Incident; from: string }) {
  const next = useShowHint(incident.id);
  const { shown, total } = incident.hints;
  const left = total - shown.length;
  const canAsk = incident.status === "in_progress" && left > 0;
  if (!canAsk && shown.length === 0) return null;

  return (
    <section aria-labelledby="hints" className="card p-5">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
        <div>
          <h2 id="hints" className="text-xl font-semibold">
            Hints
          </h2>
          {canAsk && (
            <p className="text-muted">
              {shown.length === 0
                ? "Not sure what to do next? Hints don't lower your score."
                : `${left} more if you need ${left === 1 ? "it" : "them"}.`}
            </p>
          )}
        </div>
        {canAsk && (
          <button
            type="button"
            className="button"
            disabled={next.isPending}
            onClick={() => next.mutate()}
          >
            {shown.length === 0 ? "Show a hint" : "Show the next hint"}
          </button>
        )}
      </div>
      <ol aria-live="polite" className="mt-3 grid list-decimal gap-2 pl-5 empty:hidden">
        {shown.map((hint) => (
          <li key={hint} className="max-w-prose pl-1 marker:text-muted">
            <HintText text={hint} from={from} />
          </li>
        ))}
      </ol>
      {next.error && (
        <p role="alert" className="mt-2 text-p1">
          {next.error.message}
        </p>
      )}
    </section>
  );
}

/** Text between backticks is a log query: it becomes a link that runs it. */
function HintText({ text, from }: { text: string; from: string }) {
  return text.split("`").map((part, i) =>
    i % 2 === 0 ? (
      part
    ) : (
      <Link
        key={part}
        to={`/logs?${toParams({ text: part, filters: [], last: "", from })}`}
        className="link font-mono text-[0.875em]"
      >
        {part}
      </Link>
    ),
  );
}
