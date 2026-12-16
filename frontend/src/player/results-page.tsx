import { Link } from "react-router";
import type { Progress } from "../api/client";
import { useProgress } from "../api/player";
import { PageTitle } from "../shell/page-title";

/** The incidents the player has closed, with the grade of each. */
export function ResultsPage() {
  const { data: progress, error } = useProgress();
  return (
    <>
      <PageTitle title="Results">
        The incidents you have closed, and how well you handled each one.
      </PageTitle>
      {progress ? (
        <Results progress={progress} />
      ) : error ? (
        <p role="alert">{error.message}</p>
      ) : (
        <p className="text-muted">Loading…</p>
      )}
    </>
  );
}

/** When it was played, in real time, unlike everything else in the console. */
const playedAt = (at: string) =>
  new Date(at).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });

function Results({ progress: { results, average } }: { progress: Progress }) {
  if (results.length === 0) {
    return <p className="card px-5 py-6">Close your first incident to see your grade here.</p>;
  }
  return (
    <section aria-label="Closed incidents" className="card p-5">
      <p className="mb-3 text-muted">
        {average !== null && (
          <>
            Average score: <span className="font-semibold text-ink">{average} of 100</span>.{" "}
          </>
        )}
        The grade is from the first time you closed the incident, as you see the answer then.
      </p>
      <div className="overflow-x-auto">
        <table className="w-full text-left">
          <thead className="text-sm text-muted">
            <tr>
              <th className="py-2 pr-6 font-medium">Grade</th>
              <th className="py-2 pr-6 font-medium">Score</th>
              <th className="py-2 pr-6 font-medium">Incident</th>
              <th className="py-2 pr-6 text-right font-medium">Hints used</th>
              <th className="py-2 font-medium">Closed on</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line border-t border-line">
            {results.map((r) => (
              <tr key={r.id}>
                <td className="wide py-3 pr-6 text-3xl font-semibold">{r.grade}</td>
                <td className="py-3 pr-6 whitespace-nowrap tabular-nums">{r.score} of 100</td>
                <th scope="row" className="min-w-56 py-3 pr-6 font-medium">
                  {r.incident_id ? (
                    <Link to={`/incidents/${r.incident_id}`} className="link">
                      {r.title}
                    </Link>
                  ) : (
                    r.title
                  )}
                  <span className="block text-sm font-normal text-muted">
                    {r.incident_id ?? "From an earlier game"}
                    {!r.counted && ". Practice: the answer was known, so it doesn't count"}
                  </span>
                </th>
                <td className="py-3 pr-6 text-right tabular-nums">{r.hints_used}</td>
                <td className="py-3 whitespace-nowrap">{playedAt(r.closed_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
