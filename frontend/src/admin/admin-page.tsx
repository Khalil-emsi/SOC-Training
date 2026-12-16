import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { useIncidents, useStartChosenIncident } from "../api/simulation";
import { Card } from "../shell/card";
import { PageTitle } from "../shell/page-title";
import { Answer } from "./answer";

/** Only for administrators: the API refuses everybody else. */
export function AdminPage() {
  return (
    <>
      <PageTitle title="Admin">
        The answers. Players don't see this page. What you look up here doesn't count towards your
        level.
      </PageTitle>
      <div className="grid items-start gap-4 lg:grid-cols-[24rem_minmax(0,1fr)]">
        <Card
          title="Choose an incident"
          about="For practising one thing, or showing it to somebody. The names give the answer away."
        >
          <ChooseScenario />
        </Card>
        <Card
          title="Answers"
          about="What really happened in an incident of your own game, even before it is closed."
        >
          <Answers />
        </Card>
      </div>
    </>
  );
}

function ChooseScenario() {
  const { data: scenarios, error } = useQuery({
    queryKey: ["scenarios"],
    queryFn: api.scenarios,
    staleTime: Number.POSITIVE_INFINITY,
  });
  const start = useStartChosenIncident();
  const problem = error ?? start.error;
  return (
    <>
      <ul className="grid gap-2">
        {scenarios?.map((s) => (
          <li key={s.id} className="flex items-center justify-between gap-3">
            <span>{s.name}</span>
            <button
              type="button"
              className="button"
              aria-label={`Start ${s.name}`}
              disabled={start.isPending}
              onClick={() => start.mutate(s.id)}
            >
              Start
            </button>
          </li>
        ))}
      </ul>
      <p role="status" className="mt-2 text-sm text-muted empty:hidden">
        {start.isSuccess && "Started."}
      </p>
      {problem && (
        <p role="alert" className="mt-2 text-p1">
          {problem.message}
        </p>
      )}
    </>
  );
}

function Answers() {
  const { data: incidents, error } = useIncidents();
  if (error) return <p role="alert">{error.message}</p>;
  if (!incidents) return null;
  if (!incidents.length) return <p>No incidents yet. Start one to see it here.</p>;
  return (
    <ul className="divide-y divide-line border-t border-line">
      {incidents.map((incident) => (
        <Answer key={incident.id} incident={incident} />
      ))}
    </ul>
  );
}
