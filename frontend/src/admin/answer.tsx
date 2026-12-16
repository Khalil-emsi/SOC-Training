import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, type IncidentSummary, type Truth } from "../api/client";
import { actionTitle } from "../lib/actions";
import { formatTime } from "../lib/time";

const STATUS = { new: "not opened yet", in_progress: "in progress", closed: "closed" };

const OUTCOMES: Record<string, string> = {
  success: "The attack was stopped.",
  breach: "The attacker reached their goal.",
  benign: "Nobody was attacking. It ended by itself.",
};

export function Answer({ incident }: { incident: IncidentSummary }) {
  const [open, setOpen] = useState(false);
  const { data: truth, error } = useQuery({
    queryKey: ["incident", incident.id, "truth"],
    queryFn: () => api.truth(incident.id),
    enabled: open,
  });
  return (
    <li className="py-3">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
        <p>
          <span className="block font-medium">{incident.title}</span>
          <span className="text-sm text-muted">
            {incident.id}, {STATUS[incident.status]}
          </span>
        </p>
        <button
          type="button"
          className="button"
          aria-expanded={open}
          aria-label={`${open ? "Hide" : "Show"} the answer for ${incident.id}`}
          onClick={() => setOpen(!open)}
        >
          {open ? "Hide the answer" : "Show the answer"}
        </button>
      </div>
      {open && error && <p role="alert">{error.message}</p>}
      {open && truth && <Details truth={truth} />}
    </li>
  );
}

function Details({ truth }: { truth: Truth }) {
  const { category, incident } = truth;
  const stages = incident.timeline.filter((e) => e.kind === "state_entered");
  const judged = incident.actions.filter((a) => a.feedback);
  return (
    <div className="mt-3 grid gap-4 rounded-lg bg-water p-4">
      <div>
        <p className="font-semibold">
          {category === "true_positive" ? "A real attack" : "Harmless activity"}:{" "}
          {truth.scenario_name}
        </p>
        <p>
          {OUTCOMES[incident.outcome ?? ""] ?? "It isn't over yet."} Score so far: {incident.score}.
        </p>
      </div>
      <div>
        <h3 className="font-semibold">What happened behind the scenes</h3>
        <ol className="mt-1 grid gap-1">
          {stages.map((stage) => (
            <li key={`${stage.at} ${stage.message}`} className="grid grid-cols-[5rem_1fr] gap-3">
              <time dateTime={stage.at} className="text-muted tabular-nums">
                {formatTime(stage.at)}
              </time>
              {stage.message}
            </li>
          ))}
        </ol>
      </div>
      {judged.length > 0 && (
        <div>
          <h3 className="font-semibold">Your actions</h3>
          <ul className="mt-1 grid gap-2">
            {judged.map((a) => (
              <li key={`${a.requested_at} ${a.action} ${a.target}`}>
                <span className="font-medium">{actionTitle(a)}</span>{" "}
                <span className="text-muted">
                  ({a.score > 0 && "+"}
                  {a.score} points)
                </span>
                <span className="block">{a.feedback}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
