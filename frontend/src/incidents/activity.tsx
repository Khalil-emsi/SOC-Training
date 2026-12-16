import { useState } from "react";
import { AlertEntities } from "../alerts/entities";
import { SeverityBadge } from "../alerts/severity";
import type { Incident, IncidentAction } from "../api/client";
import { useSimNow } from "../api/clock";
import { useActionSpecs, useAddNote } from "../api/incidents";
import { type ActivityItem, buildActivity } from "../lib/activity";
import { formatDate, formatSpan, formatTime } from "../lib/time";

/** The record of the incident: alerts, actions with their reasons, and notes. */
export function Activity({ incident }: { incident: Incident }) {
  return (
    <section aria-labelledby="activity">
      <h2 id="activity" className="mb-3 text-xl font-semibold">
        Activity
      </h2>
      <NoteForm incidentId={incident.id} />
      <ol className="mt-5 grid gap-4">
        {buildActivity(incident).map((item) => (
          <li key={item.key} className="grid gap-x-5 sm:grid-cols-[5rem_minmax(0,1fr)]">
            <time
              dateTime={item.at}
              title={formatDate(item.at)}
              className="narrow text-muted tabular-nums"
            >
              {formatTime(item.at)}
            </time>
            <Item item={item} />
          </li>
        ))}
      </ol>
    </section>
  );
}

function Item({ item }: { item: ActivityItem }) {
  switch (item.kind) {
    case "alert":
      return (
        <div className="flex items-start gap-3">
          <SeverityBadge severity={item.alert.severity} />
          <div>
            <p className="font-medium">{item.text}</p>
            <AlertEntities alert={item.alert} />
          </div>
        </div>
      );
    case "action":
      return (
        <div>
          <p>
            <span className="font-medium">{item.text}</span> <Progress action={item.action} />
          </p>
          <p className="break-words whitespace-pre-wrap text-muted">{item.action.note}</p>
        </div>
      );
    case "note":
      return (
        <div className="card px-4 py-2.5">
          <p className="break-words whitespace-pre-wrap">{item.text}</p>
          <p className="text-sm text-muted">Note by {item.author}</p>
        </div>
      );
    case "message":
      return (
        <div className="rounded-xl bg-raised px-4 py-2.5">
          <p>{item.text}</p>
          <p className="text-sm text-muted">Message from {item.sender}</p>
        </div>
      );
    case "event":
      return <p className="text-muted">{item.text}</p>;
  }
}

/** For actions that take time: how long is left, or when it finished. */
function Progress({ action }: { action: IncidentAction }) {
  const { data: specs } = useActionSpecs();
  const now = useSimNow();
  const duration = specs?.find((s) => s.name === action.action)?.duration_seconds ?? 0;
  if (!duration) return null;
  if (action.completed_at) {
    return (
      <span className="text-sm text-muted">finished at {formatTime(action.completed_at)}</span>
    );
  }
  const left = Date.parse(action.requested_at) + duration * 1000 - (now ?? 0);
  return (
    <span className="rounded bg-raised px-2 py-0.5 text-sm tabular-nums">
      {now === undefined || left <= 0 ? "finishing" : `running, ${formatSpan(left)} left`}
    </span>
  );
}

function NoteForm({ incidentId }: { incidentId: string }) {
  const add = useAddNote(incidentId);
  const [text, setText] = useState("");
  return (
    <form
      className="flex flex-wrap items-start gap-2"
      onSubmit={(event) => {
        event.preventDefault();
        add.mutate(text, { onSuccess: () => setText("") });
      }}
    >
      <textarea
        required
        aria-label="New note"
        placeholder="What did you find?"
        rows={2}
        maxLength={4000}
        className="field min-w-60 grow basis-0 resize-y"
        value={text}
        onChange={(e) => setText(e.target.value)}
      />
      <button type="submit" className="button" disabled={add.isPending || !text.trim()}>
        Add note
      </button>
      {add.error && (
        <p role="alert" className="basis-full text-p1">
          {add.error.message}
        </p>
      )}
    </form>
  );
}
