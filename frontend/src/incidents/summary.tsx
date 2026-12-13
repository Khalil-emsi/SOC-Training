import { useState } from "react";
import type { Incident } from "../api/client";
import { useSaveSummary } from "../api/incidents";

/** What a colleague reads first. Can still be edited once the incident is closed. */
export function Summary({ incident }: { incident: Incident }) {
  const save = useSaveSummary(incident.id);
  const saved = incident.ticket.summary;
  const [draft, setDraft] = useState<string>(); // undefined while it is as saved
  const text = draft ?? saved;
  const changed = text.trim() !== saved;

  return (
    <section
      aria-labelledby="summary"
      className={incident.status === "in_progress" ? "border-t border-line pt-6" : ""}
    >
      <h2 id="summary" className="mb-1 text-xl font-semibold">
        Ticket summary
      </h2>
      <form
        className="grid gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          save.mutate(text, { onSuccess: () => setDraft(undefined) });
        }}
      >
        <label className="grid gap-2">
          <span className="text-muted">
            What happened, what you did, and what is left to do, for whoever reads this next.
          </span>
          <textarea
            rows={5}
            maxLength={4000}
            className="field resize-y"
            value={text}
            onChange={(e) => setDraft(e.target.value)}
          />
        </label>
        <button type="submit" className="button" disabled={!changed || save.isPending}>
          {changed ? "Save summary" : saved ? "Summary saved" : "Save summary"}
        </button>
        {save.error && (
          <p role="alert" className="text-p1">
            {save.error.message}
          </p>
        )}
      </form>
    </section>
  );
}
