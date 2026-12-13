import { useState } from "react";
import { useAct } from "../api/incidents";
import { ACTION_TEXT, CLOSINGS } from "../lib/actions";
import { NoteField } from "./note-field";

/** The final classification. Closing doesn't stop anything that is still going on. */
export function CloseForm({ incidentId }: { incidentId: string }) {
  const act = useAct(incidentId);
  const [action, setAction] = useState<(typeof CLOSINGS)[number]>();
  const [note, setNote] = useState("");

  return (
    <section aria-labelledby="close" className="border-t border-line pt-6">
      <h2 id="close" className="mb-3 text-xl font-semibold">
        Close
      </h2>
      <form
        className="grid gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          if (action) act.mutate({ action, note });
        }}
      >
        <fieldset className="grid gap-2">
          <legend className="mb-1 text-muted">What was it?</legend>
          {CLOSINGS.map((name) => (
            <label key={name} className="flex items-start gap-3">
              <input
                required
                type="radio"
                name="classification"
                className="mt-1.5 accent-plume"
                checked={action === name}
                onChange={() => setAction(name)}
              />
              <span>
                <span className="block font-medium">{labelOf(name)}</span>
                <span className="block text-sm text-muted">{ACTION_TEXT[name].hint}</span>
              </span>
            </label>
          ))}
        </fieldset>
        <NoteField label="Evidence for that" value={note} onChange={setNote} />
        <button type="submit" className="button" disabled={act.isPending}>
          Close incident
        </button>
        {act.error && (
          <p role="alert" className="text-p1">
            {act.error.message}
          </p>
        )}
      </form>
    </section>
  );
}

/** "Close as true positive" -> "True positive" */
function labelOf(name: (typeof CLOSINGS)[number]): string {
  const text = ACTION_TEXT[name].label.replace(/^Close as /, "");
  return text.charAt(0).toUpperCase() + text.slice(1);
}
