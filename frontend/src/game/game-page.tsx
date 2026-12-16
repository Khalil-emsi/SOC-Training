import { useState } from "react";
import { useReset } from "../api/simulation";
import { Card } from "../shell/card";
import { PageTitle } from "../shell/page-title";
import { StartIncident } from "./start-incident";
import { TimeControls } from "./time-controls";

export function GamePage() {
  return (
    <>
      <PageTitle title="Game">
        Controls for your own game. A real analyst wouldn't have this page.
      </PageTitle>
      <div className="grid items-start gap-4 md:grid-cols-2 xl:grid-cols-3">
        <Card title="Start an incident" about="You won't be told which one it is.">
          <StartIncident />
        </Card>
        <Card
          title="Time"
          about="The game has its own clock. Skip ahead when you are waiting. It stands still while you are away."
        >
          <TimeControls />
        </Card>
        <Card
          title="Start over"
          about="Deletes every incident, ticket and log. Your level and results stay."
        >
          <StartOver />
        </Card>
      </div>
    </>
  );
}

function StartOver() {
  const reset = useReset();
  const [confirming, setConfirming] = useState(false);
  return (
    <>
      {confirming ? (
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className="button-main"
            disabled={reset.isPending}
            onClick={() => reset.mutate(undefined, { onSuccess: () => setConfirming(false) })}
          >
            Delete and start over
          </button>
          <button type="button" className="button" onClick={() => setConfirming(false)}>
            Cancel
          </button>
        </div>
      ) : (
        <button type="button" className="button" onClick={() => setConfirming(true)}>
          Start over…
        </button>
      )}
      <p role="status" className="mt-2 text-sm text-muted empty:hidden">
        {reset.isSuccess && !confirming && "Done. A new game is ready in about 10 seconds."}
      </p>
      {reset.error && (
        <p role="alert" className="mt-2 text-p1">
          {reset.error.message}
        </p>
      )}
    </>
  );
}
