import { useStartIncident } from "../api/simulation";

export function StartIncident() {
  const start = useStartIncident();
  return (
    <div>
      <button
        type="button"
        className="button-main"
        disabled={start.isPending}
        onClick={() => start.mutate(undefined)}
      >
        Start a random incident
      </button>
      <p role="status" className="mt-2 text-sm text-muted empty:hidden">
        {start.isSuccess && "Started. Its alert can take a moment to appear under Alerts."}
      </p>
      {start.error && (
        <p role="alert" className="mt-2 text-p1">
          {start.error.message}
        </p>
      )}
    </div>
  );
}
