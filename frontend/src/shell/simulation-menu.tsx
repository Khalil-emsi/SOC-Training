import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, type ClockChange } from "../api/client";
import { useClock } from "../api/clock";

const SPEEDS = [1, 5, 10, 30, 60];

/** Controls over the game itself, kept apart from the analyst's own tools. */
export function SimulationMenu() {
  const client = useQueryClient();
  const { data } = useClock();
  const [confirming, setConfirming] = useState(false);
  const refresh = () => {
    client.invalidateQueries({ queryKey: ["clock"] });
    client.invalidateQueries({ queryKey: ["alerts"] });
  };
  const clock = useMutation({ mutationFn: api.setClock, onSettled: refresh });
  const start = useMutation({ mutationFn: api.startIncident, onSettled: refresh });
  const reset = useMutation({
    mutationFn: api.reset,
    onSettled: refresh,
    onSuccess: () => {
      setConfirming(false);
      start.reset();
    },
  });
  const change = (body: ClockChange) => clock.mutate(body);
  const busy = clock.isPending || start.isPending || reset.isPending;
  const error = clock.error ?? start.error ?? reset.error;
  const running = data?.clock.running ?? false;
  const speed = data?.clock.time_scale ?? 1;
  const speeds = [...new Set([...SPEEDS, speed])].sort((a, b) => a - b);

  const closed = () => {
    setConfirming(false);
    start.reset();
    clock.reset();
    reset.reset();
  };

  return (
    <>
      <button type="button" className="button" popoverTarget="simulation">
        Simulation
      </button>
      <div
        id="simulation"
        popover="auto"
        onToggle={(e) => e.newState === "closed" && closed()}
        className="fixed inset-auto top-16 right-4 m-0 w-80 max-w-[calc(100vw-2rem)] rounded-lg border border-edge bg-panel p-4 text-ink shadow-2xl shadow-black/40 sm:right-6"
      >
        <fieldset disabled={busy} className="grid gap-4">
          <legend className="sr-only">Simulation controls</legend>
          <div>
            <button type="button" className="button-main w-full" onClick={() => start.mutate()}>
              Start a random incident
            </button>
            <p className="mt-1.5 text-sm text-muted" role="status">
              {start.isSuccess
                ? "Started. Some incidents take a while to raise an alert."
                : "You won't be told which one it is."}
            </p>
          </div>

          <div className="grid grid-cols-2 gap-2 border-t border-line pt-4">
            <button type="button" className="button" onClick={() => change({ running: !running })}>
              {running ? "Pause time" : "Resume time"}
            </button>
            <label className="field flex items-center gap-2">
              Speed
              <select
                className="min-w-0 grow bg-water font-medium"
                value={speed}
                onChange={(e) => change({ time_scale: Number(e.target.value) })}
              >
                {speeds.map((s) => (
                  <option key={s} value={s}>
                    {s}×
                  </option>
                ))}
              </select>
            </label>
            <button type="button" className="button" onClick={() => change({ advance: "5m" })}>
              Skip 5 min
            </button>
            <button type="button" className="button" onClick={() => change({ advance: "15m" })}>
              Skip 15 min
            </button>
          </div>

          <div className="border-t border-line pt-4">
            {confirming ? (
              <>
                <p>This deletes every incident, ticket and log.</p>
                <div className="mt-2 flex gap-2">
                  <button type="button" className="button-main" onClick={() => reset.mutate()}>
                    Delete and start over
                  </button>
                  <button type="button" className="button" onClick={() => setConfirming(false)}>
                    Cancel
                  </button>
                </div>
              </>
            ) : (
              <button type="button" className="button w-full" onClick={() => setConfirming(true)}>
                Start over…
              </button>
            )}
          </div>
          {error && (
            <p role="alert" className="text-p1">
              {error.message}
            </p>
          )}
        </fieldset>
      </div>
    </>
  );
}
