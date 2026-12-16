import { useClock } from "../api/clock";
import { useSetClock } from "../api/simulation";

const SPEEDS = [1, 5, 10, 30, 60];

export function TimeControls() {
  const { data } = useClock();
  const set = useSetClock();
  const running = data?.clock.running ?? false;
  const speed = data?.clock.time_scale ?? 1;
  const speeds = [...new Set([...SPEEDS, speed])].sort((a, b) => a - b);

  return (
    <fieldset disabled={set.isPending} className="grid grid-cols-2 gap-2">
      <legend className="sr-only">Simulated time</legend>
      <button type="button" className="button" onClick={() => set.mutate({ running: !running })}>
        {running ? "Pause time" : "Resume time"}
      </button>
      <label className="field flex items-center gap-2">
        Speed
        <select
          className="min-w-0 grow bg-panel font-medium"
          value={speed}
          onChange={(e) => set.mutate({ time_scale: Number(e.target.value) })}
        >
          {speeds.map((s) => (
            <option key={s} value={s}>
              {s}×
            </option>
          ))}
        </select>
      </label>
      <button type="button" className="button" onClick={() => set.mutate({ advance: "5m" })}>
        Skip 5 min
      </button>
      <button type="button" className="button" onClick={() => set.mutate({ advance: "15m" })}>
        Skip 15 min
      </button>
      {set.error && (
        <p role="alert" className="col-span-2 text-p1">
          {set.error.message}
        </p>
      )}
    </fieldset>
  );
}
