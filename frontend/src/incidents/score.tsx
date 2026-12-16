import type { Review } from "../api/client";
import { formatDuration } from "../lib/time";

type ScoreData = Review["score"];

const METRICS: Record<ScoreData["metrics"][number]["name"], string> = {
  classification: "Right classification",
  containment: "Attack stopped",
  speed: "Opened in time",
  business: "Business undisturbed",
  evidence: "Evidence saved",
  documentation: "Actions explained",
};

/** Where the grade comes from: each part with its points and the reason for them. */
export function Score({ score }: { score: ScoreData }) {
  return (
    <div className="grid items-start gap-x-10 gap-y-6 lg:grid-cols-[14rem_minmax(0,1fr)]">
      <div>
        <h3 className="text-lg font-semibold">Your grade</h3>
        <p className="flex items-baseline gap-3">
          <span className="wide text-6xl font-semibold">{score.grade}</span>
          <span className="text-muted">{score.total} of 100</span>
        </p>
        <dl className="mt-3 grid gap-1 text-sm">
          <Fact name="Opened after" value={score.detect_seconds} />
          <Fact name="Attack stopped after" value={score.stop_seconds} />
          <div className="flex justify-between gap-3">
            <dt className="text-muted">Hints used (free)</dt>
            <dd className="font-medium tabular-nums">{score.hints_used}</dd>
          </div>
        </dl>
      </div>
      <ul aria-label="Parts of your grade" className="grid gap-3">
        {score.metrics.map((m) => (
          <li
            key={m.name}
            className="grid gap-x-4 gap-y-1 sm:grid-cols-[11rem_8rem_minmax(0,1fr)] sm:items-center"
          >
            <span className="font-medium">{METRICS[m.name]}</span>
            <span className="flex items-center gap-2">
              <span aria-hidden="true" className="h-2 grow rounded-full bg-raised">
                <span
                  className="block h-full rounded-full bg-plume"
                  style={{ width: `${(100 * m.points) / m.max}%` }}
                />
              </span>
              <span className="w-12 text-right text-sm tabular-nums">
                {m.points}/{m.max}
              </span>
            </span>
            <span>{m.why}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Fact({ name, value }: { name: string; value: number | null }) {
  if (value === null) return null;
  return (
    <div className="flex justify-between gap-3">
      <dt className="text-muted">{name}</dt>
      <dd className="font-medium tabular-nums">{formatDuration(value)}</dd>
    </div>
  );
}
