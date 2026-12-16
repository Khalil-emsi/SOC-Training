import { useState } from "react";
import { Link } from "react-router";
import type { Player, Progress } from "../api/client";
import { useDeleteAccount, useMe, useProgress, useSignOut } from "../api/player";
import { PageTitle } from "../shell/page-title";

export function ProgressPage() {
  const { data: player } = useMe();
  const { data: progress, error } = useProgress();
  if (!player) return null;
  return (
    <>
      <PageTitle title="Your progress">
        Handle incidents well to reach the next level. The grade of each one is under{" "}
        <Link to="/results" className="link">
          Results
        </Link>
        .
      </PageTitle>
      {error && <p role="alert">{error.message}</p>}
      <div className="grid items-start gap-4 md:grid-cols-2">
        {progress && <Level player={player} progress={progress} />}
        <Account player={player} />
      </div>
    </>
  );
}

function Level({ player, progress }: { player: Player; progress: Progress }) {
  const { handled_well, still_needed, next_level } = progress;
  return (
    <section aria-labelledby="level" className="card p-5">
      <h2 id="level" className="text-muted">
        Your level
      </h2>
      <p className="wide text-3xl font-semibold">{player.level}</p>
      {next_level && (
        <>
          <div aria-hidden="true" className="mt-4 h-2 rounded-full bg-raised">
            <div
              className="h-full rounded-full bg-plume"
              style={{ width: `${(100 * handled_well) / (handled_well + still_needed)}%` }}
            />
          </div>
          <p className="mt-2">
            {still_needed} more {still_needed === 1 ? "incident" : "incidents"} handled well until{" "}
            <span className="font-semibold">{next_level}</span>.
          </p>
        </>
      )}
      <dl className="mt-4 grid gap-1 border-t border-line pt-4">
        <Fact name="Incidents closed" value={progress.closed} />
        <Fact name={`Handled well (${progress.good_enough} points or more)`} value={handled_well} />
        {progress.average !== null && <Fact name="Average score" value={progress.average} />}
      </dl>
    </section>
  );
}

function Fact({ name, value }: { name: string; value: number }) {
  return (
    <div className="flex justify-between gap-3">
      <dt className="text-muted">{name}</dt>
      <dd className="font-medium tabular-nums">{value}</dd>
    </div>
  );
}

function Account({ player }: { player: Player }) {
  const signOut = useSignOut();
  const remove = useDeleteAccount();
  const [confirming, setConfirming] = useState(false);
  const problem = signOut.error ?? remove.error;
  return (
    <section aria-labelledby="account" className="card p-5">
      <h2 id="account" className="text-lg font-semibold">
        Account
      </h2>
      <p className="mb-4 text-muted">Signed in as {player.name}.</p>
      {confirming ? (
        <>
          <p className="mb-3">This deletes your game, results and level. They can't be restored.</p>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className="button-main"
              disabled={remove.isPending}
              onClick={() => remove.mutate()}
            >
              Delete everything
            </button>
            <button type="button" className="button" onClick={() => setConfirming(false)}>
              Cancel
            </button>
          </div>
        </>
      ) : (
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className="button"
            disabled={signOut.isPending}
            onClick={() => signOut.mutate()}
          >
            Sign out
          </button>
          <button type="button" className="button" onClick={() => setConfirming(true)}>
            Delete account…
          </button>
        </div>
      )}
      {problem && (
        <p role="alert" className="mt-2 text-p1">
          {problem.message}
        </p>
      )}
    </section>
  );
}
