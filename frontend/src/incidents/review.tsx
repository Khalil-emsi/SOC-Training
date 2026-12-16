import { useEffect, useRef } from "react";
import { type Incident, type Review as ReviewData, reportUrl } from "../api/client";
import { actionTitle, classificationName } from "../lib/actions";
import { CheckIcon, CrossIcon, DashIcon } from "../shell/icons";
import { Score } from "./score";
import { Story } from "./story";

const HEADLINE: Record<ReviewData["verdict"], string> = {
  right: "You made the right choice",
  partly: "Right choice, but some things could be better",
  wrong: "That wasn't the right choice",
};

const BAND: Record<ReviewData["verdict"], string> = {
  right: "bg-plume text-panel",
  partly: "bg-raised text-ink",
  wrong: "bg-night text-panel",
};

const ATTACK: Record<NonNullable<ReviewData["attack"]>, string> = {
  stopped: "The attack was stopped.",
  paused: "The attack was stopped for now, but the job wasn't finished: see what is missing below.",
  active:
    "The attacker was still active when you closed the incident. Closing doesn't stop an attack. You can reopen the incident and finish the job.",
  breach: "The attacker reached their goal before they were stopped.",
};

const ACTION_VERDICT = {
  good: { icon: <CheckIcon />, text: "Good" },
  no_help: { icon: <DashIcon />, text: "Didn't help" },
  bad: { icon: <CrossIcon />, text: "Not a good choice" },
};

/** What was right, what wasn't, and why. The server only sends it for a closed incident. */
export function Review({ incident }: { incident: Incident }) {
  const { review, status } = incident;
  const heading = useRef<HTMLHeadingElement>(null);
  const before = useRef(status);
  useEffect(() => {
    // Closing happens further down the page: bring the result into view.
    if (before.current === "in_progress" && status === "closed") heading.current?.focus();
    before.current = status;
  }, [status]);
  if (!review) return null;

  const mistakes = review.actions.filter((a) => a.verdict === "bad").length;
  return (
    <section aria-labelledby="result" className="card overflow-hidden">
      <div className={`flex items-center gap-3 px-5 py-4 ${BAND[review.verdict]}`}>
        {review.verdict === "right" ? <CheckIcon /> : null}
        {review.verdict === "partly" ? <DashIcon /> : null}
        {review.verdict === "wrong" ? <CrossIcon /> : null}
        <h2
          id="result"
          ref={heading}
          tabIndex={-1}
          className="scroll-mt-24 text-xl font-semibold outline-none"
        >
          {HEADLINE[review.verdict]}
        </h2>
        <a
          href={reportUrl(incident.id)}
          download
          className="ml-auto shrink-0 rounded-lg border px-3 py-1 font-medium"
        >
          Download report
        </a>
      </div>

      <div className="grid gap-8 p-5">
        <div className="grid max-w-prose gap-2">
          <p className="text-lg font-medium">
            <Choice review={review} />
          </p>
          <p>{review.why}</p>
          {review.attack && <p>{ATTACK[review.attack]}</p>}
          {mistakes > 0 && <p>Some of your actions disrupted the company's normal work.</p>}
        </div>

        <Score score={review.score} />

        {review.missed.length > 0 && (
          <div>
            <h3 className="mb-2 text-lg font-semibold">What you missed</h3>
            <ul className="grid max-w-prose list-disc gap-1 pl-5 marker:text-muted">
              {review.missed.map((text) => (
                <li key={text}>{text}</li>
              ))}
            </ul>
          </div>
        )}

        <div className="grid items-start gap-8 lg:grid-cols-2">
          <div>
            <h3 className="mb-3 text-lg font-semibold">What you did</h3>
            {review.actions.length === 0 && (
              <p className="text-muted">
                You took no action before closing
                {review.attack ? "." : ", which is right: there was nothing to stop."}
              </p>
            )}
            <ul className="grid gap-4">
              {review.actions.map(({ actions, verdict, why }) => {
                const title = actions.map(actionTitle).join(" and ");
                return (
                  <Item key={`${title} ${why}`} icon={ACTION_VERDICT[verdict].icon}>
                    <p className="font-medium">
                      {title} <Mark>{ACTION_VERDICT[verdict].text}</Mark>
                    </p>
                    <p>{why}</p>
                  </Item>
                );
              })}
            </ul>
          </div>
          <div>
            <h3 className="mb-3 text-lg font-semibold">What a good response looks like</h3>
            <ol className="grid gap-4">
              {review.steps.map((step, i) => (
                <Item key={step.do} icon={<span className="tabular-nums">{i + 1}</span>}>
                  <p className="font-medium">
                    {step.do}{" "}
                    {step.done !== null && (
                      <Mark>{step.done ? "You did this" : "You didn't do this"}</Mark>
                    )}
                  </p>
                  <p>{step.why}</p>
                </Item>
              ))}
            </ol>
          </div>
        </div>

        <div>
          <h3 className="mb-2 text-lg font-semibold">What happened, side by side</h3>
          <Story timeline={review.timeline} />
        </div>

        {review.techniques.length > 0 && (
          <div>
            <h3 className="text-lg font-semibold">Learn more</h3>
            <p className="mb-2 max-w-prose text-muted">
              MITRE ATT&CK is a public list of what attackers do.{" "}
              {review.attack
                ? "This attack used these techniques:"
                : "This activity was harmless, but it looks like:"}
            </p>
            <ul className="grid gap-1">
              {review.techniques.map((t) => (
                <li key={t.id}>
                  <a href={t.url} target="_blank" rel="noreferrer" className="link">
                    {t.id}
                  </a>{" "}
                  {t.name}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </section>
  );
}

function Choice({ review }: { review: ReviewData }) {
  const chosen = classificationName(review.chosen);
  const best = classificationName(review.best);
  if (review.chosen === review.best) return `You closed it as ${chosen}, which is correct.`;
  if (review.accepted) return `You closed it as ${chosen}. That counts, but ${best} is more exact.`;
  return `You closed it as ${chosen}. It should have been ${best}.`;
}

function Item({ icon, children }: { icon: React.ReactNode; children: React.ReactNode }) {
  return (
    <li className="grid grid-cols-[1.75rem_1fr] gap-3">
      <span
        aria-hidden="true"
        className="grid size-7 place-items-center rounded-full bg-raised text-sm font-semibold"
      >
        {icon}
      </span>
      <div className="max-w-prose">{children}</div>
    </li>
  );
}

const Mark = ({ children }: { children: string }) => (
  <span className="inline-block rounded-md bg-raised px-2 text-sm font-medium whitespace-nowrap">
    {children}
  </span>
);
