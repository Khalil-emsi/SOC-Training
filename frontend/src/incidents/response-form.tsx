import { useId, useState } from "react";
import { Link } from "react-router";
import type { ActionName, ActionSpec, Assets } from "../api/client";
import { useAct, useActionSpecs, useAssets } from "../api/incidents";
import { ACTION_TEXT, RESPONSES } from "../lib/actions";
import { pivotPath } from "../lib/entities";
import { NoteField } from "./note-field";

type TargetType = ActionSpec["target_type"];

const TARGET_LABELS: Record<TargetType, string> = {
  host: "Host",
  user: "Account",
  ip: "IP address",
  domain: "Domain",
  cloud_key: "Access key",
  message: "Message ID",
  incident: "",
};

/** One response action, with its target and the reason for it. */
export function ResponseForm({ incidentId }: { incidentId: string }) {
  const { data: specs } = useActionSpecs();
  const act = useAct(incidentId);
  const [action, setAction] = useState<ActionName | "">("");
  const [target, setTarget] = useState("");
  const [note, setNote] = useState("");
  const [done, setDone] = useState("");
  const hintId = useId();

  const specOf = (name: string) => specs?.find((s) => s.name === name);
  const spec = specOf(action);
  const needsTarget = spec !== undefined && spec.target_type !== "incident";
  const minutes = (spec?.duration_seconds ?? 0) / 60;

  const choose = (name: ActionName | "") => {
    // "Disable account" then "Kill sessions" usually go to the same account.
    if (specOf(name)?.target_type !== spec?.target_type) setTarget("");
    setAction(name);
    setDone("");
    act.reset();
  };

  const submit = () => {
    if (!action) return;
    act.mutate(
      { action, target: needsTarget ? target : null, note },
      {
        onSuccess: (record) => {
          const what = [ACTION_TEXT[record.action].label, record.target].filter(Boolean).join(" ");
          setDone(
            !record.completed_at
              ? `${what}: started. The activity will say when it has finished.`
              : record.action === "escalate_l2"
                ? "Escalated to L2."
                : `${what}: done. Check the logs to see what it changed.`,
          );
          setNote("");
        },
      },
    );
  };

  return (
    <section aria-labelledby="respond">
      <h2 id="respond" className="mb-3 text-xl font-semibold">
        Respond
      </h2>
      <form
        className="grid gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          submit();
        }}
      >
        <label className="grid gap-1">
          <span className="text-muted">Action</span>
          <select
            required
            className="field"
            aria-describedby={hintId}
            value={action}
            onChange={(e) => choose(e.target.value as ActionName | "")}
          >
            <option value="">Choose an action</option>
            {RESPONSES.map(([group, names]) => (
              <optgroup key={group} label={group}>
                {names.map((name) => (
                  <option key={name} value={name}>
                    {ACTION_TEXT[name].label}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
        </label>
        <p id={hintId} className="-mt-1 text-sm text-muted empty:hidden">
          {action && ACTION_TEXT[action].hint}
          {minutes > 0 &&
            ` Takes ${minutes} ${minutes === 1 ? "minute" : "minutes"}, and time doesn't stop meanwhile.`}
        </p>
        {needsTarget && <Target type={spec.target_type} value={target} onChange={setTarget} />}
        <NoteField label="Why" value={note} onChange={setNote} />
        <button type="submit" className="button-main" disabled={act.isPending}>
          {action ? ACTION_TEXT[action].label : "Take action"}
        </button>
        <p role="status" className="text-muted empty:hidden">
          {done}
        </p>
        {act.error && (
          <p role="alert" className="text-p1">
            {act.error.message}
          </p>
        )}
      </form>
    </section>
  );
}

interface TargetProps {
  type: TargetType;
  value: string;
  onChange: (value: string) => void;
}

function Target({ type, value, onChange }: TargetProps) {
  const { data: assets } = useAssets();
  const label = TARGET_LABELS[type];
  const options = assets && optionsFor(type, assets);
  if (!options) {
    return (
      <label className="grid gap-1">
        <span className="text-muted">{label}</span>
        <input
          required
          className="field font-mono"
          autoComplete="off"
          spellCheck={false}
          value={value}
          onChange={(e) => onChange(e.target.value)}
        />
      </label>
    );
  }
  const chosen = options.find((o) => o.value === value);
  return (
    <div className="grid gap-1">
      <label className="grid gap-1">
        <span className="text-muted">{label}</span>
        <select required className="field" value={value} onChange={(e) => onChange(e.target.value)}>
          <option value="">Choose one</option>
          {options.map((o) => (
            <option key={o.value} value={o.value}>
              {o.value}
            </option>
          ))}
        </select>
      </label>
      {chosen && (
        <p className="text-sm text-muted">
          {chosen.about}{" "}
          <Link to={pivotPath(type === "host" ? "host" : "user", chosen.value)} className="link">
            See its activity
          </Link>
        </p>
      )}
    </div>
  );
}

interface TargetOption {
  value: string;
  /** What to weigh before acting on it. */
  about: string;
}

function optionsFor(type: TargetType, assets: Assets): TargetOption[] | undefined {
  if (type === "host") {
    return assets.hosts.map((h) => ({
      value: h.name,
      about: `${h.description || `Workstation of ${h.owner}.`} Criticality: ${h.criticality}.`,
    }));
  }
  if (type === "user") {
    return assets.users.map((u) => ({
      value: u.username,
      about: `${[u.display_name, u.title].filter(Boolean).join(", ")}.${u.vip ? " VIP." : ""}`,
    }));
  }
  return undefined;
}
