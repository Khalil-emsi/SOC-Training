import type { Severity } from "../api/client";

const COLORS: Record<Severity, string> = {
  P1: "bg-p1 text-panel",
  P2: "bg-p2 text-night",
  P3: "bg-p3 text-night",
  P4: "bg-p4 text-night",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`wide inline-block rounded-md px-2 py-0.5 text-center text-sm leading-5 font-bold ${COLORS[severity]}`}
    >
      {severity}
    </span>
  );
}
