import type { Severity } from "../api/client";

const COLORS: Record<Severity, string> = {
  P1: "bg-p1",
  P2: "bg-p2",
  P3: "bg-p3",
  P4: "bg-p4",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`wide inline-block rounded px-1.5 py-0.5 text-center text-sm leading-5 font-bold text-water ${COLORS[severity]}`}
    >
      {severity}
    </span>
  );
}
