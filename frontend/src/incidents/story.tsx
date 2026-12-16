import type { Review } from "../api/client";
import { formatTime } from "../lib/time";

type Moment = Review["timeline"][number];

/** The truth next to what the analyst saw and did. On a phone, one under the other. */
export function Story({ timeline }: { timeline: Moment[] }) {
  const during = timeline.filter((m) => !m.after_closing);
  const after = timeline.filter((m) => m.after_closing);
  return (
    <table className="w-full max-sm:block">
      <thead className="max-sm:sr-only">
        <tr className="text-left text-sm text-muted">
          <th scope="col" className="w-20 pb-2 font-medium">
            Time
          </th>
          <th scope="col" className="w-1/2 pr-6 pb-2 font-medium">
            What really happened
          </th>
          <th scope="col" className="pb-2 font-medium">
            What you saw and did
          </th>
        </tr>
      </thead>
      <tbody className="max-sm:block">
        <Rows moments={during} />
      </tbody>
      {after.length > 0 && (
        <tbody className="max-sm:block">
          <tr className="max-sm:block">
            <th scope="rowgroup" colSpan={3} className="pt-4 pb-1 text-left font-semibold">
              After you closed it
            </th>
          </tr>
          <Rows moments={after} />
        </tbody>
      )}
    </table>
  );
}

function Rows({ moments }: { moments: Moment[] }) {
  return moments.map((m, i) => (
    <tr
      // biome-ignore lint/suspicious/noArrayIndexKey: the same thing can happen twice at once
      key={i}
      className="border-t border-line align-top max-sm:block max-sm:py-2"
    >
      <td className="py-1.5 pr-4 text-muted tabular-nums max-sm:block max-sm:py-0">
        <time dateTime={m.at}>{formatTime(m.at)}</time>
      </td>
      <td className="py-1.5 pr-6 font-medium max-sm:block max-sm:py-0 max-sm:empty:hidden">
        {m.side === "attacker" ? m.message : null}
      </td>
      <td className="py-1.5 max-sm:block max-sm:py-0 max-sm:empty:hidden">
        {m.side === "analyst" ? m.message : null}
      </td>
    </tr>
  ));
}
