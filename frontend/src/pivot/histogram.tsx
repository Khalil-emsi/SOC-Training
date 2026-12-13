import { useState } from "react";
import type { Bucket } from "../api/client";
import { type Bar, toBars } from "../lib/histogram";
import { formatDate, formatTime } from "../lib/time";

interface HistogramProps {
  buckets: Bucket[];
  intervalSeconds: number;
  start: string;
  end: string;
  onZoom: (from: string, to: string) => void;
}

/** Events over time. One series, so no legend: the line above says what is shown. */
export function Histogram({ buckets, intervalSeconds, start, end, onZoom }: HistogramProps) {
  const [hovered, setHovered] = useState<Bar>();
  const bars = toBars(buckets, intervalSeconds, Date.parse(start), Date.parse(end));
  const peak = bars.reduce((max, bar) => (bar.count > max.count ? bar : max), bars[0] as Bar);
  if (!peak) return null;
  const described = hovered ?? peak;

  return (
    <figure>
      <figcaption className="mb-2 text-sm text-muted">
        {hovered ? "" : "Busiest: "}
        <strong className="text-ink tabular-nums">
          {described.count.toLocaleString("en")} {described.count === 1 ? "event" : "events"}
        </strong>{" "}
        between {formatTime(described.from)} and {formatTime(described.to)}
        {hovered && ". Click to zoom in"}
      </figcaption>
      {/* A mouse shortcut: the time range can also be typed in the fields above. */}
      <div
        aria-hidden="true"
        className="relative h-24 border-b border-edge"
        onPointerLeave={() => setHovered(undefined)}
      >
        {bars.map((bar) => (
          // biome-ignore lint/a11y/noStaticElementInteractions: see above
          // biome-ignore lint/a11y/useKeyWithClickEvents: see above
          <div
            key={bar.from}
            className="group absolute inset-y-0 flex cursor-zoom-in items-end px-px"
            style={{ left: `${bar.left * 100}%`, width: `max(3px, ${bar.width * 100}%)` }}
            onPointerEnter={() => setHovered(bar)}
            onClick={() => {
              setHovered(undefined);
              onZoom(new Date(bar.from).toISOString(), new Date(bar.to).toISOString());
            }}
          >
            <div
              className="w-full rounded-t-[3px] bg-plume/80 group-hover:bg-ink"
              style={{ height: `max(2px, ${(bar.count / peak.count) * 100}%)` }}
            />
          </div>
        ))}
      </div>
      <div className="mt-1 flex justify-between text-sm text-muted tabular-nums">
        <span>
          {formatDate(start)} {formatTime(start)}
        </span>
        <span>
          {formatDate(end)} {formatTime(end)}
        </span>
      </div>
    </figure>
  );
}
