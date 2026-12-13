export interface Bar {
  from: number;
  to: number;
  count: number;
  /** Position and width, as a share of the whole range. */
  left: number;
  width: number;
}

/** Places time buckets on the searched range, so that silence shows as empty space. */
export function toBars(
  buckets: { key: string; count: number }[],
  intervalSeconds: number,
  start: number,
  end: number,
): Bar[] {
  const span = end - start;
  return buckets.flatMap(({ key, count }) => {
    const at = Date.parse(key);
    const from = Math.max(start, at);
    const to = Math.min(end, at + intervalSeconds * 1000);
    if (!count || to <= from) return [];
    return [{ from, to, count, left: (from - start) / span, width: (to - from) / span }];
  });
}
