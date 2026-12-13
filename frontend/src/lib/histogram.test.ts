import { expect, test } from "vitest";
import { toBars } from "./histogram";

const at = (minute: number) => Date.UTC(2026, 0, 15, 3, minute);
const bucket = (minute: number, count: number) => ({
  key: new Date(at(minute)).toISOString(),
  count,
});

test("bars sit where their time is, so silence stays empty", () => {
  const bars = toBars([bucket(0, 4), bucket(20, 2)], 600, at(0), at(40));
  expect(bars.map((b) => [b.left, b.width, b.count])).toEqual([
    [0, 0.25, 4],
    [0.5, 0.25, 2],
  ]);
});

test("the first and last bars are cut at the edges of the range", () => {
  const bars = toBars([bucket(0, 1), bucket(10, 1)], 600, at(5), at(15));
  expect(bars.map((b) => [b.from, b.to])).toEqual([
    [at(5), at(10)],
    [at(10), at(15)],
  ]);
});
