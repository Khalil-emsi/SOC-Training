import { describe, expect, test } from "vitest";
import {
  type Filter,
  flattenDoc,
  parseState,
  toLucene,
  toParams,
  withFilter,
  withoutFilter,
} from "./search";

const only = (field: string, value: string): Filter => ({ field, value, exclude: false });
const not = (field: string, value: string): Filter => ({ field, value, exclude: true });

describe("toLucene", () => {
  test("leaves a query without filters alone", () => {
    expect(toLucene("  a OR b ", [])).toBe("a OR b");
    expect(toLucene("", [])).toBe("");
  });

  test("applies filters to the whole typed query", () => {
    expect(toLucene("a OR b", [only("user.name", "deploy"), not("host.name", "srv-web-01")])).toBe(
      '(a OR b) AND user.name:"deploy" AND NOT host.name:"srv-web-01"',
    );
  });

  test("an exclusion alone still matches the other events", () => {
    expect(toLucene("", [not("user.name", "root")])).toBe('*:* AND NOT user.name:"root"');
  });

  test("escapes quotes and backslashes", () => {
    expect(toLucene("", [only("user.name", 'HALCYON\\a"b')])).toBe(
      '*:* AND user.name:"HALCYON\\\\a\\"b"',
    );
  });
});

describe("the page URL", () => {
  test("keeps the whole search", () => {
    const state = {
      text: "event.outcome:failure",
      filters: [only("source.ip", "2001:db8::1"), not("file.path", "/a b&c:d")],
      last: "6h",
      from: undefined,
      to: undefined,
    };
    expect(parseState(new URLSearchParams(toParams(state).toString()))).toEqual(state);
  });

  test("a custom range replaces the relative one", () => {
    const from = "2026-01-15T02:00:00.000Z";
    const params = toParams({ text: "", filters: [], last: "6h", from });
    expect(params.toString()).toBe(`from=${encodeURIComponent(from)}`);
  });

  test("ignores what it can't read", () => {
    const state = parseState(new URLSearchParams("f=junk&f=%2Bnovalue:&from=yesterday"));
    expect(state).toEqual({ text: "", filters: [], last: "1h", from: undefined, to: undefined });
  });
});

test("excluding a value replaces the filter that required it", () => {
  const filters = withFilter([only("a", "1"), only("b", "2")], not("a", "1"));
  expect(filters).toEqual([only("b", "2"), not("a", "1")]);
  expect(withoutFilter(filters, only("a", "1"))).toEqual([only("b", "2")]);
});

test("flattenDoc", () => {
  const doc = { b: { d: ["x", "y"], c: 0 }, a: "1", e: null };
  expect(flattenDoc(doc)).toEqual([
    ["a", ["1"]],
    ["b.c", ["0"]],
    ["b.d", ["x", "y"]],
  ]);
});
