/** The log search, as kept in the page URL so it can be bookmarked and shared. */

export interface Filter {
  field: string;
  value: string;
  exclude: boolean;
}

export interface SearchState {
  text: string;
  filters: Filter[];
  /** Relative range ending now, e.g. "1h". Ignored when `from` is set. */
  last: string;
  from?: string;
  /** Without it the range ends now. */
  to?: string;
}

export const RANGES = [
  ["15m", "Last 15 minutes"],
  ["1h", "Last hour"],
  ["6h", "Last 6 hours"],
  ["24h", "Last 24 hours"],
] as const;

const DEFAULT_RANGE = "1h";

export function parseState(params: URLSearchParams, range = DEFAULT_RANGE): SearchState {
  return {
    text: params.get("q") ?? "",
    filters: params.getAll("f").flatMap(parseFilter),
    last: params.get("last") || range,
    from: validDate(params.get("from")),
    to: validDate(params.get("to")),
  };
}

export function toParams(state: SearchState, range = DEFAULT_RANGE): URLSearchParams {
  const params = new URLSearchParams();
  if (state.text) params.set("q", state.text);
  for (const f of state.filters)
    params.append("f", `${f.exclude ? "-" : "+"}${f.field}:${f.value}`);
  if (state.from || state.to) {
    if (state.from) params.set("from", state.from);
    if (state.to) params.set("to", state.to);
  } else if (state.last !== range) {
    params.set("last", state.last);
  }
  return params;
}

function parseFilter(raw: string): Filter[] {
  const match = /^([+-])([^:]+):(.+)$/s.exec(raw);
  if (!match) return [];
  const [, sign, field = "", value = ""] = match;
  return [{ field, value, exclude: sign === "-" }];
}

function validDate(raw: string | null): string | undefined {
  return raw && !Number.isNaN(Date.parse(raw)) ? raw : undefined;
}

/** Add a filter. The same field and value can't be both required and excluded. */
export function withFilter(filters: Filter[], added: Filter): Filter[] {
  return [...withoutFilter(filters, added), added];
}

export function withoutFilter(filters: Filter[], removed: Filter): Filter[] {
  return filters.filter((f) => f.field !== removed.field || f.value !== removed.value);
}

/** The Lucene query to run: what the analyst typed, narrowed by the filters. */
export function toLucene(text: string, filters: Filter[]): string {
  const typed = text.trim();
  if (!filters.length) return typed;
  const clauses = filters.map(
    (f) => `${f.exclude ? "NOT " : ""}${f.field}:"${f.value.replace(/[\\"]/g, "\\$&")}"`,
  );
  // Lucene finds nothing for a query made only of NOT clauses.
  return [typed ? `(${typed})` : "*:*", ...clauses].join(" AND ");
}

/** `{a: {b: 1}}` -> `[["a.b", ["1"]]]`, sorted by name. Every value is a list, as in ECS. */
export function flattenDoc(doc: Record<string, unknown>): [string, string[]][] {
  const out: [string, string[]][] = [];
  const walk = (node: Record<string, unknown>, prefix: string) => {
    for (const [key, value] of Object.entries(node)) {
      if (Array.isArray(value)) out.push([prefix + key, value.map(String)]);
      else if (value !== null && typeof value === "object")
        walk(value as Record<string, unknown>, `${prefix}${key}.`);
      else if (value != null) out.push([prefix + key, [String(value)]]);
    }
  };
  walk(doc, "");
  return out.sort(([a], [b]) => a.localeCompare(b));
}
