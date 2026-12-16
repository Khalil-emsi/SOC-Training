import { keepPreviousData, useInfiniteQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { api } from "../api/client";
import {
  type Filter,
  parseState,
  type SearchState,
  toLucene,
  toParams,
  withFilter,
  withoutFilter,
} from "../lib/search";
import { formatDate, formatTime } from "../lib/time";
import { PageTitle } from "../shell/page-title";
import { LogList, LogRow } from "./log-row";
import { QueryHelp } from "./query-help";
import { RangePicker } from "./range-picker";

const PAGE = 50;
/** OpenSearch doesn't page any deeper. */
const MAX_RESULTS = 10_000;

function useSearch(state: SearchState) {
  const query = toLucene(state.text, state.filters);
  return useInfiniteQuery({
    queryKey: ["search", query, state.last, state.from, state.to],
    initialPageParam: undefined as { offset: number; start: string; end: string } | undefined,
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams({ q: query, size: String(PAGE) });
      // Later pages reuse the first one's range: "last hour" would have moved on by then.
      const from = pageParam?.start ?? state.from;
      const to = pageParam?.end ?? state.to;
      if (from) params.set("from", from);
      else params.set("last", state.last);
      if (to) params.set("to", to);
      if (pageParam) params.set("offset", String(pageParam.offset));
      return api.search(params);
    },
    getNextPageParam: (_, pages) => {
      const first = pages[0];
      const offset = pages.length * PAGE;
      if (!first || offset >= first.total || offset + PAGE > MAX_RESULTS) return undefined;
      return { offset, start: first.start, end: first.end };
    },
    placeholderData: keepPreviousData,
    refetchOnWindowFocus: false, // results must not change while being read
  });
}

export function LogsPage() {
  const [params, setParams] = useSearchParams();
  const state = parseState(params);
  const [draft, setDraft] = useState(state.text);
  useEffect(() => setDraft(state.text), [state.text]); // browser back and forward
  const search = useSearch(state);
  const first = search.data?.pages[0];
  // Events have no id, so number them. Each new search gives new keys, which closes open rows.
  const events = search.data?.pages.flatMap((page, p) =>
    page.hits.map((doc, i) => ({ key: `${first?.end} ${p * PAGE + i}`, doc })),
  );

  /** Run the search with these changes, and whatever is typed in the box. */
  const run = (changes: Partial<SearchState> = {}) => {
    const next = toParams({ ...state, text: draft.trim(), ...changes });
    if (next.toString() === toParams(state).toString()) search.refetch();
    else setParams(next);
  };
  const addFilter = (filter: Filter) => run({ filters: withFilter(state.filters, filter) });

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
      <div className="-mb-4">
        <PageTitle title="Search">
          Everything the company's machines logged. Search for words, or select a value in the
          results to narrow them down.
        </PageTitle>
      </div>
      <form
        className="flex flex-wrap items-start gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          run();
        }}
      >
        <input
          type="search"
          aria-label="Query"
          className="field min-w-64 grow basis-80 py-2"
          placeholder="Search all events"
          spellCheck={false}
          autoComplete="off"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
        />
        <RangePicker state={state} result={first} onChange={run} />
        <button type="submit" className="button-main py-2">
          Search
        </button>
      </form>

      {state.filters.length > 0 && (
        <ul className="flex flex-wrap gap-2" aria-label="Filters">
          {state.filters.map((f) => (
            <li
              key={`${f.field}:${f.value}`}
              className="flex max-w-full items-center rounded-lg bg-raised"
            >
              <span className="narrow truncate py-1 pl-3">
                {f.exclude && <strong>not </strong>}
                <span className="text-muted">{f.field}</span> {f.value}
              </span>
              <button
                type="button"
                className="px-2.5 py-1 text-muted hover:text-ink"
                aria-label={`Remove filter ${f.field} ${f.value}`}
                onClick={() => run({ filters: withoutFilter(state.filters, f) })}
              >
                ✕
              </button>
            </li>
          ))}
        </ul>
      )}

      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <p role="status" className="text-muted">
          {search.isPending && "Searching…"}
          {first && !search.error && (
            <>
              <strong className="text-ink tabular-nums">{first.total.toLocaleString("en")}</strong>{" "}
              {first.total === 1 ? "event" : "events"} from {formatDate(first.start)}{" "}
              {formatTime(first.start)} to {formatDate(first.end)} {formatTime(first.end)} UTC
            </>
          )}
        </p>
        <QueryHelp />
      </div>

      {search.error ? (
        <p role="alert" className="rounded-lg border border-p1 bg-panel px-4 py-3">
          {search.error.message}
        </p>
      ) : (
        first && (
          <div className={search.isPlaceholderData ? "opacity-50" : ""}>
            {first.total === 0 ? (
              <p className="card px-5 py-6">
                No events match. Try a longer time range, or remove a filter.
              </p>
            ) : (
              <LogList label="Events">
                {events?.map(({ key, doc }) => (
                  <LogRow key={key} doc={doc} onFilter={addFilter} />
                ))}
              </LogList>
            )}
            {search.hasNextPage && (
              <button
                type="button"
                className="button mt-4"
                disabled={search.isFetchingNextPage}
                onClick={() => search.fetchNextPage()}
              >
                {search.isFetchingNextPage ? "Loading…" : "Load older events"}
              </button>
            )}
          </div>
        )
      )}
    </div>
  );
}
