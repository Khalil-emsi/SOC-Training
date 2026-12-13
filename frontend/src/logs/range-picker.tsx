import { RANGES, type SearchState } from "../lib/search";
import { fromInput, toInput } from "../lib/time";

interface RangePickerProps {
  state: SearchState;
  /** The range of the results on screen: where a custom range starts from. */
  result?: { start: string; end: string };
  onChange: (changes: Partial<SearchState>) => void;
}

export function RangePicker({ state, result, onChange }: RangePickerProps) {
  const custom = Boolean(state.from || state.to);
  const presets: (readonly [string, string])[] = [...RANGES];
  if (!custom && !presets.some(([value]) => value === state.last)) {
    presets.push([state.last, `Last ${state.last}`]); // typed into the URL
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <select
        aria-label="Time range"
        className="field h-[2.625rem]"
        value={custom ? "custom" : state.last}
        onChange={({ target }) =>
          onChange(
            target.value === "custom"
              ? { from: result?.start, to: result?.end }
              : { last: target.value, from: undefined, to: undefined },
          )
        }
      >
        {presets.map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
        <option value="custom" disabled={!custom && !result}>
          Between two times
        </option>
      </select>
      {custom && (
        <>
          <input
            type="datetime-local"
            aria-label="From, in UTC"
            className="field h-[2.625rem]"
            value={toInput(state.from)}
            onChange={(e) => onChange({ from: fromInput(e.target.value) })}
          />
          <span className="text-muted">to</span>
          {state.to ? (
            <>
              <input
                type="datetime-local"
                aria-label="To, in UTC"
                className="field h-[2.625rem]"
                value={toInput(state.to)}
                onChange={(e) => onChange({ to: fromInput(e.target.value) })}
              />
              {state.from && (
                <button type="button" className="link" onClick={() => onChange({ to: undefined })}>
                  Until now
                </button>
              )}
            </>
          ) : (
            <button
              type="button"
              className="link"
              disabled={!result}
              onClick={() => onChange({ to: result?.end })}
            >
              now
            </button>
          )}
        </>
      )}
    </div>
  );
}
