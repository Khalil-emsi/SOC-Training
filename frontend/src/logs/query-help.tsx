const EXAMPLES = [
  ["event.outcome:failure", "one exact value"],
  ["user.name:(root OR admin)", "either value"],
  ["event.action:ssh_login AND NOT user.name:deploy", "combine and exclude"],
  ["event.action:email_delivered", "one kind of event, here emails"],
  ['source.ip:"10.10.0.0/16"', "a whole network"],
  ["host.name:srv-*", "anything starting like this"],
  ["process.command_line.text:backup", "a word inside a command line"],
  ["source.bytes:>1000000", "more than a megabyte sent"],
] as const;

export function QueryHelp() {
  return (
    <>
      <button type="button" className="link" popoverTarget="query-help">
        How to write a query
      </button>
      <div
        id="query-help"
        popover="auto"
        className="m-auto w-[44rem] max-w-[calc(100vw-2rem)] rounded-lg border border-line bg-panel p-6 text-ink shadow-xl shadow-night/20 backdrop:bg-night/40"
      >
        <h2 className="text-lg font-semibold">How to write a query</h2>
        <p className="mt-1 text-muted">
          Plain words search the log message. Write AND, OR and NOT in capitals. Open any event to
          see its fields, and select a value to filter on it.
        </p>
        <dl className="mt-4 grid gap-x-6 gap-y-2 sm:grid-cols-[auto_1fr]">
          {EXAMPLES.map(([query, meaning]) => (
            <div key={query} className="contents">
              <dt className="font-mono text-sm leading-6">{query}</dt>
              <dd className="text-muted">{meaning}</dd>
            </div>
          ))}
        </dl>
      </div>
    </>
  );
}
