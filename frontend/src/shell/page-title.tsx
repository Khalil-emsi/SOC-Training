import type { ReactNode } from "react";

/** What a tab is for, in one sentence. */
export function PageTitle({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="mb-5">
      <h1 className="text-2xl font-semibold">{title}</h1>
      <p className="text-muted">{children}</p>
    </div>
  );
}
