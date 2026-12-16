import { type ReactNode, useId } from "react";

interface CardProps {
  title: string;
  about: string;
  children: ReactNode;
}

export function Card({ title, about, children }: CardProps) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="card p-5">
      <h2 id={id} className="text-lg font-semibold">
        {title}
      </h2>
      <p className="mb-4 text-muted">{about}</p>
      {children}
    </section>
  );
}
