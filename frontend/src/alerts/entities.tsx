import { Fragment } from "react";
import { Link } from "react-router";
import type { Alert } from "../api/client";
import { pivotPath } from "../lib/entities";

/** Who and what an alert is about: "From 192.0.2.1 to srv-web-02, user deploy". */
export function AlertEntities({ alert }: { alert: Alert }) {
  const { source, target, user } = alert;
  const parts = [
    { before: "From ", entity: source },
    { before: source ? " to " : "On ", entity: target },
    { before: source || target ? ", user " : "User ", entity: user },
  ];
  // Alerts raised before this was recorded don't have any.
  if (!source && !target && !user) return null;
  return (
    <p>
      {parts.map(
        ({ before, entity }) =>
          entity && (
            <Fragment key={before}>
              {before}
              <Link
                to={pivotPath(entity.type, entity.value)}
                className="link"
                title={`See everything about ${entity.value}`}
              >
                {entity.value}
              </Link>
            </Fragment>
          ),
      )}
    </p>
  );
}
