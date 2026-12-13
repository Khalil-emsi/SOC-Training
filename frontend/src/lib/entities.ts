import type { SearchState } from "./search";
import { toParams } from "./search";

export type EntityType = "host" | "user" | "ip";

const FIELDS: Record<string, EntityType> = {
  "host.name": "host",
  "host.hostname": "host",
  "related.hosts": "host",
  "user.name": "user",
  "user.target.name": "user",
  "related.user": "user",
  "host.ip": "ip",
  "source.ip": "ip",
  "destination.ip": "ip",
  "related.ip": "ip",
};

/** The field that lists every entity of a type involved in an event, in any role. */
export const RELATED_FIELD: Record<EntityType, string> = {
  host: "related.hosts",
  user: "related.user",
  ip: "related.ip",
};

export const entityOf = (field: string): EntityType | undefined => FIELDS[field];

export const isEntityType = (type: string | undefined): type is EntityType =>
  type !== undefined && type in RELATED_FIELD;

export const PIVOT_RANGE = "24h";

type Range = Pick<SearchState, "last" | "from" | "to">;

export function pivotPath(type: EntityType, value: string, range?: Range): string {
  const params = range && toParams({ text: "", filters: [], ...range }, PIVOT_RANGE).toString();
  return `/pivot/${type}/${encodeURIComponent(value)}${params ? `?${params}` : ""}`;
}

/** The inventory has department names in lower case. */
export const departmentName = (name: string) => (name === "it" ? "IT" : name);
