import { type ReactNode, useId, useState } from "react";
import { Link } from "react-router";
import type { Host, User } from "../api/client";
import { useAssets } from "../api/incidents";
import { humanize } from "../lib/actions";
import { departmentName, type EntityType, pivotPath } from "../lib/entities";

const CRITICALITY = ["critical", "high", "medium", "low"];

/** Does any of the values contain what was typed? */
const matches = (typed: string, values: (string | null | undefined)[]) =>
  values.some((v) => v?.toLowerCase().includes(typed.trim().toLowerCase()));

export function AssetsPage() {
  const { data: assets, error } = useAssets();
  const [typed, setTyped] = useState("");
  if (!assets) {
    return error ? <p role="alert">{error.message}</p> : <p className="text-muted">Loading…</p>;
  }
  const hosts = assets.hosts
    .filter((h) =>
      matches(typed, [h.name, h.ip, h.role, h.os, h.description, h.owner, h.criticality]),
    )
    .sort((a, b) => CRITICALITY.indexOf(a.criticality) - CRITICALITY.indexOf(b.criticality));
  const users = assets.users.filter((u) =>
    matches(typed, [u.username, u.display_name, u.title, u.department, ...traitsOf(u)]),
  );
  const external = assets.known_external.filter((e) =>
    matches(typed, [e.name, e.address, e.domain, e.purpose]),
  );

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-8">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-2xl font-semibold">Assets of {assets.company.name}</h1>
        <input
          type="search"
          aria-label="Find an asset"
          placeholder="Name, IP, role, department…"
          className="field w-80 max-w-full"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
        />
      </div>

      <AssetTable title="Hosts" columns={["Name", "Criticality", "What it does", "IP", "System"]}>
        {hosts.map((h) => (
          <tr key={h.name}>
            <Name type="host" value={h.name} />
            <td className={h.criticality === "critical" ? "font-bold" : "text-muted"}>
              {h.criticality}
            </td>
            <td>
              {describe(h)}
              {h.internet_facing && (
                <span className="text-muted"> Reachable from the internet.</span>
              )}
            </td>
            <td className="tabular-nums">{h.ip}</td>
            <td className="text-muted">{h.os}</td>
          </tr>
        ))}
      </AssetTable>

      <AssetTable title="Users" columns={["Account", "Name", "Job", "Department", "Note"]}>
        {users.map((u) => (
          <tr key={u.username}>
            <Name type="user" value={u.username} />
            <td>{u.display_name}</td>
            <td>{u.title}</td>
            <td className="text-muted">{departmentName(u.department)}</td>
            <td className={u.vip ? "font-bold" : ""}>{traitsOf(u).join(", ")}</td>
          </tr>
        ))}
      </AssetTable>

      <AssetTable title="Known external services" columns={["IP", "Domain", "Used for"]}>
        {external.map((e) => (
          <tr key={e.name}>
            <Name type="ip" value={e.address} />
            <td>{e.domain}</td>
            <td>{e.purpose}</td>
          </tr>
        ))}
      </AssetTable>
    </div>
  );
}

const describe = (h: Host) => h.description || `${humanize(h.role)} of ${h.owner}`;

const traitsOf = (u: User): string[] => [
  ...(u.vip ? ["VIP"] : []),
  ...(u.privileged ? ["privileged"] : []),
  ...(u.service_account ? ["service account"] : []),
];

function Name({ type, value }: { type: EntityType; value: string }) {
  return (
    <th scope="row" className="font-medium whitespace-nowrap">
      <Link to={pivotPath(type, value)} className="link">
        {value}
      </Link>
    </th>
  );
}

interface AssetTableProps {
  title: string;
  columns: string[];
  children: ReactNode[];
}

function AssetTable({ title, columns, children }: AssetTableProps) {
  const id = useId();
  return (
    <section aria-labelledby={id}>
      <h2 id={id} className="mb-2 text-xl font-semibold">
        {title} <span className="font-normal text-muted tabular-nums">{children.length}</span>
      </h2>
      {children.length > 0 && (
        <div className="overflow-x-auto">
          <table className="narrow w-full text-left [&_td]:px-3 [&_td]:py-1.5 [&_th]:px-3 [&_th]:py-1.5 [&_tr>*:first-child]:pl-0">
            <thead className="text-muted">
              <tr>
                {columns.map((column) => (
                  <th key={column} scope="col" className="font-normal">
                    {column}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line border-y border-line">{children}</tbody>
          </table>
        </div>
      )}
    </section>
  );
}
