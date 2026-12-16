import type { components } from "./schema";

type Schemas = components["schemas"];
export type Alert = Schemas["AlertOut"];
export type Severity = Schemas["Severity"];
export type Clock = Schemas["ClockOut"];
export type ClockChange = Schemas["ClockIn"];
export type SearchResult = Schemas["SearchOut"];
export type Incident = Schemas["IncidentDetail"];
export type IncidentSummary = Schemas["IncidentSummary"];
/** The engine's own record of an incident (backend/app/engine/incident.py), hidden parts too. */
export type Truth = Omit<Schemas["TruthOut"], "incident"> & {
  incident: {
    outcome: string | null;
    score: number;
    timeline: { at: string; kind: string; message: string }[];
    actions: {
      action: ActionName;
      target: string | null;
      requested_at: string;
      score: number;
      feedback: string | null;
    }[];
  };
};
export type Player = Schemas["PlayerOut"];
export type Progress = Schemas["ProgressOut"];
export type Review = Schemas["Review"];
export type Classification = Schemas["Classification"];
export type IncidentAction = Schemas["ActionOut"];
export type ActionName = Schemas["ActionName"];
export type ActionRequest = Schemas["ActionIn"];
export type ActionSpec = Schemas["ActionSpecOut"];
export type Assets = Schemas["AssetsOut"];
export type Host = Schemas["Host"];
export type User = Schemas["User"];
export type Pivot = Schemas["PivotOut"];
export type Bucket = Schemas["BucketOut"];

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, init);
  } catch {
    throw new ApiError(0, "Can't reach the server. Is `docker compose up` running?");
  }
  if (!response.ok) throw new ApiError(response.status, await errorMessage(response));
  return (response.status === 204 ? undefined : await response.json()) as T;
}

/** FastAPI sends `detail` as text for our own errors, as a list for invalid parameters. */
async function errorMessage(response: Response): Promise<string> {
  const body: unknown = await response.json().catch(() => null);
  const detail = body && typeof body === "object" && "detail" in body ? body.detail : null;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return detail.map((d: { msg?: string }) => d.msg).join(". ");
  return `The API isn't responding properly (HTTP ${response.status}). Is it running?`;
}

function send<T>(method: string, path: string, body?: unknown): Promise<T> {
  return request<T>(path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/** A download, not a request: for a plain link. */
export const reportUrl = (id: string) => `/api${incidentPath(id)}/report`;

const incidentPath = (id: string) => `/incidents/${encodeURIComponent(id)}`;

export const api = {
  alerts: () => request<Alert[]>("/alerts"),
  clock: () => request<Clock>("/clock"),
  search: (params: URLSearchParams) => request<SearchResult>(`/search?${params}`),
  openIncident: (id: string) => send<Incident>("POST", `${incidentPath(id)}/open`),
  incident: (id: string) => request<Incident>(incidentPath(id)),
  act: (id: string, body: ActionRequest) =>
    send<IncidentAction>("POST", `${incidentPath(id)}/actions`, body),
  addNote: (id: string, text: string) =>
    send<Schemas["NoteOut"]>("POST", `${incidentPath(id)}/notes`, { text }),
  showHint: (id: string) => send<Schemas["HintsOut"]>("POST", `${incidentPath(id)}/hints`),
  saveSummary: (id: string, summary: string) =>
    send<Schemas["TicketOut"]>("PATCH", `${incidentPath(id)}/ticket`, { summary }),
  actions: () => request<ActionSpec[]>("/actions"),
  assets: () => request<Assets>("/assets"),
  pivot: (type: string, value: string, params: URLSearchParams) =>
    request<Pivot>(`/pivot/${type}/${encodeURIComponent(value)}?${params}`),
  company: () => request<Schemas["CompanyOut"]>("/company"),
  incidents: () => request<IncidentSummary[]>("/incidents"),
  signInOptions: () => request<Schemas["SignInOptions"]>("/auth"),
  signIn: (name: string) => send<Player>("POST", "/auth/local", { name }),
  signOut: () => send<void>("POST", "/auth/sign-out"),
  me: () => request<Player>("/me"),
  deleteAccount: () => send<void>("DELETE", "/me"),
  progress: () => request<Progress>("/me/progress"),
  startIncident: () => send<Schemas["TriggerOut"]>("POST", "/game/incidents"),
  setClock: (change: ClockChange) => send<Clock>("PATCH", "/game/clock", change),
  reset: () => send<void>("POST", "/game/reset", { confirm: true }),
  // Spoilers: only for administrators.
  scenarios: () => request<Schemas["ScenarioOut"][]>("/admin/scenarios"),
  truth: (id: string) => request<Truth>(`/admin${incidentPath(id)}/truth`),
  startChosenIncident: (scenario: string) =>
    send<Schemas["TriggerOut"]>("POST", "/admin/incidents", { scenario_id: scenario }),
};
