import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import type { Alert, Incident, Pivot, Player, Progress, Review } from "./api/client";
import { createQueryClient } from "./api/query-client";
import { App } from "./app";

const NOW = "2026-01-15T03:10:00Z";

const ALERT: Alert = {
  id: 1,
  incident_id: "INC-0001",
  rule: "Multiple failed SSH logins",
  source: { type: "ip", value: "192.0.2.1" },
  target: { type: "host", value: "srv-web-02" },
  user: null,
  severity: "P3",
  status: "new",
  assignee: null,
  raised_at: "2026-01-15T03:00:00Z",
  sla_due_at: "2026-01-15T03:30:00Z",
  acknowledged_at: null,
  sla_breached: false,
};

const PLAYER: Player = { name: "Sam", level: "Trainee", is_admin: true };

const PROGRESS: Progress = {
  closed: 2,
  handled_well: 2,
  average: 81,
  next_level: "Junior analyst",
  still_needed: 1,
  good_enough: 60,
  results: [
    {
      id: 2,
      incident_id: "INC-0001",
      title: "Multiple failed SSH logins",
      score: 92,
      grade: "A",
      hints_used: 1,
      counted: true,
      closed_at: "2026-12-15T10:00:00Z",
    },
    {
      id: 1,
      incident_id: null,
      title: "Large upload",
      score: 30,
      grade: "F",
      hints_used: 0,
      counted: false,
      closed_at: "2026-12-14T10:00:00Z",
    },
  ],
};

const EVENT = {
  "@timestamp": "2026-01-15T03:05:00.000Z",
  message: "Accepted password for deploy",
  host: { name: "srv-web-02" },
  user: { name: "deploy" },
};

const INCIDENT: Incident = {
  id: "INC-0001",
  title: "Multiple failed SSH logins",
  severity: "P3",
  status: "in_progress",
  assignee: "analyst",
  business_impact: 0,
  detected_at: "2026-01-15T03:00:00Z",
  opened_at: "2026-01-15T03:05:00Z",
  alerts: [{ ...ALERT, status: "in_progress", assignee: "analyst" }],
  actions: [],
  ticket: { summary: "", classification: null, escalated: false, closed_at: null, notes: [] },
  findings: [],
  hints: { shown: [], total: 2 },
  timeline: [],
  review: null,
};

const REVIEW: Review = {
  verdict: "wrong",
  title: "SSH brute force",
  chosen: "false_positive",
  best: "true_positive",
  accepted: false,
  why: "Nobody at the company asked for that.",
  attack: "active",
  score: {
    total: 37,
    grade: "F",
    metrics: [
      { name: "classification", points: 0, max: 25, why: "You chose the wrong classification." },
      { name: "speed", points: 10, max: 10, why: "You opened the alert in time." },
    ],
    detect_seconds: 300,
    stop_seconds: null,
    damage: 20,
    business_impact: 0,
    hints_used: 1,
  },
  timeline: [
    {
      at: "2026-01-15T02:55:00Z",
      side: "attacker",
      message: "Guessing passwords",
      after_closing: false,
    },
    { at: NOW, side: "analyst", message: "Incident closed", after_closing: false },
    {
      at: "2026-01-15T04:00:00Z",
      side: "attacker",
      message: "Stealing data",
      after_closing: true,
    },
  ],
  missed: ["03:05: Somebody logged in. No alert told you: this was only in the logs."],
  techniques: [
    { id: "T1110", name: "Brute Force", url: "https://attack.mitre.org/techniques/T1110/" },
  ],
  actions: [
    {
      actions: [
        { action: "disable_account", target: "deploy" },
        { action: "kill_sessions", target: "deploy" },
      ],
      verdict: "good",
      why: "The attacker was thrown out.",
    },
  ],
  steps: [
    { do: "Search for a successful login.", why: "It means they are inside.", done: null },
    { do: "Block the address.", why: "It stops the guessing.", done: false },
  ],
};

const SPECS = [
  { name: "kill_sessions", target_type: "user", duration_seconds: 0 },
  { name: "collect_forensics", target_type: "host", duration_seconds: 900 },
];

const DEPLOY = {
  username: "deploy",
  display_name: "Deployment",
  title: "",
  department: "IT",
  role: "service",
  vip: false,
  privileged: true,
  service_account: true,
};
const WEB = {
  name: "srv-web-02",
  ip: "10.10.0.12",
  os: "Ubuntu 24.04",
  role: "web-server",
  description: "Customer portal.",
  criticality: "high",
  internet_facing: true,
  owner: null,
};
const ASSETS = {
  company: { name: "Halcyon" },
  networks: [],
  hosts: [
    {
      ...WEB,
      name: "ws-01",
      description: "",
      criticality: "low",
      role: "workstation",
      owner: "deploy",
    },
    WEB,
  ],
  users: [DEPLOY],
  known_external: [],
};

const PIVOT = {
  type: "user",
  value: "deploy",
  host: null,
  user: DEPLOY,
  external: null,
  total: 3,
  start: "2026-01-14T03:10:00Z",
  end: NOW,
  first_seen: "2026-01-15T03:05:00Z",
  last_seen: "2026-01-15T03:05:00Z",
  interval_seconds: 1800,
  timeline: [{ key: "2026-01-15T03:00:00Z", count: 3 }],
  actions: [{ key: "ssh_login", count: 3 }],
  hosts: [{ key: "srv-web-02", count: 3 }],
  users: [{ key: "deploy", count: 3 }],
  ips: [],
  latest: [EVENT],
} as unknown as Pivot;

const TRUTH = {
  scenario_id: "ssh-01",
  scenario_name: "SSH brute force",
  category: "true_positive",
  incident: {
    outcome: "breach",
    score: -20,
    timeline: [
      { at: "2026-01-15T02:55:00Z", kind: "state_entered", message: "Guessing passwords." },
      { at: "2026-01-15T03:00:00Z", kind: "events", message: "40 events" },
    ],
    actions: [
      {
        action: "collect_forensics",
        target: "srv-web-02",
        requested_at: NOW,
        score: 10,
        feedback: "Good evidence.",
      },
    ],
  },
};

class FakeSocket {
  static last: FakeSocket;
  onmessage?: (message: { data: string }) => void;
  onclose?: () => void;
  constructor() {
    FakeSocket.last = this;
  }
  close() {}
  push(event: object) {
    act(() => this.onmessage?.({ data: JSON.stringify(event) }));
  }
}

/** A tiny backend: the tests change `alerts` and look at `calls`. */
let alerts: Alert[];
let incident: Incident;
let sent: unknown[]; // request bodies
let calls: string[];
let searchError: string | null;
let company: { health: number; messages: object[] };
let player: Player | null;
let companyDelay: number;
let ready: boolean;
let signInOptions: { providers: string[]; local: boolean };

function respond(url: string, method: string, body: unknown): [number, unknown] {
  const { pathname } = new URL(url, "http://console");
  if (pathname === "/api/auth") return [200, signInOptions];
  if (pathname === "/api/auth/local") {
    player = { ...PLAYER, name: (body as { name: string }).name };
    return [200, player];
  }
  if (pathname === "/api/auth/sign-out" || (pathname === "/api/me" && method === "DELETE")) {
    player = null;
    return [204, null];
  }
  if (!player) return [401, { detail: "sign in first" }];
  if (pathname === "/api/me") return [200, player];
  if (pathname === "/api/me/progress") return [200, PROGRESS];
  if (pathname === "/api/alerts") return [200, alerts];
  if (pathname === "/api/clock")
    return [200, { now: NOW, time_scale: 1, running: false, worker_alive: true, ready }];
  if (pathname === "/api/search") {
    if (searchError) return [422, { detail: searchError }];
    return [200, { total: 1, start: "2026-01-15T02:10:00Z", end: NOW, hits: [EVENT] }];
  }
  if (pathname === "/api/company") return [200, company];
  if (pathname === "/api/incidents") return [200, [incident]];
  if (pathname === "/api/admin/scenarios")
    return [200, [{ id: "ssh-01", name: "SSH brute force" }]];
  if (pathname === "/api/admin/incidents" || pathname === "/api/game/incidents")
    return [201, { incident_id: "INC-0001" }];
  if (pathname === "/api/admin/incidents/INC-0001/truth") return [200, TRUTH];
  if (pathname === "/api/game/reset") return [204, null];
  if (pathname === "/api/actions") return [200, SPECS];
  if (pathname === "/api/assets") return [200, ASSETS];
  if (pathname === "/api/pivot/user/deploy") return [200, PIVOT];
  if (pathname === "/api/incidents/INC-0001") return [200, incident];
  if (method === "POST" && pathname === "/api/incidents/INC-0001/hints") {
    const shown = ["Search for `event.outcome:success`.", "Second"].slice(
      0,
      incident.hints.shown.length + 1,
    );
    incident = { ...incident, hints: { shown, total: 2 } };
    return [201, incident.hints];
  }
  if (method === "POST" && pathname === "/api/incidents/INC-0001/actions") {
    const request = body as { action: string; target?: string; note: string };
    const action = { target: null, ...request, requested_at: NOW, completed_at: null };
    incident = { ...incident, actions: [...incident.actions, action as never] };
    if (request.action.startsWith("close_")) {
      const classification = request.action.replace("close_", "") as "false_positive";
      incident.status = "closed";
      incident.ticket = { ...incident.ticket, classification, closed_at: NOW };
      incident.review = REVIEW;
    }
    return [200, action];
  }
  if (method === "POST" && pathname === "/api/incidents/INC-0001/open") {
    alerts = alerts.map((a) => ({
      ...a,
      status: "in_progress",
      assignee: "analyst",
      acknowledged_at: NOW,
    }));
    return [200, {}];
  }
  return [404, { detail: `no route ${pathname}` }];
}

beforeEach(() => {
  alerts = [];
  incident = INCIDENT;
  sent = [];
  calls = [];
  searchError = null;
  company = { health: 100, messages: [] };
  player = PLAYER;
  ready = true;
  companyDelay = 0;
  signInOptions = { providers: [], local: true };
  vi.stubGlobal("WebSocket", FakeSocket);
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    calls.push(decodeURIComponent(url).replaceAll("+", " "));
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    if (body) sent.push(body);
    const [status, answer] = respond(url, init?.method ?? "GET", body);
    if (url === "/api/company") await new Promise((done) => setTimeout(done, companyDelay));
    return new Response(status === 204 ? null : JSON.stringify(answer), { status });
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function open(path: string) {
  const client = createQueryClient();
  client.setQueryData(["me"], player); // known already, so that the console shows at once
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  if (player) FakeSocket.last.push({ type: "ready" });
  return userEvent.setup();
}

const pushAlert = () =>
  FakeSocket.last.push({
    type: "alert.new",
    at: ALERT.raised_at,
    data: {
      alert_id: 1,
      incident_id: "INC-0001",
      rule: ALERT.rule,
      severity: "P3",
      target: "srv-web-02",
    },
  });

test("a new alert appears by itself, and opening it assigns it", async () => {
  const user = open("/");
  await screen.findByText(/Nothing is waiting/);

  alerts = [ALERT];
  pushAlert();
  const waiting = await screen.findByRole("region", { name: /Waiting 1/ });
  expect(within(waiting).getByText("20:00")).toBeTruthy(); // 10 of its 30 minutes are gone

  expect(within(waiting).getByText(/^From/).textContent).toBe("From 192.0.2.1 to srv-web-02");
  expect(within(waiting).getByRole("link", { name: "192.0.2.1" }).getAttribute("href")).toBe(
    "/pivot/ip/192.0.2.1",
  );

  await user.click(within(waiting).getByRole("button", { name: "Open incident" }));
  await screen.findByRole("heading", { level: 1, name: ALERT.rule }); // the incident page

  await user.click(screen.getByRole("link", { name: "Alerts" }));
  const inProgress = await screen.findByRole("region", { name: /In progress 1/ });
  expect(within(inProgress).getByText("analyst")).toBeTruthy();
  expect(within(inProgress).getByText(/opened after 10:00/)).toBeTruthy();
});

test("opening an alert leads to its page, however slow the rest is", async () => {
  alerts = [ALERT];
  const user = open("/");
  const button = await screen.findByRole("button", { name: "Open incident" });
  await screen.findByRole("button", { name: /^Business health/ });
  companyDelay = 100; // long enough for the alert to leave the list first
  await user.click(button);
  await screen.findByRole("heading", { level: 1, name: ALERT.rule });
});

test("on the logs page, a new alert is announced until somebody opens it", async () => {
  open("/logs");
  await screen.findByRole("list", { name: "Events" });
  alerts = [ALERT];
  pushAlert();
  expect(await screen.findByText("New alert")).toBeTruthy();

  alerts = [{ ...ALERT, status: "in_progress" }];
  FakeSocket.last.push({ type: "incident.updated", at: NOW });
  await waitFor(() => expect(screen.queryByText("New alert")).toBeNull());
});

test("colleagues complain, and the business health drops", async () => {
  open("/");
  await screen.findByRole("button", { name: "Business health 100 of 100" });
  const message = { incident_id: "INC-0001", sender: "Web team", text: "The website is down" };
  company = { health: 80, messages: [{ ...message, at: NOW }] };
  FakeSocket.last.push({ type: "message.new", at: NOW, data: message });
  await screen.findByRole("button", { name: "Business health 80 of 100" });
  const notice = await screen.findByRole("link", { name: /Message from Web team/ });
  expect(notice.getAttribute("href")).toBe("/incidents/INC-0001");
});

test("losing the connection is visible", async () => {
  open("/");
  await screen.findByText(/Nothing is waiting/);
  expect(screen.queryByText(/disconnected/)).toBeNull();
  act(() => FakeSocket.last.onclose?.());
  expect(await screen.findByText(/disconnected/)).toBeTruthy();
});

test("selecting a value narrows the search, keeping what was typed", async () => {
  const user = open("/logs?last=6h");
  const events = await screen.findByRole("list", { name: "Events" });
  await user.type(screen.getByLabelText("Query"), "a OR b"); // not submitted yet
  await user.click(within(events).getByRole("button", { name: "deploy" }));
  await waitFor(() => expect(calls.at(-1)).toContain('q=(a OR b) AND user.name:"deploy"'));
  expect(calls.at(-1)).toContain("last=6h");

  await user.click(screen.getByRole("button", { name: "Remove filter user.name deploy" }));
  await waitFor(() => expect(calls.at(-1)).toContain("q=a OR b&"));
});

test("an event opens to show every field, and values can be excluded", async () => {
  const user = open("/logs");
  await user.click(await screen.findByRole("button", { name: /Show all fields/ }));
  expect(screen.getByText("host.name")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Exclude host.name srv-web-02" }));
  await waitFor(() => expect(calls.at(-1)).toContain('q=*:* AND NOT host.name:"srv-web-02"'));
});

test("a query error says what is wrong", async () => {
  searchError = "Failed to parse query [a:(b]";
  open("/logs?q=a:(b");
  expect((await screen.findByRole("alert")).textContent).toBe(searchError);
});

test("a response action needs a target and a reason, and shows its progress", async () => {
  const user = open("/incidents/INC-0001");
  const respondForm = within(await screen.findByRole("region", { name: "Respond" }));
  await user.selectOptions(respondForm.getByLabelText("Action"), "Collect forensics");
  expect(await respondForm.findByText(/Takes 15 minutes/)).toBeTruthy();

  await user.click(respondForm.getByRole("button", { name: "Collect forensics" }));
  expect(sent).toEqual([]); // the browser asks for the missing fields

  await user.selectOptions(await respondForm.findByLabelText("Host"), "srv-web-02");
  expect(respondForm.getByText(/Criticality: high/)).toBeTruthy();
  await user.type(respondForm.getByLabelText("Why"), "Unknown login");
  await user.click(respondForm.getByRole("button", { name: "Collect forensics" }));

  const activity = within(screen.getByRole("region", { name: "Activity" }));
  expect(await activity.findByText("Collect forensics srv-web-02")).toBeTruthy();
  expect(activity.getByText("running, 15:00 left")).toBeTruthy();
  expect(sent).toEqual([
    { action: "collect_forensics", target: "srv-web-02", note: "Unknown login" },
  ]);
});

test("closing an incident records the classification and offers to reopen it", async () => {
  const user = open("/incidents/INC-0001");
  const form = within(await screen.findByRole("region", { name: "Close" }));
  await user.click(form.getByRole("radio", { name: /Benign true positive/ }));
  await user.type(form.getByLabelText("Evidence for that"), "Scheduled backup");
  await user.click(form.getByRole("button", { name: "Close incident" }));

  expect(await screen.findByText(/Closed as benign true positive at 03:10/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Reopen incident" })).toBeTruthy();
  expect(screen.queryByRole("region", { name: "Respond" })).toBeNull();
  expect(sent).toEqual([{ action: "close_benign_true_positive", note: "Scheduled backup" }]);
});

test("closing an incident shows whether that was right, and what would have been", async () => {
  const user = open("/incidents/INC-0001");
  const form = within(await screen.findByRole("region", { name: "Close" }));
  expect(screen.queryByText(REVIEW.why)).toBeNull();
  await user.click(form.getByRole("radio", { name: /^False positive/ }));
  await user.type(form.getByLabelText("Evidence for that"), "Just noise");
  await user.click(form.getByRole("button", { name: "Close incident" }));

  const name = "That wasn't the right choice";
  const result = within(await screen.findByRole("region", { name }));
  expect(document.activeElement).toBe(result.getByRole("heading", { name }));
  result.getByText("You closed it as false positive. It should have been true positive.");
  result.getByText(REVIEW.why);
  result.getByText(/^The attacker was still active/);
  result.getByText("Disable account deploy and Kill sessions deploy");
  result.getByText("The attacker was thrown out.");
  result.getByText("It stops the guessing.");
  expect(result.getAllByText(/^You did/)).toHaveLength(1); // not for the search

  result.getByText("37 of 100");
  result.getByText("0/25");
  result.getByText("5 min");
  expect(result.queryByText("Attack stopped after")).toBeNull(); // it never was
  result.getByText(/^03:05: Somebody logged in/);
  const story = result.getByRole("table");
  const rows = within(story).getAllByRole("row").slice(1);
  expect(rows.map((r) => r.textContent)).toEqual([
    "02:55:00Guessing passwords",
    "03:10:00Incident closed",
    "After you closed it",
    "04:00:00Stealing data",
  ]);
  expect(result.getByRole("link", { name: "Download report" }).getAttribute("href")).toBe(
    "/api/incidents/INC-0001/report",
  );
});

test("an incident that no longer exists leads back to the queue", async () => {
  open("/incidents/INC-0099");
  const message = await screen.findByRole("alert");
  expect(within(message).getByRole("link", { name: "Go to the alert queue" })).toBeTruthy();
});

test("a pivot shows who it is and leads on to related hosts and logs", async () => {
  const user = open("/pivot/user/deploy");
  expect(await screen.findByText(/privileged, service account/)).toBeTruthy();
  expect(calls.some((c) => c.includes("/pivot/user/deploy?size=20&last=24h"))).toBe(true);
  expect(screen.getAllByRole("link", { name: "srv-web-02" })[0]?.getAttribute("href")).toBe(
    "/pivot/host/srv-web-02",
  );
  await user.click(screen.getByRole("link", { name: "ssh login" }));
  await waitFor(() =>
    expect(calls.at(-1)).toContain('related.user:"deploy" AND event.action:"ssh_login"'),
  );
  expect(calls.at(-1)).toContain("last=24h");
});

test("assets are sorted by criticality and can be filtered", async () => {
  const user = open("/assets");
  const hosts = await screen.findByRole("region", { name: /Hosts 2/ });
  const names = within(hosts).getAllByRole("rowheader");
  expect(names.map((n) => n.textContent)).toEqual(["srv-web-02", "ws-01"]);
  await user.type(screen.getByLabelText("Find an asset"), "portal");
  expect(within(hosts).queryByText("ws-01")).toBeNull();
});

test("hints are shown one at a time, with searches that can be clicked", async () => {
  const user = open("/incidents/INC-0001");
  const hints = within(await screen.findByRole("region", { name: "Hints" }));
  expect(hints.queryAllByRole("listitem")).toHaveLength(0);

  await user.click(hints.getByRole("button", { name: "Show a hint" }));
  const query = await hints.findByRole("link", { name: "event.outcome:success" });
  expect(query.getAttribute("href")).toContain("/logs?q=event.outcome%3Asuccess&from=");
  expect(hints.getAllByRole("listitem")).toHaveLength(1);

  await user.click(hints.getByRole("button", { name: "Show the next hint" }));
  await waitFor(() => expect(hints.getAllByRole("listitem")).toHaveLength(2));
  expect(hints.queryByRole("button")).toBeNull();
});

test("the tabs lead to each page, and a lookup belongs to Search", async () => {
  const user = open("/pivot/user/deploy");
  const tab = (name: string) => screen.getByRole("link", { name });
  expect(tab("Search").getAttribute("aria-current")).toBe("page");

  for (const [name, title] of [
    ["Search", "Search"],
    ["Assets", "Assets"],
    ["Results", "Results"],
    ["Game", "Game"],
    ["Admin", "Admin"],
    ["Alerts", "Alerts"],
  ] as const) {
    await user.click(tab(name));
    expect(await screen.findByRole("heading", { level: 1, name: title })).toBeTruthy();
    expect(tab(name).getAttribute("aria-current")).toBe("page");
  }
});

test("a random incident is started without spoilers", async () => {
  const user = open("/game");
  await user.click(await screen.findByRole("button", { name: "Start a random incident" }));
  await screen.findByText(/^Started\. Its alert/);
  expect(calls).toContain("/api/game/incidents");
  expect(calls.filter((c) => c.startsWith("/api/admin"))).toEqual([]);
});

test("an administrator can choose the incident", async () => {
  const user = open("/admin");
  await user.click(await screen.findByRole("button", { name: "Start SSH brute force" }));
  await waitFor(() => expect(sent).toEqual([{ scenario_id: "ssh-01" }]));
});

test("a player who isn't an administrator can't get to the answers", async () => {
  player = { ...PLAYER, is_admin: false };
  open("/admin");
  await screen.findByText(/There is no page here/);
  expect(screen.queryByRole("link", { name: "Admin" })).toBeNull();
  expect(screen.getByRole("link", { name: "Game" })).toBeTruthy();
});

test("admin reveals the answer to an incident on request", async () => {
  const user = open("/admin");
  await user.click(await screen.findByRole("button", { name: "Show the answer for INC-0001" }));
  await screen.findByText("A real attack: SSH brute force");
  screen.getByText("The attacker reached their goal. Score so far: -20.");
  screen.getByText("Guessing passwords.");
  screen.getByText("Good evidence.");
  expect(screen.queryByText("40 events")).toBeNull();
});

test("starting over has to be confirmed", async () => {
  const user = open("/game");
  await user.click(await screen.findByRole("button", { name: "Start over…" }));
  expect(sent).toEqual([]);
  await user.click(screen.getByRole("button", { name: "Delete and start over" }));
  await screen.findByText(/^Done\. A new game/);
  expect(sent).toEqual([{ confirm: true }]);
});

test("signing in with a name leads to the game, and signing out back again", async () => {
  player = null;
  const user = open("/");
  await user.type(await screen.findByLabelText("Your name"), "Sam");
  expect(screen.queryByRole("link", { name: /Continue with/ })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Start playing" }));
  expect(sent).toEqual([{ name: "Sam" }]);

  await user.click(await screen.findByRole("link", { name: "Sam, Trainee: your progress" }));
  await user.click(await screen.findByRole("button", { name: "Sign out" }));
  expect(await screen.findByLabelText("Your name")).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Alerts" })).toBeNull();
});

test("signing in with GitHub, and what happens when that fails", async () => {
  player = null;
  signInOptions = { providers: ["github"], local: false };
  open("/?sign-in=failed");
  const github = await screen.findByRole("link", { name: "Continue with GitHub" });
  expect(github.getAttribute("href")).toBe("/api/auth/github/start");
  expect(screen.getByRole("alert").textContent).toMatch(/Please try again/);
  expect(screen.queryByLabelText("Your name")).toBeNull();
});

test("when the session has ended, the sign-in page comes back", async () => {
  open("/");
  await screen.findByText(/Nothing is waiting/);
  player = null;
  FakeSocket.last.push({ type: "clock.updated", at: NOW });
  expect(await screen.findByLabelText("Your name")).toBeTruthy();
});

test("progress shows the level, and what is missing for the next", async () => {
  open("/progress");
  const level = within(await screen.findByRole("region", { name: "Your level" }));
  level.getByText("Trainee");
  expect(level.getByText(/more incident handled well/).textContent).toBe(
    "1 more incident handled well until Junior analyst.",
  );
});

test("results show the grade of each closed incident and lead to its review", async () => {
  const user = open("/results");
  const results = within(await screen.findByRole("region", { name: "Closed incidents" }));
  const rows = results.getAllByRole("row").slice(1);
  expect(rows.map((r) => /Practice/.test(r.textContent ?? ""))).toEqual([false, true]);
  expect(rows[0]?.textContent).toMatch(/^A92 of 100Multiple failed SSH loginsINC-0001/);
  expect(rows[1]?.textContent).toMatch(/^F30 of 100Large uploadFrom an earlier game/);
  // The incident of an earlier game is gone, so only one can be opened.
  expect(results.getAllByRole("link")).toHaveLength(1);
  await user.click(results.getByRole("link", { name: "Multiple failed SSH logins" }));
  expect(await screen.findByRole("heading", { level: 1 })).toBeTruthy();
  expect(calls).toContain("/api/incidents/INC-0001");
});

test("deleting the account has to be confirmed", async () => {
  const user = open("/progress");
  await user.click(await screen.findByRole("button", { name: "Delete account…" }));
  expect(player).not.toBeNull();
  await user.click(screen.getByRole("button", { name: "Delete everything" }));
  expect(await screen.findByLabelText("Your name")).toBeTruthy();
});

test("a new game says that it isn't ready yet", async () => {
  ready = false;
  open("/");
  expect(await screen.findByText(/^Getting your game ready/)).toBeTruthy();
});
