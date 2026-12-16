import type { ActionName, Classification } from "../api/client";

interface ActionText {
  label: string;
  /** What it does in general. Never whether it would help in this incident. */
  hint: string;
}

/** Typed as a record so that a new backend action doesn't compile until it is described. */
export const ACTION_TEXT: Record<ActionName, ActionText> = {
  isolate_host: {
    label: "Isolate host",
    hint: "Cuts the host off the network, along with the services it runs.",
  },
  block_ip: {
    label: "Block IP",
    hint: "Drops traffic to and from this address at the firewall.",
  },
  block_domain: {
    label: "Block domain",
    hint: "Stops name lookups for this domain, for the whole company.",
  },
  quarantine_email: {
    label: "Quarantine email",
    hint: "Removes a message from every mailbox.",
  },
  disable_account: {
    label: "Disable account",
    hint: "Refuses new logins. Sessions that are already open stay open.",
  },
  kill_sessions: {
    label: "Kill sessions",
    hint: "Logs the user out everywhere. They can log back in if their credentials still work.",
  },
  revoke_tokens: {
    label: "Revoke tokens",
    hint: "Invalidates the user's API and application tokens.",
  },
  reset_password: {
    label: "Reset password",
    hint: "The old password stops working. Sessions that are already open stay open.",
  },
  rotate_cloud_keys: {
    label: "Rotate cloud keys",
    hint: "Replaces an access key. The old one stops working.",
  },
  collect_forensics: {
    label: "Collect forensics",
    hint: "Captures the memory and disk of the host, to find what was left on it.",
  },
  reimage_host: {
    label: "Reimage host",
    hint: "Wipes the host and reinstalls it. Evidence that wasn't collected is lost.",
  },
  escalate_l2: {
    label: "Escalate to L2",
    hint: "Asks the next level for help. They will want to know what you found.",
  },
  close_true_positive: {
    label: "Close as true positive",
    hint: "A real attack, and it is contained.",
  },
  close_benign_true_positive: {
    label: "Close as benign true positive",
    hint: "The alert is right about what happened, but it was legitimate.",
  },
  close_false_positive: {
    label: "Close as false positive",
    hint: "The alert is wrong: what it describes didn't happen.",
  },
};

export const RESPONSES: [group: string, actions: ActionName[]][] = [
  ["Network and hosts", ["isolate_host", "block_ip", "block_domain", "quarantine_email"]],
  [
    "Accounts and keys",
    ["disable_account", "kill_sessions", "revoke_tokens", "reset_password", "rotate_cloud_keys"],
  ],
  ["Evidence and recovery", ["collect_forensics", "reimage_host"]],
  ["Help", ["escalate_l2"]],
];

export const CLOSINGS = [
  "close_true_positive",
  "close_benign_true_positive",
  "close_false_positive",
] as const satisfies ActionName[];

/** "benign true positive" */
export const classificationName = (classification: Classification) =>
  ACTION_TEXT[`close_${classification}`].label.replace("Close as ", "");

/** "authorized_keys" -> "authorized keys" */
export const humanize = (name: string) => name.replaceAll("_", " ");

/** "Isolate host srv-web-02" */
export const actionTitle = (a: { action: ActionName; target?: string | null }) =>
  [ACTION_TEXT[a.action].label, a.target].filter(Boolean).join(" ");
