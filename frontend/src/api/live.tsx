import { useQueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, use, useCallback, useEffect, useState } from "react";
import type { Severity } from "./client";

/** What `/ws` sends (backend/app/events.py). Anything new in the REST API is fetched again. */
interface AlertData {
  alert_id: number;
  incident_id: string;
  rule: string;
  source: string | null;
  target: string | null;
  user: string | null;
  severity: Severity;
}
interface MessageData {
  incident_id: string;
  sender: string;
  text: string;
}
export type LiveEvent =
  | { type: "ready" }
  | { type: "message.new"; at: string; data: MessageData }
  | { type: "alert.new" | "sla.warning" | "sla.breached"; at: string; data: AlertData }
  | { type: "incident.updated" | "clock.updated" | "simulation.reset"; at: string };

export type Notice = { key: string } & (
  | { kind: "alert.new" | "sla.warning" | "sla.breached"; alert: AlertData }
  | { kind: "message.new"; message: MessageData }
);

interface Live {
  connected: boolean;
  notices: Notice[];
  dismiss: (key: string) => void;
}

const LiveContext = createContext<Live>({ connected: false, notices: [], dismiss: () => {} });
export const useLive = () => use(LiveContext);

const RETRY_MS = 2_000;
const NOTICE_MS = 10_000;
const MAX_NOTICES = 3;
/** What changes while playing, as opposed to reference data. */
const EVERYTHING = ["alerts", "incident", "incidents", "clock", "company"];

export function LiveProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient();
  const [connected, setConnected] = useState(false);
  const [notices, setNotices] = useState<Notice[]>([]);
  const dismiss = useCallback((key: string) => {
    setNotices((all) => all.filter((n) => n.key !== key));
  }, []);

  useEffect(() => {
    let socket: WebSocket | undefined;
    let retry: ReturnType<typeof setTimeout> | undefined;
    const timers = new Set<ReturnType<typeof setTimeout>>();
    let stopped = false;

    const refresh = (...keys: string[]) => {
      for (const key of keys) client.invalidateQueries({ queryKey: [key] });
    };

    /** Shows a notice for a while, in place of the ones it makes out of date. */
    const announce = (notice: Notice, replaces: (n: Notice) => boolean = () => false) => {
      setNotices((all) => [...all.filter((n) => !replaces(n)), notice].slice(-MAX_NOTICES));
      const timer = setTimeout(() => {
        timers.delete(timer);
        dismiss(notice.key);
      }, NOTICE_MS);
      timers.add(timer);
    };

    const handle = (event: LiveEvent) => {
      switch (event.type) {
        case "ready": // what happened before this moment was not pushed to us
          setConnected(true);
          refresh(...EVERYTHING);
          break;
        case "clock.updated":
          refresh("clock");
          break;
        case "incident.updated":
          refresh("alerts", "incident", "incidents", "company");
          break;
        case "message.new":
          refresh("company", "incident");
          announce({
            key: `message-${event.at}-${event.data.text}`,
            kind: event.type,
            message: event.data,
          });
          break;
        case "simulation.reset":
          setNotices([]);
          refresh(...EVERYTHING);
          break;
        default: {
          refresh("alerts", "incident", "incidents");
          const alert = event.data;
          announce(
            { key: `${event.type}-${alert.alert_id}-${event.at}`, kind: event.type, alert },
            (n) => "alert" in n && n.alert.alert_id === alert.alert_id,
          );
        }
      }
    };

    const connect = () => {
      socket = new WebSocket(`${location.origin.replace(/^http/, "ws")}/ws`);
      socket.onmessage = (message) => handle(JSON.parse(message.data) as LiveEvent);
      socket.onclose = () => {
        if (stopped) return;
        setConnected(false);
        retry = setTimeout(connect, RETRY_MS);
      };
    };
    connect();

    return () => {
      stopped = true;
      clearTimeout(retry);
      for (const timer of timers) clearTimeout(timer);
      socket?.close();
    };
  }, [client, dismiss]);

  return <LiveContext value={{ connected, notices, dismiss }}>{children}</LiveContext>;
}
