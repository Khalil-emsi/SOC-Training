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
export type LiveEvent =
  | { type: "ready" }
  | { type: "alert.new" | "sla.warning" | "sla.breached"; at: string; data: AlertData }
  | { type: "incident.updated" | "clock.updated" | "simulation.reset"; at: string };

export interface Notice {
  key: string;
  kind: "alert.new" | "sla.warning" | "sla.breached";
  alert: AlertData;
}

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

    const handle = (event: LiveEvent) => {
      switch (event.type) {
        case "ready": // what happened before this moment was not pushed to us
          setConnected(true);
          refresh("alerts", "incident", "clock");
          break;
        case "clock.updated":
          refresh("clock");
          break;
        case "incident.updated":
          refresh("alerts", "incident");
          break;
        case "simulation.reset":
          setNotices([]);
          refresh("alerts", "incident", "clock");
          break;
        default: {
          refresh("alerts", "incident");
          const key = `${event.type}-${event.data.alert_id}-${event.at}`;
          const notice: Notice = { key, kind: event.type, alert: event.data };
          const sameAlert = (n: Notice) => n.alert.alert_id === notice.alert.alert_id;
          setNotices((all) => [...all.filter((n) => !sameAlert(n)), notice].slice(-MAX_NOTICES));
          const timer = setTimeout(() => {
            timers.delete(timer);
            dismiss(key);
          }, NOTICE_MS);
          timers.add(timer);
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
