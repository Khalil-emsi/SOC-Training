import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { type ClockReading, simTimeAt } from "../lib/time";
import { api } from "./client";

/** Polled as well as pushed: nothing announces that the worker has died. */
export function useClock() {
  return useQuery({
    queryKey: ["clock"],
    queryFn: async (): Promise<ClockReading> => {
      const clock = await api.clock();
      return { clock, receivedAt: performance.now() };
    },
    refetchInterval: ({ state }) => (state.data?.clock.ready === false ? 1_000 : 5_000),
  });
}

/** Simulated time in epoch ms, ticking between server readings. Undefined until known. */
export function useSimNow(): number | undefined {
  const { data } = useClock();
  const [at, setAt] = useState(() => performance.now());
  const running = data?.clock.running ?? false;
  const fast = (data?.clock.time_scale ?? 1) > 1;
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => setAt(performance.now()), fast ? 200 : 1000);
    return () => clearInterval(timer);
  }, [running, fast]);
  return data && simTimeAt(data, at);
}
