import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "./client";

/** Controls over the game itself. The console is told about the results over `/ws` as well. */
function useControl<T, R>(mutationFn: (variables: T) => Promise<R>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn,
    onSettled: () =>
      Promise.all(
        ["clock", "alerts", "incidents", "company", "progress"].map((key) =>
          client.invalidateQueries({ queryKey: [key] }),
        ),
      ),
  });
}

export const useSetClock = () => useControl(api.setClock);
/** A random one. */
export const useStartIncident = () => useControl((_: undefined) => api.startIncident());
export const useStartChosenIncident = () => useControl(api.startChosenIncident);
export const useReset = () => useControl((_: undefined) => api.reset());

export function useIncidents() {
  return useQuery({ queryKey: ["incidents"], queryFn: api.incidents });
}
