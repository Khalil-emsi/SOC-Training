import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ActionRequest, api } from "./client";

export function useIncident(id: string) {
  return useQuery({ queryKey: ["incident", id], queryFn: () => api.incident(id) });
}

/** A change to an incident: it can show in the queue as well. */
function useChange<T, R>(mutationFn: (variables: T) => Promise<R>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn,
    // Returned so that the mutation stays pending until the page shows the result.
    onSettled: () =>
      Promise.all([
        client.invalidateQueries({ queryKey: ["incident"] }),
        client.invalidateQueries({ queryKey: ["alerts"] }),
      ]),
  });
}

export const useOpenIncident = () => useChange(api.openIncident);
export const useAct = (id: string) => useChange((body: ActionRequest) => api.act(id, body));
export const useAddNote = (id: string) => useChange((text: string) => api.addNote(id, text));
export const useShowHint = (id: string) => useChange(() => api.showHint(id));
export const useSaveSummary = (id: string) =>
  useChange((summary: string) => api.saveSummary(id, summary));

/** Reference data: fixed for as long as the backend runs. */
export function useActionSpecs() {
  return useQuery({ queryKey: ["actions"], queryFn: api.actions, staleTime: Infinity });
}
export function useAssets() {
  return useQuery({ queryKey: ["assets"], queryFn: api.assets, staleTime: Infinity });
}
