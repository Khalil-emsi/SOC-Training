import { useQuery } from "@tanstack/react-query";
import { api } from "./client";

export function useAlerts() {
  return useQuery({ queryKey: ["alerts"], queryFn: api.alerts });
}
