import { QueryCache, QueryClient } from "@tanstack/react-query";
import { ApiError } from "./client";

export function createQueryClient(): QueryClient {
  const client: QueryClient = new QueryClient({
    queryCache: new QueryCache({
      // The session has ended: back to the sign-in page.
      onError: (error) => {
        if (error instanceof ApiError && error.status === 401) client.setQueryData(["me"], null);
      },
    }),
    defaultOptions: {
      queries: {
        // A 4xx won't get better by asking again.
        retry: (count, error) => count < 2 && !(error instanceof ApiError && error.status < 500),
      },
    },
  });
  return client;
}
