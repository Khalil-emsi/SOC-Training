import { type QueryClient, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api, type Player } from "./client";

/** Who is signed in. `null` if nobody is. */
export function useMe() {
  return useQuery({
    queryKey: ["me"],
    queryFn: async (): Promise<Player | null> => {
      try {
        return await api.me();
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) return null;
        throw error;
      }
    },
  });
}

export function useSignInOptions() {
  return useQuery({ queryKey: ["sign-in"], queryFn: api.signInOptions });
}

export function useProgress() {
  return useQuery({ queryKey: ["progress"], queryFn: api.progress });
}

/** Nothing of one player may be left on screen for the next. */
function switchTo(client: QueryClient, player: Player | null) {
  client.setQueryData(["me"], player);
  client.removeQueries({ predicate: ({ queryKey }) => queryKey[0] !== "me" });
}

export function useSignIn() {
  const client = useQueryClient();
  return useMutation({ mutationFn: api.signIn, onSuccess: (player) => switchTo(client, player) });
}

export function useSignOut() {
  const client = useQueryClient();
  return useMutation({ mutationFn: api.signOut, onSuccess: () => switchTo(client, null) });
}

export function useDeleteAccount() {
  const client = useQueryClient();
  return useMutation({ mutationFn: api.deleteAccount, onSuccess: () => switchTo(client, null) });
}
