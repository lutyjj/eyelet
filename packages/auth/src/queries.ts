import { queryOptions } from "@tanstack/react-query";

import type { AuthClient } from "./client";

export const authKeys = {
  all: ["loom-auth"] as const,
  options: ["loom-auth", "options"] as const,
  account: ["loom-auth", "account"] as const,
  tokens: ["loom-auth", "tokens"] as const,
};

export function signInOptionsQuery(client: AuthClient) {
  return queryOptions({
    queryKey: authKeys.options,
    queryFn: ({ signal }) => client.getOptions(signal),
  });
}

export function accountQuery(client: AuthClient) {
  return queryOptions({
    queryKey: authKeys.account,
    queryFn: ({ signal }) => client.getAccount(signal),
    retry: false,
  });
}

export function tokensQuery(client: AuthClient) {
  return queryOptions({
    queryKey: authKeys.tokens,
    queryFn: ({ signal }) => client.listTokens(signal),
  });
}
