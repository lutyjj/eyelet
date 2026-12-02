export interface Account {
  id: number;
  name: string;
  username?: string;
  administrator: boolean;
}

export interface SignInOptions {
  firstAccount: boolean;
  password: boolean;
  oidc: { name: string } | null;
}

export interface AccessToken {
  id: number;
  name: string;
  readOnly: boolean;
  scopes?: string[];
  createdAt: number;
  lastUsedAt: number | null;
}

export interface CreateTokenInput {
  name: string;
  readOnly?: boolean;
  scopes?: string[];
}

export interface CreateTokenResult {
  token: AccessToken;
  secret: string;
}

export class AuthApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "AuthApiError";
    this.status = status;
  }

  get isUnauthenticated(): boolean {
    return this.status === 401;
  }
}

export interface AuthClient {
  readonly basePath: string;
  oidcStartUrl(): string;
  getOptions(signal?: AbortSignal): Promise<SignInOptions>;
  createFirstAccount(input: { name: string; username: string; password: string }): Promise<Account>;
  signIn(input: { username: string; password: string }): Promise<Account>;
  signOut(): Promise<void>;
  getAccount(signal?: AbortSignal): Promise<Account>;
  listTokens(signal?: AbortSignal): Promise<AccessToken[]>;
  createToken(input: CreateTokenInput): Promise<CreateTokenResult>;
  revokeToken(id: number): Promise<void>;
}

/** Creates a typed HTTP client for `loom-auth`'s `/auth/*` endpoints. */
export function createAuthClient(basePath = "/auth"): AuthClient {
  const prefix = basePath.replace(/\/+$/, "");

  async function request<T>(
    path: string,
    init: { method?: string; body?: unknown; signal?: AbortSignal } = {},
  ): Promise<T> {
    const headers: Record<string, string> = {};
    let body: string | undefined;
    if (init.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(init.body);
    }
    const response = await fetch(`${prefix}${path}`, {
      method: init.method ?? "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers,
      body,
      signal: init.signal,
    });
    if (!response.ok) {
      let message = `Request failed (${response.status})`;
      try {
        const data = (await response.json()) as { message?: string };
        if (typeof data.message === "string" && data.message.length > 0) {
          message = data.message;
        }
      } catch {
        // Non-JSON error response; keep status message.
      }
      throw new AuthApiError(response.status, message);
    }
    if (response.status === 204) {
      return undefined as T;
    }
    return (await response.json()) as T;
  }

  return {
    basePath: prefix,
    oidcStartUrl: () => `${prefix}/oidc`,
    getOptions: (signal) => request<SignInOptions>("/options", { signal }),
    createFirstAccount: async (input) =>
      (await request<{ account: Account }>("/first-account", { method: "POST", body: input })).account,
    signIn: async (input) =>
      (await request<{ account: Account }>("/password", { method: "POST", body: input })).account,
    signOut: () => request<void>("/sign-out", { method: "POST" }),
    getAccount: async (signal) =>
      (await request<{ account: Account }>("/account", { signal })).account,
    listTokens: async (signal) =>
      (await request<{ tokens: AccessToken[] }>("/tokens", { signal })).tokens,
    createToken: (input) => request<CreateTokenResult>("/tokens", { method: "POST", body: input }),
    revokeToken: (id) => request<void>(`/tokens/${id}`, { method: "DELETE" }),
  };
}

export function authErrorMessage(error: unknown): string {
  if (error instanceof AuthApiError) {
    return error.message;
  }
  if (error instanceof Error && error.message) {
    return error.message;
  }
  return "The server could not be reached. Try again in a moment.";
}
