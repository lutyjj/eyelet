# eyelet

The way into a small Rust server, for people and for agents.

| Crate | Gives a server |
|---|---|
| `eyelet-auth` | Passwords, an OpenID Connect provider, browser sessions and personal access tokens over SQLite, with their routes and a Tower layer that asks for them |
| `eyelet-mcp` | An MCP endpoint whose tools are the tagged operations of the server's OpenAPI document, called in the same process with the caller's own token |

Each works without the other, on any Tower stack: axum, or a server smithy-rs generates.

<!-- x-release-please-start-version -->

```toml
eyelet-auth = { git = "https://github.com/lutyjj/eyelet", tag = "v0.3.0" }
eyelet-mcp = { git = "https://github.com/lutyjj/eyelet", tag = "v0.3.0" }
```

<!-- x-release-please-end -->

Each crate's documentation starts with an example: `cargo doc --open -p eyelet-auth -p eyelet-mcp`.

## Sign-in

Copy [`schema.sql`](crates/auth/schema.sql) into a migration of the app's own. The router serves JSON under `Config::mount_prefix`, which must be the path the app mounts it at. A failure answers its status with `{ "message": string }`; a request axum cannot read answers in plain text. Times are Unix seconds.

| Route | Request | Answer |
|---|---|---|
| `GET /options` | | `{ firstAccount, password, oidc: { name } \| null }` |
| `POST /first-account` | `{ name, username, password }` | `201 { account }` and a session cookie, or `409` once an account exists or with password sign-in off |
| `POST /password` | `{ username, password }` | `{ account }` and a session cookie, `401` when either is wrong, or `429` with `Retry-After` |
| `GET /oidc` | | A redirect to the provider, or to `/?signInError=unavailable`; `404` without one |
| `GET /oidc/callback` | The provider's redirect, registered there as `{public_url}{mount_prefix}/oidc/callback` | A redirect to `/` with a session cookie, or to `/?signInError=refused` or `unavailable` |
| `POST /sign-out` | | `204` |
| `GET /account` | | `{ account }`, or `401` |
| `GET /tokens` | | `{ tokens: [{ id, name, readOnly, scopes?, createdAt, lastUsedAt }] }` |
| `POST /tokens` | `{ name, readOnly?, scopes? }` | `201 { token, secret }`, or `422` for any other field |
| `DELETE /tokens/{id}` | | `204`, or `404` |

An `account` is `{ id, name, username?, administrator }`; the first one is the administrator. A token acts as its account, but cannot list, create or revoke tokens or sign out (`403`). The app gives scopes their meaning, which must only narrow what a token does, since an account gives its tokens any scope it likes.

| Value | Rule, or `400` |
|---|---|
| `username` | 2 to 64 lowercase letters, digits, `.`, `_` or `-`, starting with a letter or digit |
| `password` | 10 to 256 characters |
| `name`, of an account or a token | 1 to 64 characters |

What to know before relying on it:

- The database holds an argon2id hash of a password and SHA-256 hashes of sessions and tokens. A session lasts 30 days, a token until it is revoked.
- A username has ten password attempts, and gets one back every 30 seconds. The count is the process's own and starts again with it. Someone who keeps guessing therefore keeps the username's owner from signing in with the password, though not through the provider or an open session. A reverse proxy can limit requests by address, which eyelet does not see.
- Whoever comes first gets the first account and is the administrator, through `POST /first-account` or the provider. Make it before others can reach the server, or turn `Config::password_sign_in` off so that only the provider's people can.
- There is at most that one password account. Everyone the OpenID Connect provider signs in gets an account, so let the provider decide who may use the app.
- 1024 sign-ins through the provider may be under way; one more drops the oldest. Each asks the provider for its keys, so a proxy should limit `GET /oidc` too.
- Without `Config::public_url`, the proxy's `X-Forwarded-Proto` decides whether cookies are `Secure`, so the proxy must set it itself.
- Session cookies are `SameSite=Lax`. An app's own routes must change nothing on `GET`, and refuse any other request without `Content-Type: application/json`: a form on another origin of the same site comes with the cookie, but cannot send that type.

## MCP

Tags on an OpenAPI operation decide what an agent sees:

| Tag | Effect |
|---|---|
| `mcp` | The operation is a tool: its ID, its description, and its path, query and JSON body members as one input |
| `mcp-destructive` | Clients are told that a `POST` may remove or overwrite something, as they are for every `DELETE`, `PUT` and `PATCH` |
| `mcp-open-world` | Clients are told that the tool reaches past the API, such as to an address it is given |
| `mcp-without:<member>` | The tool leaves out this optional input |

An operation a tool cannot carry whole, such as one with a header parameter or a list sent as one value, is an error when the server starts. An image in an answer reaches the agent as one: a whole `image/*` answer, or a PNG, JPEG or GIF in a JSON member of `format: byte`.

Clients sign in with a token, such as one of `eyelet-auth`'s, and a request without one is refused; the endpoint is no OAuth server. A request over 512 KiB (`EndpointBuilder::max_request_bytes`) is refused, and an answer over 256 KiB of text (`max_text_bytes`) or 5 MiB of image is left out.
