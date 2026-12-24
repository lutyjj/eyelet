# eyelet

Shared server libraries for Smithy-backed Rust applications.

## Crates

- `eyelet-mcp` (`crates/mcp`): stateless Streamable HTTP MCP endpoint derived from an OpenAPI document and dispatched in-process to a Tower service.
- `eyelet-auth` (`crates/auth`): drop-in SQLite authentication, OIDC, personal access tokens, Tower middleware (`RequireAuthLayer`), and `/auth/*` HTTP router.

## `eyelet-auth` HTTP routes

The router serves JSON under `Config::mount_prefix` (`/auth` by default), which must be the path the app mounts it at. A handler's failure answers its status with `{ "message": string }`; a request axum cannot parse, such as a malformed body, answers its plain-text rejection. Times are Unix seconds.

| Route | Request | Answer |
| --- | --- | --- |
| `GET /options` | | `{ firstAccount, password, oidc: { name } \| null }` |
| `POST /first-account` | `{ name, username, password }` | `201 { account }` and a session cookie |
| `POST /password` | `{ username, password }` | `{ account }` and a session cookie |
| `GET /oidc` | | A redirect to the provider, or to `Config::landing_path` with `?signInError=refused` or `unavailable` when the flow cannot start |
| `GET /oidc/callback` | The provider's redirect, registered with it as `{public_url}{mount_prefix}/oidc/callback` | A redirect to `Config::landing_path` with a session cookie, or with `?signInError=refused` or `unavailable` |
| `POST /sign-out` | | `204` |
| `GET /account` | | `{ account }`, or `401` |
| `GET /tokens` | | `{ tokens: [{ id, name, readOnly, scopes?, createdAt, lastUsedAt }] }` |
| `POST /tokens` | `{ name, readOnly?, scopes? }` | `201 { token, secret }` |
| `DELETE /tokens/{id}` | | `204`, or `404` |

An `account` is `{ id, name, username?, administrator }`. A personal access token may not list, create or revoke tokens, or sign out.
