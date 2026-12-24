# Changelog

## [0.4.0](https://github.com/lutyjj/eyelet/compare/v0.3.0...v0.4.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* **mcp:** `Api::from_body_service` is `Api::new`. The former `Api::new`, for a service that already spoke `Bytes`, is gone.
* **auth:** Tokens have no scopes, and a `Caller` holds only its account:
    * `POST /tokens` refuses `scopes`, and no token has them in an answer
    * An app drops the column with `ALTER TABLE access_tokens DROP COLUMN scopes;`, or leaves it, as nothing writes it
    * `Credential`, `Caller::credential` and `Caller::is_session` are gone

### Features

* **auth:** drop token scopes ([d3d55cf](https://github.com/lutyjj/eyelet/commit/d3d55cfb77cce032e8127f165980fec61100053c))
* **auth:** log accounts created and tokens created and revoked ([0d31785](https://github.com/lutyjj/eyelet/commit/0d31785a37c8b475eb878d9adb0145a54a0da660))


### Bug Fixes

* **auth:** refuse a token request with an unknown field ([0a61a05](https://github.com/lutyjj/eyelet/commit/0a61a05e65fd7e03dc70644568d71a54156acd9c))


### Code Refactoring

* **mcp:** give Api one constructor ([c250110](https://github.com/lutyjj/eyelet/commit/c250110c346179fc02bc3815e8bfe2c5e96474b3))

## [0.3.0](https://github.com/lutyjj/eyelet/compare/v0.2.0...v0.3.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* **mcp:** an app follows these changes:
    * Endpoint::builder takes the server's name and version, in place of server_info and Endpoint::new.
    * open_world and explicit_non_destructive are gone. Every DELETE, PUT and PATCH is destructive, and a POST with the mcp-destructive tag; an operation that reaches past the API takes the mcp-open-world tag.
    * A document with a parameter a tool would not send as declared, a tagged HEAD, OPTIONS or TRACE, a composed body, or two tools of one name is refused when the catalog is built.
    * Catalog::tool_names replaces Catalog::tools and Catalog::get. Catalog::instructions, Tool, list_ttl_ms and the constants are gone.
* **auth:** an app follows these changes:
    * Auth::migrate is gone. An app creates the tables of eyelet_auth::SCHEMA in a migration of its own. One that has shipped with Auth::migrate writes CREATE TABLE IF NOT EXISTS and CREATE INDEX IF NOT EXISTS there, which serves old and new databases.
    * Auth::layer takes the function that makes a response body, as layer_with_body did, and RequireAuthLayer and RequireAuthService are gone for RequireAuth.
    * Clock and SystemClock are at the crate's root instead of in clock.
    * Credential::Session no longer holds the session's secret.
    * Config::from_env, Config::landing_path and Config::session_seconds are gone. A browser lands at / and stays signed in for 30 days.
    * Auth::authenticate, Auth's accessors and the types only they returned are gone: accounts, sessions, tokens, oidc, cookie_policy, cookie_names, password_sign_in, landing_path, Accounts, Sessions, Tokens, Token, Grant, Oidc, OidcError, Identity, Started, AccountError, AuthError, CookieKind, CookieNames and CookiePolicy, with the keys module, DEFAULT_SESSION_SECONDS, FLOW_SECONDS and FLOW_LIMIT.
    * POST /password may answer 429 with Retry-After.
* loom-auth is eyelet-auth and loom-mcp is eyelet-mcp. An app renames its dependencies and their paths; the repository's old address redirects.
* **auth:** @loom/auth is gone. An app that imported it calls the /auth routes from its own client and draws its own screens.

### Features

* **auth:** leave the tables to the app, and limit password attempts ([04ed9e0](https://github.com/lutyjj/eyelet/commit/04ed9e01b8c908f2e453522dea6300368284f07a))
* **mcp:** say the server's name and every tool's hints ([6d3d571](https://github.com/lutyjj/eyelet/commit/6d3d57119790ff44d83c9ce43000300b7feaa5a9))


### Bug Fixes

* **auth:** refuse a bearer token that cannot be read, or a second one, instead of trying the session ([04ed9e0](https://github.com/lutyjj/eyelet/commit/04ed9e01b8c908f2e453522dea6300368284f07a))
* **auth:** start an app with OIDC on a host without CA certificates, by a workaround for reqwest ([04ed9e0](https://github.com/lutyjj/eyelet/commit/04ed9e01b8c908f2e453522dea6300368284f07a))
* **auth:** take as long for the first unknown username as for a known one ([04ed9e0](https://github.com/lutyjj/eyelet/commit/04ed9e01b8c908f2e453522dea6300368284f07a))
* **mcp:** bound the errors and images a tool call returns ([6d3d571](https://github.com/lutyjj/eyelet/commit/6d3d57119790ff44d83c9ce43000300b7feaa5a9))
* **mcp:** refuse a request without a credential whatever the API answers it ([6d3d571](https://github.com/lutyjj/eyelet/commit/6d3d57119790ff44d83c9ce43000300b7feaa5a9))


### Code Refactoring

* **auth:** drop the @loom/auth React package ([c8d3ec7](https://github.com/lutyjj/eyelet/commit/c8d3ec7fa77eb8bdccaa66b4f92a53b842ddbb88))
* name the library eyelet ([ff63007](https://github.com/lutyjj/eyelet/commit/ff63007bd8ca12e9256963304dd8e252b8641bd3))
