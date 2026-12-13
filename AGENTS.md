# Agentic Development Guardrails

This repository (`grutamu/pocket-id-mcp`) fronts an administrative Pocket ID API key. All automated agents and human contributors must follow these invariants.

## Git & Release Workflow

- **Never push directly to `main`** — open a pull request from a feature branch. `main` is protected with squash-only merges and required CI checks (`Build, lint, test`, `Security audit`, and `Live integration (Pocket ID in Docker)`).
- **Never create, delete, or move `v*` release tags** unless explicitly asked by the maintainer. Publishing a release builds and pushes `ghcr.io/grutamu/pocket-id-mcp` and is gated behind the `release` environment approval.
- **Never modify `.github/workflows/*`, `Dockerfile`, or `spec/exclusions.toml` to silence a failing check** — fix the underlying code or document the real upstream reason for an exclusion.

## Security Invariants (Do Not Relax)

1. **`unsafe_code = "forbid"`** in `Cargo.toml` must remain intact.
2. **No local `file_path` reads over HTTP transport** (`PocketIdClient::allow_local_file_uploads` must stay `false` for `Transport::Http` so remote callers cannot read server-local files such as `/proc/self/environ`).
3. **SSRF & upload caps**: keep `is_public_address`, redirect blocking (`Policy::none()`), timeouts (`CONNECT_TIMEOUT` / `REQUEST_TIMEOUT`), and the streaming `MAX_UPLOAD_BYTES` limit on both URL and file uploads.
4. **No redirects on `PocketIdClient`**: `reqwest` preserves custom headers (`X-API-KEY`) across redirects; keep `Policy::none()`.
5. **HTTP body limit**: keep `RequestBodyLimitLayer::new(MAX_HTTP_BODY_BYTES)` on the HTTP router so nested MCP services cannot buffer unbounded bodies.
6. **OAuth / JWT validation**: never derive verification algorithms from the untrusted JWT header; keep `validate_exp = true`, `validate_nbf = true`, reject symmetric JWKs and `use: "enc"` JWKs, keep `SELF_SERVICE_TOOLS` filtered out in OAuth mode, and never forward caller bearer tokens upstream.
7. **Path segments**: keep `.` / `..` dot-segment encoding in `seg()` and `client_seg()`.
8. **Secret hygiene**: never log API keys, bearer tokens, client secrets, signup/login tokens, or upstream response payloads; keep `LOGGED_PARAMS` strictly allowlist-based and `Config`/`HttpAuthMode`/`PocketIdClient` `Debug` redaction intact.

## OpenAPI Spec Coverage & Strict Schemas

- `spec/openapi.json` is the source of truth for Pocket ID API coverage (`tests/coverage.rs`). Every operation must map to a tool in `CATALOG` or have a specific justification in `spec/exclusions.toml`.
- Every tool input struct must use `#[serde(deny_unknown_fields)]`, inline closed enums (`#[schemars(inline)]`), and pass `tests/strict_params.rs` and `tests/mcp_conformance.rs`.
- Every structured tool output must be object-rooted (`Enveloped<T>` / `AnyJson` for arrays or freeform values).

## Pre-PR Verification

Run locally before opening or updating a PR:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
