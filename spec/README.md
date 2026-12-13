# Vendored Pocket ID API spec

- `openapi.json` — downloaded from <https://pocket-id.org/openapi.json> on 2026-12-13.
- Corresponds to Pocket ID **v3.0.0** (published 2026-12-10).
- 158 operations across 108 paths (OpenAPI 3.1.0).

This file is the source of truth for API coverage accounting: the coverage test
(`tests/coverage.rs`) asserts every operation here is either mapped to an MCP tool
or listed in `spec/exclusions.toml` with a reason. Update it deliberately — a spec bump
must be reconciled with the tool surface before CI passes.
