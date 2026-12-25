# Contributing

- `make test` runs manifest generation, deepcopy generation and the whole suite including envtest.
- `make manifests generate` must leave no diff; CI checks it.
- Tests must never call the real Tailscale API: use `internal/tsapi.Fake` or `httptest`.
- Never commit credentials, tailnet names, real device addresses or emails. Use `example.com`, `tailnet.example`, `100.64.0.x`, `tag:app`. CI runs gitleaks.
- Use Conventional Commits (`feat:`, `fix:`, `docs:`, ...).
