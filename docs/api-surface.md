# Tailscale API surface used

Base `https://api.tailscale.com/api/v2/`. The OpenAPI spec is self-described as unstable.

| Call | Use |
|---|---|
| `POST /oauth/token` | OAuth client-credentials token (1 h) |
| `GET /tailnet/{t}/acl` (`Accept: application/hujson`) | live policy plus `ETag` header |
| `POST /tailnet/{t}/acl/validate` | pre-flight; `{}` means valid; failures return `{message, data:[{user, errors[], warnings[]}]}`; warnings alone pass |
| `POST /tailnet/{t}/acl` (`If-Match`) | atomic full replace; `412` on ETag mismatch; `400` on validation or failing tests (same body shape as validate) |

Notes:

- `{t}` may be `-`, meaning the credential's own tailnet.
- There is no partial update, history or rollback endpoint.
- No rate limits are published; the client honours `Retry-After` on `429`.
- OAuth scopes: `policy_file` (write) or `policy_file:read`, with the co-requisites `devices:posture_attributes` and `devices:core:read`. A policy-only client needs no tags.
- Evaluation: grants and ACLs are permissive unions, so entry order does not change meaning (SSH rules are the only ordered area). `tests` and `sshTests` are enforced by the server on every write: a failing test rejects the change.
- Comments in HuJSON bodies are accepted; the operator writes a header comment marking the file as managed.
