# Design

## Objects

- `TailnetPolicy` (cluster-scoped): which tailnet, which credentials, which top-level keys are managed, which fragments are selected, the mode and the safety settings.
- `PolicyFragment` (namespaced): a slice of policy owned by one team. Typed maps for `groups`, `hosts`, `tagOwners`, `postures`, `ipsets`, `autoApprovers`; opaque JSON lists for `acls`, `grants`, `ssh`, `nodeAttrs`, `tests`, `sshTests`.

## Reconcile

1. List fragments from the informer cache (hold on error).
2. Stop if `paused`.
3. Read the credentials Secret (uncached `get`), rebuild the API client when its resourceVersion changes.
4. `GET` live policy and ETag.
5. Compose: sort fragments by (creationTimestamp, namespace, name); resolve conflicts oldest-first; drop fragments using unmanaged keys; render canonical HuJSON with unmanaged live keys carried over.
6. Compare managed blocks semantically; publish `status.pending` (diff, counts, `hash = sha256(hash(live) + hash(desired))`).
7. `Observe` stops. `DryRun` validates and stops.
8. `Enforce`: no fragments blocks; in sync adopts (records `lastApplied*`); drift `Report` holds; gates (tests, approval); validate; `POST` with `If-Match`.
9. `412` requeues at once; `400` sets `Valid=False`; `429` honours `Retry-After`; other errors back off; success requeues in 5 s to confirm; otherwise re-check every `spec.interval` (default 5 m).

Watches use generation/annotation predicates so status writes never retrigger a reconcile.

## Why these choices

- **Whole-document writes**: the Tailscale API has no partial update, so the operator renders a complete file every time; composition is purely client-side.
- **Opaque entries**: list entries are `json.RawMessage`, so new capabilities and app-capability payloads survive unchanged.
- **Semantic comparison**: both sides are parsed and canonicalized; comments, key order and entry order never count as drift.
- **Approval bound to the diff**: the annotation value is a hash of the exact change.
- **No finalizer**: deleting a `TailnetPolicy` must never rewrite the tailnet.
