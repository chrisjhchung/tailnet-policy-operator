# tailnet-policy-operator

A Kubernetes operator that composes your [Tailscale tailnet policy file](https://tailscale.com/docs/features/tailnet-policy-file) from many small `PolicyFragment` objects and keeps the live tailnet in sync with it, safely.

Each team or app owns a fragment next to its own manifests (the groups, tag owners, ACLs and tests it needs). A cluster-scoped `TailnetPolicy` selects fragments, renders **one complete policy**, validates it with Tailscale, and writes it with optimistic concurrency. Nothing is written until a human has approved the first change.

> Status: `v1alpha1`. The API may change before `v1`.

## Why

Tailscale's policy file is a single document and the API only offers full replacement. Terraform and the GitOps action push one monolithic blob at their own cadence and do not notice console edits in between. This operator decomposes the file into per-owner fragments, reconciles continuously, reports drift, and gates risky writes. See [docs/prior-art.md](docs/prior-art.md).

## Quickstart

```sh
# 1. Install CRDs, RBAC and the operator (namespace tailnet-policy)
kubectl apply -f https://github.com/chrisjhchung/tailnet-policy-operator/releases/download/v0.1.0/install.yaml

# 2. Credentials: an OAuth client with scopes policy_file, devices:posture_attributes, devices:core:read
kubectl -n tailnet-policy create secret generic tailscale-oauth \
  --from-literal=client_id=... --from-literal=client_secret=...

# 3. Declare the policy, starting in Observe mode (never writes)
kubectl apply -f config/samples/tailnetpolicy.yaml
kubectl apply -f config/samples/policyfragment.yaml

# 4. Review what would change
kubectl get tailnetpolicy example -o jsonpath='{.status.pending.diff}'
```

Then move `spec.mode` to `DryRun` (asks Tailscale to validate, still never writes) and finally `Enforce`.

## Safety model

| Mode | Reads live | Validates | Writes |
|---|---|---|---|
| `Observe` (default) | yes | no | never |
| `DryRun` | yes | yes (`/acl/validate`) | never |
| `Enforce` | yes | yes | yes, after the gates below |

Gates in `Enforce` (any failing gate sets `Blocked=True` and writes nothing):

1. **No fragments**: an empty selection never adopts or writes (`NoFragments`).
2. **Tests required** (`safety.requireTests`, default `true`): the composed policy must contain `tests` or `sshTests`.
3. **Approval**: the first write, and any write removing more than `safety.maxRemovals` entries (default 5), needs the annotation
   `tailnetpolicy.dev/approve=<status.pending.hash>`. The hash covers the exact live-to-desired change, so a stale approval never approves a different diff.
4. **Validation**: Tailscale's `/acl/validate` and the `POST /acl` test run must accept the document; their message is copied verbatim to the `Valid` condition.
5. **If-Match**: the write carries the ETag of the live document it was computed from. A `412` re-reads and recomputes immediately.

Drift: if the managed blocks on the tailnet no longer match what the operator last applied, `Drifted=True`. `spec.drift: Report` (default) holds the write until live is fixed; `Enforce` restores the desired state. Deleting a `TailnetPolicy` never writes to the tailnet. `spec.paused: true` stops everything.

## Semantics

- `spec.manage` lists the top-level keys the operator owns (`groups`, `tagOwners`, `hosts`, `acls`, `grants`, `ssh`, `nodeAttrs`, `autoApprovers`, `postures`, `ipsets`, `tests`, `sshTests`). Other keys in the live file are carried over untouched. A fragment that uses an unmanaged key is not accepted (`NotManaged`).
- Map entries (groups, hosts, tagOwners, ...) have one owner. If two fragments define the same name the **oldest fragment wins** (then by namespace/name); the other gets `Accepted=False, reason Conflict` and is left out entirely.
- List entries (acls, grants, ...) are concatenated, de-duplicated by canonical JSON, and passed through as opaque JSON, so new Tailscale capabilities work without an operator release.
- Comparison is semantic: key order, entry order and comments never count as drift.
- Fragments are selected by `spec.fragmentSelector` (labels) and `spec.namespaceSelector` (namespace labels); default is every fragment.
- Without a fragment informer sync, or when listing fails, the operator holds and writes nothing.

Status shows conditions `Ready`, `Synced`, `Drifted`, `Blocked`, `Valid`, plus `pending` (hash, counts, diff), `lastApplied*`, `liveETag`.

Metrics (`:8080/metrics`): `tailnetpolicy_synced`, `_drifted`, `_blocked`, `_fragments`, `_last_apply_timestamp_seconds` (label `policy`) and `tailnetpolicy_api_requests_total{op,code}`.

## Credentials and RBAC

Use a Tailscale OAuth client with `policy_file`, `devices:posture_attributes` and `devices:core:read` and no tags. The Secret needs keys `client_id` and `client_secret`.

The operator needs `get` on Secrets. The default `ClusterRole` grants it cluster-wide because the credentials Secret may live in any namespace; to narrow it, build `config/rbac-namespaced` instead, which uses a `Role` in `tailnet-policy` (the Secret must live there). It also needs `get/list/watch` on fragments and policies, status updates, `list/watch` namespaces (for `namespaceSelector`), and event creation. Run a single replica (leader election is on).

## Offline preview: `tpctl`

```sh
go build -o bin/tpctl ./cmd/tpctl
bin/tpctl compose --fragments ./fragments --manage groups,acls,tests --live live.hujson
bin/tpctl diff live.hujson composed.hujson   # exit 1 when different
```

`tpctl` cannot apply `namespaceSelector` (it has no namespace labels).

## Limits and known gaps

- One tailnet per `TailnetPolicy`; run several policies for several tailnets and keep their fragment selectors disjoint.
- Tailscale's API replaces the whole file; do not run another writer (Terraform, GitOps) against the same keys.
- Drift is judged on managed keys only. Comments in the live file are not preserved when the operator writes.
- No history or rollback endpoint exists in the Tailscale API; keep your fragments in git.
- OAuth client credentials only; workload identity federation is not implemented.
- Tailscale may ship its own `ACL` CRD in its Kubernetes operator. If it does, that is a whole-file primitive; this project's per-owner composition is meant to complement it.

## Development

```sh
make test          # manifests, generate, envtest suite (downloads envtest binaries)
make build-installer IMG=ghcr.io/chrisjhchung/tailnet-policy-operator:v0.1.0   # dist/install.yaml
```

Tests never call the real Tailscale API. See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [docs/](docs).

License: Apache-2.0.
