# Prior art

As of late 2026, no Kubernetes operator reconciles the Tailscale policy file from CRDs.

- **Tailscale Kubernetes operator**: no policy CRD. A feature request and an open pull request propose a whole-file `ACLPolicy`/`ACL` CRD, and a maintainer said the team wants such a resource; there is no committed timeline. A whole-file CRD does not address per-owner composition.
- **Terraform / Pulumi / Crossplane (upjet)**: `tailscale_acl` is one string holding the whole file, applied point in time. Console edits are invisible until the next apply.
- **tailscale/gitops-acl-action**: one-shot push of one file from CI, no reconciliation loop or status.
- **tailscale-acl-combiner**: CI-time concatenation of HuJSON fragments; it appends rather than merging by name, so duplicate keys are not detected.
- **hujson**: the library used here to parse and canonicalize policy text.

Gap this project fills: per-owner fragments with named ownership and conflict reporting, continuous reconciliation, drift detection, validate-before-write, and approval gates, all as Kubernetes status.
