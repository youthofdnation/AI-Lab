# Owner-scoped AI inventory

This opt-in capability reads device metadata through the existing V2 supervisor,
queue and owner permission center. It is separate from legacy `can_exec` and
`can_write`; it does not enable PowerShell, install packages, run models, stop
workers, allocate GPUs or create a network listener.

## Request and result contract

Enable `RIAN_STAGE_AI_INVENTORY=1` only after reviewing the deployment. Both the
server device enrollment and local `allowed_kinds` must explicitly include
`ai.inventory`. The default is disabled. Refresh the existing MCP connection
after its tools list exposes `rian_v2_ai_inventory`; do not send an unsupported
kind through the old mail-only connector schema.

```
rian_v2_ai_inventory(device, profile_sha256, request_key)
rian_v2_job_status(job_id, wait_seconds=0)
rian_v2_list_grants()
rian_v2_revoke_grant(grant_id)
```

The first call returns a job ID and the existing owner approval route. The owner
can approve once or explicitly grant the exact scope for up to 1440 minutes and
50 additional runs. A proposed initial monitoring scope is one device, one
unchanged profile, at most 50 reads in 24 hours; this document does not grant it.
No automatic renewal is implemented. Changing the OAuth client, owner, device,
profile or collector build requires a new approval. Expiry, revocation and
cancellation remain enforced. Each query has a 30-second server runtime limit
and a 25-second local runner watchdog. No caller-selected command is accepted.

## Local profile

Provision `agent.json.ai_inventory` through the existing trusted device setup.
Do not publish the agent config or credentials. The exact schema is:

```json
{
  "schema": "rian-ai-inventory-v1",
  "code_sha256": {"ai_inventory.py": "REVIEWED_64_HEX", "rian-v2-agent.py": "REVIEWED_64_HEX"},
  "roots": [{"id": "approved-project", "path": "ABSOLUTE_APPROVED_LOCAL_DIRECTORY"}],
  "environments": [{"id": "cuda-env", "root_id": "approved-project", "relative_path": "venv"}],
  "workers": [{"id": "vision-box", "root_id": "approved-project", "relative_path": "status.json"}],
  "models": [{"id": "nano", "root_id": "approved-project", "relative_path": "models/nano.pth", "sha256": "EXPECTED_64_HEX", "size_bytes": 1}]
}
```

This is an invalid illustrative template, not an installable profile. Use real
approved paths and model sizes. Hash the final canonical profile with
`ai_inventory.profile_digest`. Hashes in `code_sha256` must match the installed
reviewed files. The request carries only this profile hash. Relative paths cannot
escape a registered root; UNC paths, symlinks and junctions are rejected.
Use the verified physical directory during enrollment (for example macOS
`/private/var/...` rather than its `/var` symlink); the collector never silently
resolves a newly submitted link into an approved path.

The collector uses NVML and OS memory/disk APIs. It does not launch `nvidia-smi`
or import torch. CUDA driver support and literal installed torch build metadata
are reported separately from actual CUDA execution. Worker status files are
bounded, must be recent and explicitly report `live_verified=false`. Model
metadata reports size/presence and expected hash, with `content_verified=false`
until separately verified by the existing transfer/model registry. Missing data
is UNKNOWN or NOT_PRESENT; empty unconfigured registries do not prove absence.
Multi-GPU and non-Windows support is partial: NVML supports listed Linux paths,
macOS memory and non-Windows torch metadata currently return unsupported.

## Upgrade and rollback

The additive SQLite migration adds `long_job_grants.client_ref`. It revokes old
unbound inventory grants, cancels their queued automatic jobs and requests
cancellation of running ones. Completed history, explicit one-shot approvals and
mail read policies remain. Back up and restore-test the existing control-plane DB
before applying it. Never manufacture a client binding for a legacy grant.

Keep the known deployed agent revision and all custom worker kinds. Apply this
collector to that revision; do not replace a fleet-specific agent with a generic
installer blindly. Agent installation and server deployment are distinct from
the bounded read approval. Record actual deployed file hashes and capabilities.

Rollback the optional capability by disabling its flag, revoking its grants and
removing only its local/server allowlist entry after in-flight queries finish.
Keep the OAuth grant-binding security patch. Rolling back to an older grant
implementation would reintroduce cross-client reuse; do not restore old active
inventory grants. Preserve the existing mail, transfer and AI worker services.

## SALPION handoff

SALPION's `CommanderInventory` adapter accepts the existing owner-bound tool
caller and server-provisioned device/profile bindings. It preserves observed
timestamps and does not turn a recent status file into inference readiness.
`CommanderModels` continues to use `rian_v2_direct_routes`,
`rian_v2_request_direct_project`, `rian_v2_transfer_status` and
`rian_v2_direct_assets`; no second transfer or credential system is introduced.
