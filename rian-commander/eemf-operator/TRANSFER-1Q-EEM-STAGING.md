# Registered-device exact-file transfer — 1Q → EEM pilot

Status: source implementation and synthetic process E2E only. Real PC installation, Railway deployment, OAuth exposure, and a real file transfer require separate evidence.

## Scope

- Product scope: any two explicitly enrolled devices of the same tenant, with an explicitly configured directed route. 1Q → EEM is the first live pilot, not a product restriction.
- Each source agent can read only a configured absolute source root. It cannot write there or run arbitrary commands.
- Each destination agent can write only one configured absolute inbox. An existing different file is never overwritten.
- One owner request names one relative source file (maximum 8 MiB). The source agent reports its size and SHA-256. The fixed permission center shows the path, source, destination, size and hash before a user-verified passkey approval. Approval signs only this manifest.
- The server and agent independently reject traversal, symlinks/junctions, Windows reserved names, credential folders, `.env`, private-key formats and mail archive files. The agent rechecks the opened file identity and hash. Content sensitivity still requires the owner's judgment before approval; the staging server handles encrypted chunks.
- `rian_v2_request_transfer`, `rian_v2_transfer_status`, and `rian_v2_cancel_transfer` are the only transfer MCP tools. Request/status are bound to the same owner, tenant, and OAuth client reference. No MCP approval tool exists.
- This operation **copies** the file. The source remains intact; deletion needs a separate Level 2 authorization and is outside this feature.

## Isolated service configuration

Use a new staging service and independent encrypted volume. Do not set the flags on the mail staging or production services. Pin the image/source to a reviewed commit and leave automatic production deployment disabled.

| Variable | Required scope |
| --- | --- |
| `RIAN_STAGE_ONLY`, `RIAN_STAGE_API_ENABLED`, `RIAN_STAGE_JOBS_ENABLED`, `RIAN_STAGE_TRANSFER_ENABLED` | all `1` |
| `RIAN_STAGE_DB_PATH` | independent `/data/…db` volume path |
| `RIAN_STAGE_STORAGE_KEY` | independent random 32-byte hex key; store only in Railway secrets |
| `RIAN_STAGE_APPROVAL_SECRET`, `RIAN_STAGE_FORM_SECRET` | independent random secrets; never copy from mail staging |
| `RIAN_STAGE_PRINCIPALS_JSON` | one owner, two device-bound agents in the same tenant plus an unrelated test tenant; token hashes only |
| `RIAN_STAGE_DEVICES_JSON` | only explicitly enrolled devices and test tenant |
| `RIAN_STAGE_TRANSFER_PAIRS_JSON` | explicit directed pairs of enrolled same-tenant devices (up to 256); first pilot is 1Q → EEM |
| `RIAN_STAGE_APPROVERS_JSON`, `RIAN_STAGE_PUBLIC_URL` | owner identity and exact HTTPS origin |
| `RIAN_STAGE_GOOGLE_OWNER_JSON` | optional identity bootstrap for this origin; requires a dedicated callback registration |

The staging server rejects transfer mode unless artifacts and the owner center are enabled. In transfer mode, direct `POST /v2/transfers` and direct artifact cancellation are disabled. The server issues its short-lived signed artifact proof only after a successful passkey ceremony. The database stores source paths and chunks encrypted; audit rows contain action and IDs, not file content. Broker expiration and cancellation remove usable chunk access.

## Device profile

Install `tenant-artifact-agent.py` as a dedicated outbound HTTPS process only after reviewing the exact source root and inbox. Use separate device bearer tokens; never place them in source, chat, task arguments, or GitHub. Rotate or revoke them by changing only this staging service's principal hashes. `install-transfer-agent.ps1` is status-only by default; its explicit install action checks the PC's exact ID and role, copies a separately provisioned token into a per-user ACL-restricted profile, and registers a separate non-admin logon task. The agent reads `agent.json` and its colocated `device.token` file. Do not put a token value on a PowerShell command line. The original token provisioning file must also be protected and removed after confirmed installation. The state folder is separate from the approved source root. The former environment-token path remains for synthetic tests and manual prototype use.

The service polls only tasks for its device token. Inspection cannot upload. After passkey approval the source rechecks the file's complete hash before uploading 64 KiB chunks. The destination validates each chunk and the full file, commits without overwriting an existing name, then acknowledges. A per-role OS file lock stops duplicate local workers. Network failure leaves a resumable partial file in the inbox; the final name is not exposed until verification succeeds.

Transfer status and the permission center distinguish the dedicated source and destination agents' last polls (online means seen in the past 30 seconds). Legacy Commander fleet presence alone is not evidence that either transfer agent is installed.

## Validation and rollback

Local checks: Node security and WebAuthn tests, Windows Python tests, a PowerShell installer syntax check, and a real loopback HTTP service with separate Python source/target processes and a synthetic 131,123-byte file. CI must additionally pass on Windows, macOS and Linux, build the staging Docker image, and test gateway forwarding. A real 1Q/EEM test must check consent, cross-tenant denial, restart, cancellation, token revocation, and existing-file conflict before release.

Rollback: stop only the new transfer service and both dedicated agents; remove its Gateway connection; invalidate the three service bearer tokens and approval secret. Preserve and back up the isolated encrypted volume plus its key for audit/recovery. The existing mail stage, other devices, and production are not modified by this branch. A restore uses the same reviewed image commit, volume snapshot and encryption key; verify boot count and read-only status before resuming agents.


## Fleet generalization (2026-12-01)

Product scope includes 1Q, EEM, S0UV4D1, 9A7F2Q8 and Mac Studio.
The server accepts explicitly enrolled same-tenant directed pairs and rejects
duplicate pairs, self-transfers, unknown or unenrolled endpoints and cross-tenant
pairs. Legacy fleet registration alone does not authorize transfer.
Five devices can have 20 directed routes if independently authorized;
none is activated merely by this code change.

A device can have both source and destination workers. Each worker uses a
role-specific poll endpoint and its own local root and state folder. The
unqualified legacy poll works only for a single-role device.
Role-specific last-seen rows distinguish sender and receiver presence.
Windows installation requires an explicit ExpectedDevice matching this host;
the Python profile validates the actual local hostname on Windows and POSIX.
A dedicated macOS service installer and live Mac transfer remain validation gates.

The original Railway pilot service and independent volume were deployed in
health-only mode at cf8cf968. The newer fleet-generalization commits are
development changes in PR #16, not evidence of a deployed transfer feature.
Do not automatically enroll devices or activate routes. Review permitted
source roots, destination inboxes, owner identity and credentials first.
To remove a route during an active transfer, cancel affected intents and revoke
the relevant device token before removing the route configuration.
The 8 MiB limit, exact-file passkey approval, encrypted chunks, and
non-destructive copy semantics remain.


## Follow-up: large files and exact selected batches (2026-12-01)

Default file limit is still 8 MiB. The isolated transfer service can be
explicitly configured with RIAN_STAGE_TRANSFER_LARGE_FILES=1 for a 64 MiB
maximum. Both source and destination profiles must separately opt in to
64 MiB (Windows installer MaxFileMiB=64). Without that local setting the
agent refuses larger files. The broker reserves at most 64 MiB across
the entire opt-in service and finalizes integrity one encrypted chunk
at a time. Source snapshots remain bounded in memory; destination full
hashing reads fixed-size blocks. This is not yet a streaming multi-GB
transport and a 64 MiB maximum is not a measured live throughput guarantee.
Monitor SQLite/WAL growth and use a separate appropriately sized volume
before enabling the larger cap. Existing legacy services retain 8 MiB.

New MCP tools:
- rian_v2_transfer_routes lists enrolled directed routes visible within the
  authenticated tenant and role-specific agent presence. No permissions
  are created.
- rian_v2_request_transfer_batch prepares 2–10 exact relative paths on one
  permitted route. It validates the whole list, rejects destination basename
  collisions, atomically creates inspection requests, and deduplicates the
  same batch key and exact specification. It does not upload or approve.
- The permission center supports manually selecting 2–10 inspected files
  on the same route and OAuth client for one user-verified WebAuthn assertion.
  The challenge binds each exact path, size and hash. A changed or canceled
  file invalidates the group assertion before any admission. Independent
  transfer admission may be PARTIAL or BLOCKED due to quota or other errors;
  report those explicitly. Individual requests keep independent status and
  cancellation. No blanket approval or folder permission is created.

New tests cover larger-than-8-MiB encrypted chunk round trips, reservation
limits, local opt-in denial, source preservation, route discovery, batch
deduplication, selected-manifest approval and replay/changed-scope rejection.
These are source and synthetic CI checks, not actual PC enrollment or a live
passkey ceremony. Folder recursion, preserved directory layout, cross-platform
installer rollout, long-lived transfer policies, and multi-GB object-storage
streaming require further work. Do not transfer actual files until enrollment,
source roots and inboxes, and the owner scope are verified.
