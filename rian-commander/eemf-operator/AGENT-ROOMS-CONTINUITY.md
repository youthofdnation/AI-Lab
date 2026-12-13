# Agent Rooms — native session continuity (experimental, OFF by default)

The browser interface is conversation-first. Local CLI connections and merely prepared web adapters are displayed differently. The composer queues a real local-worker task via the existing scoped room authorization.

Native continuity is an opt-in local bridge feature. No account credentials, existing chat transcript, native ID, or approval manifest is uploaded. The provider's official ID-specific resume interface is used instead of browser scraping, latest/continue or silently replacing the session.

## Qualification boundaries

- A participant with capability `continuity-v1` is eligible only on an online worker advertising that exact room/participant binding. The server runner refuses transient execution for that participant.
- Current source implementation supports read-only Codex and Claude Code after exact installed CLI version qualification. Antigravity resume is held until native sandbox isolation is proven. Existing web chats need a supported official integration; their native session histories are not imported by this feature.
- Local owner-controlled manifest and encrypted state file are outside the approved workspace. On Windows, the owner-only ACL and trusted bridge installation must be verified before activation. No automatic discovery of private chat history.
- Binding includes tenant, owner, project, room, participant, provider, worker, canonical workspace, sandbox and exact CLI version. Explicit owner-approved expiry is at most 30 days. Existing session also requires confirmation that it is idle and approved for this project. Do not attach a concurrently active interactive session.
- Atomic local persistent reservation serializes use. Missing or mismatched IDs, failure, or crash block reuse; do not fall back to a new session. Do not automatically clear a blocked/locked binding. Token rotation requires explicit local reconciliation.
- Manifest schema version 1: `bindings` array with fields tenant_id, owner_id, project_id, room_id, participant_id, provider, worker_id, workspace_realpath, sandbox (read-only), cli_version, approved_until (Unix seconds), mode (new/existing), session_id (null or exact UUID), native_idle_confirmed (required true for existing). Paths are provided by trusted installation through RIAN_ROOMS_SESSION_BINDINGS_FILE and RIAN_ROOMS_SESSION_STATE_FILE.
- The session ID is encrypted in local SQLite and not in shared memory, bridge heartbeat or normal completion payload. The manifest itself must stay local in a protected directory. Version check is not evidence of CLI security qualification.
- Before rollout: verify native two-turn resume and actual read-only enforcement in synthetic workspace, add authenticated claim/worker fencing and revocation reconciliation, qualify provider versions, then connect the owner-facing binding wizard. No real project/session binding or bridge update has been performed by these source changes.
