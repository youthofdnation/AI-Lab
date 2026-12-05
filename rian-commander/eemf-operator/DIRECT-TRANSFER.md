# Commander V2 direct transfer data plane (development only)

This work extends PR #16 at `73f836a`. `direct-transfer.py` is an opt-in
data-plane library, **not a deployed agent or a new service**. It does not
modify the existing 8/64 MiB Railway artifact broker. No production service,
agent, tailnet ACL, firewall or host task is changed by this branch.

## Implemented and locally exercised

- mTLS peer socket bound only to a Tailscale IPv4 address. Loopback is allowed
  solely by an explicit synthetic-test flag.
- Each request verifies the client certificate fingerprint, target device,
  destination root ID, exact relative path, size, whole-file SHA-256 and a
  short-lived HMAC grant. A production receiver requires a live control-plane
  check on every request and fails closed if it cannot verify the grant.
- The destination root must be beneath an explicitly supplied mounted volume.
  Mount presence and filesystem identity are rechecked before every request.
  The system volume is denied in production mode, and a production caller must
  provide an external-volume attestation callback that fails closed.
- 4 MiB streaming chunks, individual SHA-256 checks, a durable sequential
  checkpoint, safe restart after an unjournaled tail, final SHA-256 and an
  exclusive hard-link commit. Original source files are never modified.
- Scoped folder inspection returns a manifest without transferring content.
  `send_batch` accepts separate grants for every file, preserves relative
  paths and reports a manifest digest. It does not infer ownership or authorize
  a whole disk from device enrollment. Empty directories are not represented
  yet; file paths in nonempty folders are preserved.
- Tests cover mTLS copy, interrupted resume, duplicate delivery, expiry,
  revoked grant, path rejection and a two-file nested folder.

## Opt-in control plane in the existing V2 staging service

`RIAN_STAGE_DIRECT_ENABLED=1` additionally requires the existing transfer
mode, a 32-byte hex `RIAN_STAGE_DIRECT_SECRET_HEX`, and explicit
`RIAN_STAGE_DIRECT_ROUTES_JSON`. Each route binds enrolled same-tenant source
and destination IDs, source and destination root IDs, a source certificate
SHA-256 fingerprint, and one HTTPS tailnet IP endpoint. No default route is
created from Fleet registration. Config validation rejects public endpoints.

The staging SQLite database stores encrypted path scope, inspected size/hash,
progress, state and audit events. It never stores source bytes or chunks for
direct mode. The new MCP request and route tools return only scoped metadata;
the existing status/cancel tools also handle direct request IDs. A source agent
may inspect an exact file, then the existing owner-center passkey ceremony
binds the route, path, root IDs, certificate, endpoint, size and hash. Only
after that assertion does the control plane issue a 15-minute file grant.
The destination checks live state and the **exact grant digest** on every
request; cancellation or route removal blocks further chunks. Progress and
destination SHA-256 acknowledgement use metadata-only agent endpoints.

`ControlClient` and `run_source_once` are library entry points for a dedicated
Commander V2 profile. A production receiver requires live grant, external
mount attestation and delivery acknowledgement callbacks. No profile or
listener has been installed by this branch.
The source runner requires an absolute path to the installed Tailscale binary
and a successful direct-path `tailscale ping` before sending. A DERP-only path
fails closed. The receiver callback can use `ControlClient.active(id, grant_sha256)`
and `ControlClient.delivered(id, sha256)`; the caller must provision its own
registered device bearer and certificate without placing them in task data.

## Required integration before a live pilot

1. Implement standing project/folder approvals and a bounded folder manifest
   flow. The current direct MCP request is exact-file only; empty directories
   are not represented. A multi-file batch can use individually approved
   grants, but it does not yet meet one approval per standing scope.
2. Install a dedicated receiver and sender inside the existing Commander V2
   agent profiles, with separately provisioned mTLS certificates and exact
   source/destination roots. Do not expose a listener until the external mount
   and network policy are measured and approved.
3. Confirm EEM and Mac external disks, storage ownership, free space, mount
   paths and Tailscale connectivity. The current five-device Fleet listing
   alone is insufficient authorization. Check whether packets go direct or
   via DERP; do not create Funnel or a public file server.
4. Validate EEM ↔ Mac on synthetic files, then only separately approved
   company-PC scopes. Test actual revocation, duplicate/conflict semantics,
   interrupted resume and disk detach. Publish measured CPU/RAM/I/O and hashes.

No live transfer grant has been issued. Local test grants are generated only
inside a temporary loopback test. Railway stores no data from those tests.
