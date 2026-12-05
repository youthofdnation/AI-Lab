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

## Required integration before a live pilot

1. Add durable **direct** transfer intents to the existing Railway staging
   control plane. Bind an approved source folder and destination external-volume
   root, source/target device identity and certificate, project, tenant,
   file/folder manifest, maximum bytes, expiry, audit and revocation. Reuse
   the owner-center passkey ceremony; do not repurpose an artifact-broker
   approval or send file bytes through Railway. Make grant status available to
   the destination agent's `grant_active` check.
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
