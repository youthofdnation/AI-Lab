# Commander V2 direct transfer

The opt-in direct profile in the existing Windows and macOS V2 installers shares the supervisor lock and device lifecycle. The original Railway artifact transfer mode retains its configured 8/64 MiB limit.

## Inventory and volume enrollment

The durable jobs service exposes `rian_v2_storage_inventory` when `RIAN_STAGE_STORAGE_INVENTORY=1`. The device must explicitly list `storage.inventory` both in its server enrollment and local `allowed_kinds`. Use the existing owner permission center to approve a bounded reusable inventory grant. The fixed collector accepts an empty parameter object. It returns disks, partitions, mounted volumes, capacity in bytes and encryption status. An unknown encryption or external state is recorded when the OS does not provide it. An inventory grant only permits reading this metadata.

The receiver needs an existing project directory on a physically verified external volume with hard-link support, such as NTFS or APFS. Bind the measured volume GUID or UUID and exact mount path. Missing media, a different mount identity, insufficient free space or unavailable policy state blocks writes.

## Direct profile in agent.json

`direct_transfer.source` contains absolute paths for `ca`, `certificate`, private `key`, optional `crl`, and `tailscale_binary`. Its `roots` maps each approved root ID to a project directory. Its `peers` maps each allowed HTTPS tailnet endpoint to the receiver certificate SHA-256. Optional `bytes_per_second` caps throughput. The receiver profile under `direct_transfer.receiver` uses its own TLS credentials plus `address`, `port`, `root_id`, `root`, `mount`, `volume_id` and private `verification_key_file`. Provision these locally in account-private directories. Existing fleet-specific agents can have additional job kinds. Apply the inventory change to their deployed revision before updating a device that advertises those kinds. A distinct `control_origin` requires a separately provisioned `token_file` for that origin.

On the transfer service, `RIAN_STAGE_DIRECT_ENABLED=1` requires transfer mode, the control signing key and explicit enrolled routes. Every route binds a source certificate, both devices, both roots and one receiving tailnet endpoint. The source checks for a direct Tailscale path at connection and during transfer. The receiver enforces mTLS and checks the digest of the exact grant with the control service before accepting chunks. The 15-minute grant can renew within the owner-approved 24-hour deadline for the same content. Cancellations apply to pending chunks. Transfers use a 4 MiB buffer, a per-transfer resume journal and SHA-256 digest ledger on the destination volume.

For a device enrollment, `direct-cert.py csr` creates a fresh device key and CSR. An authorized CA operator compares the CSR digest and the registered device's tailnet IP. `direct-cert.py issue` takes the existing encrypted CA key, its certificate and an enrollment JSON containing `device`, `address`, `approved_csr_sha256` and `roles` (source or receiver). The output certificate is bounded to 30 days and the CA expiry. The enrollment prints the DER SHA-256 pin. The CA operator can use `direct-cert.py revoke` with the previous numbered full CRL to produce the next signed CRL. Publish it through the existing CA distribution process to enrolled peers. A profile with a CRL rechecks revocation during an active TLS connection. Withdraw active grants when isolating a device. Configure approved roots and ports only after device ownership, network authorization and storage have been verified.

## Project releases

For batch transfer, provision the data owner's export decision locally under `source.releases[root_id][project][version]`. Each release contains `directory`, `files` (exact relative path to SHA-256) and optional `directories` (relative paths for empty directories). The agent verifies each released hash and includes its parent directories. Each manifest permits up to 256 entries including directories and 512 GiB total. The owner center shows the complete immutable manifest and destination prefix `project/version/` for a single passkey assertion. A new version uses a separate destination tree. Received files are finalized exclusively. A verified receipt for matching content from the same approved project can supply data from the destination volume when creating a version. Archive contents and export rights must be reviewed before a release is entered.

`rian_v2_request_direct_project` creates the release request. `rian_v2_direct_assets` pages through inspected files by project and version, including optional model name, hash, size, source, transfer state and acknowledged destination. The catalog records transfer evidence during the control plane's retention period. Model installation and execution use separate approvals.

## Validation

The sender bounds network reconnection to three attempts by default. A lost
chunk acknowledgement is reconciled against the receiver's durable position;
authorization, certificate and hash failures are never treated as transient
network failures. If the receiver acknowledged final delivery to the control
plane but the final socket response was lost, the source-only `GET
/v2/direct-requests/{id}/receipt` endpoint confirms the exact ID, destination,
size and SHA-256. It does not reactivate a completed grant.

The existing profile's `bytes_per_second` cap uses bounded streaming pacing.
`send_file` also accepts a metadata-only telemetry callback (committed and
attempted bytes, average rate, ETA, reconnect count and observed transport),
and an optional cancellation event. Stopping the existing profile passes this
event through to the sender. Each chunk rechecks destination disk headroom;
mount, grant and certificate revocation checks remain mandatory before writes
and after the final full-file hash.

`model-transfer-view.mjs` adapts an existing application model registry to the
authenticated transfer receipt. It is not another model database. A receipt
is historical evidence of delivery, not proof that a file still exists or that
installation or execution is authorized.

Run `node --test direct-transfer-control.test.mjs`, `python storage-inventory.test.py` and `python direct-transfer.test.py`. The optional `direct-benchmark.py` runs generated synthetic data on loopback after checking free space for both copies. It supports decimal GB and binary GiB, a forced network disconnect after acknowledged chunks and a fresh receiver OS process on the same loopback endpoint. Full machine measurements, hardware enrollment and route approval are separate from these tests.

For measured host impact, `direct-transfer-benchmark.py` adds a low-priority,
rate-limited 1/10/50 decimal GB run, 4GiB available-RAM stop guard, 64GiB disk
reserve beyond both copies, process RSS/private memory/CPU/I/O sampling, and
explicit cleanup evidence. It always labels `physical_device_transfer=false`.
Process I/O counters include cached file and socket operations and must not be
reported as physical disk throughput.
