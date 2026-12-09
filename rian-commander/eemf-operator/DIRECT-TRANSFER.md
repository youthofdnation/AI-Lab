# Commander V2 direct transfer

The opt-in direct profile in the existing Windows and macOS V2 installers shares the supervisor lock and device lifecycle. The original Railway artifact transfer mode retains its configured 8/64 MiB limit.

## Inventory and volume enrollment

The durable jobs service exposes `rian_v2_storage_inventory` when `RIAN_STAGE_STORAGE_INVENTORY=1`. The device must explicitly list `storage.inventory` both in its server enrollment and local `allowed_kinds`. Use the existing owner permission center to approve a bounded reusable inventory grant. The fixed collector accepts an empty parameter object. It returns disks, partitions, mounted volumes, capacity in bytes and encryption status. An unknown encryption or external state is recorded when the OS does not provide it. An inventory grant only permits reading this metadata.

The receiver needs an existing project directory on a physically verified external volume with hard-link support, such as NTFS or APFS. Bind the measured volume GUID or UUID and exact mount path. Missing media, a different mount identity, insufficient free space or unavailable policy state blocks writes.

## Direct profile in agent.json

`direct_transfer.source` contains absolute paths for `ca`, `certificate`, private `key`, optional `crl`, and `tailscale_binary`. Its `roots` maps each approved root ID to a project directory. Its `peers` maps each allowed HTTPS tailnet endpoint to the receiver certificate SHA-256. Optional `bytes_per_second` caps throughput. The receiver profile under `direct_transfer.receiver` uses its own TLS credentials plus `address`, `port`, `root_id`, `root`, `mount`, `volume_id`. Both roles require the protected profile field `direct_transfer.grant_public_key_file` containing the pinned Ed25519 SPKI PEM. Obtain it from the isolated service at `/v2/direct-grant-public-key` over verified HTTPS and verify its SHA-256 before installation. Provision these locally in account-private directories. Existing fleet-specific agents can have additional job kinds. Apply the inventory change to their deployed revision before updating a device that advertises those kinds. A distinct `control_origin` requires a separately provisioned `token_file` for that origin.

On the transfer service, `RIAN_STAGE_DIRECT_ENABLED=1` requires transfer mode, explicit enrolled routes. Every route binds a source certificate, both devices, both roots and one receiving tailnet endpoint. The source checks for a direct Tailscale path at connection and during transfer. The receiver enforces mTLS and checks the digest of the exact grant with the control service before accepting chunks. The 15-minute grant can renew within the owner-approved 24-hour deadline for the same content. Cancellations apply to pending chunks. Transfers use a 4 MiB buffer, a per-transfer resume journal and SHA-256 digest ledger on the destination volume.

For a device enrollment, `direct-cert.py csr` creates a fresh device key and CSR. An authorized CA operator compares the CSR digest and the registered device's tailnet IP. `direct-cert.py issue` takes the existing encrypted CA key, its certificate and an enrollment JSON containing `device`, `address`, `approved_csr_sha256` and `roles` (source or receiver). The output certificate is bounded to 30 days and the CA expiry. The enrollment prints the DER SHA-256 pin. The CA operator can use `direct-cert.py revoke` with the previous numbered full CRL to produce the next signed CRL. Publish it through the existing CA distribution process to enrolled peers. A profile with a CRL rechecks revocation during an active TLS connection. Withdraw active grants when isolating a device. Configure approved roots and ports only after device ownership, network authorization and storage have been verified.

## Direct-only staging deployment

The isolated transfer service uses `RIAN_STAGE_DIRECT_ONLY=1`, `RIAN_STAGE_DIRECT_ENABLED=1` and `RIAN_STAGE_JOBS_ENABLED=1` with its own owner, device principals, approval center, form secret and encrypted SQLite volume. On first use the service generates its Ed25519 signing key inside a transaction and stores encrypted PKCS#8 on that volume. Agents receive only the public key. The receiver checks the live grant digest before each operation, including commit. Keep the artifact API and broker transfer flags off. Set `RIAN_STAGE_DIRECT_ROUTES_JSON=[]` until real device certificates, roots and tailnet endpoints have been verified. An empty list allows authenticated discovery and denies all transfer requests.

The dedicated OAuth gateway accepts `RIAN_V2_DIRECT_GATEWAY=1` with the transfer upstream and its separate owner credential. Each authenticated discovery reads the six-tool catalog again. A failed or misdirected upstream produces an error so clients can retry discovery. Configure the legacy execution bridge only on its existing separate gateway.

## Project releases

### Mac device enrollment

On the enrolled Mac user account, run the reviewed, commit-pinned `direct-mac-enroll.py install` with Python 3.10 or later. It installs the pinned Commander engine and a private Python environment under `~/Library/Application Support/RIAN-Commander-Direct`. Its separate per-user LaunchAgent creates a P-256 key and a transfer-only bearer on the Mac. The public CSR, CSR fingerprint, device token hash and requested roles appear in `~/RIAN-Direct-Enrollment/mac-request.json` for collection over the existing Fleet home connection. Re-running reuses the same identity; changing its address requires a fresh enrollment decision.

The CA operator verifies the CSR fingerprint and tailnet ownership before issuing the device certificate. The worker waits for the approved profile, CA, CRL, signed certificate and receiver verification material in its private directory. Enrollment alone does not admit transfers. The existing V2 LaunchAgent, research configuration and agents keep their own installation directories and lifecycle.

If a Mac has an existing Tailscale hostname shared with another service, the operator can use `install --bind-node NODE_ID TAILNET_DNS IPV4` after the owner approves the exact mapping. Verify the values on the enrolled Mac and an independent authorized tailnet peer. Installation pins those three values in the private transfer directory. The worker checks the Mac local hostname and the Tailscale daemon's own node ID, hostname, full DNS name and IPv4 on startup. A different tuple requires a new enrollment decision. This upgrade accepts only the known daa2278 bootstrap of an unprovisioned transfer agent or an identical current bootstrap.

For batch transfer, provision the data owner's export decision locally under `source.releases[root_id][project][version]`. Each release contains `directory`, `files` (exact relative path to SHA-256) and optional `directories` (relative paths for empty directories). The agent verifies each released hash and includes its parent directories. Each manifest permits up to 256 entries including directories and 512 GiB total. The owner center shows the complete immutable manifest and destination prefix `project/version/` for a single passkey assertion. A new version uses a separate destination tree. Received files are finalized exclusively. A verified receipt for matching content from the same approved project can supply data from the destination volume when creating a version. Archive contents and export rights must be reviewed before a release is entered.

`rian_v2_request_direct_project` creates the release request. `rian_v2_direct_assets` pages through inspected files by project and version, including optional model name, hash, size, source, transfer state and acknowledged destination. The catalog records transfer evidence during the control plane's retention period. Model installation and execution use separate approvals.

## Recovering a running transfer

The source rechecks the volume, certificate and authorized network path on reconnect, then asks the receiver for its verified chunk position. The agents can split resume scans and final SHA-256 checks into multiple requests to allow cancellation and scoped lease renewal during long reads. After a lost delivery response, the source can read the authenticated control-plane receipt for the exact request, destination, size and hash. Reading a receipt grants no additional transfer time.

## Validation

Run `node --test direct-transfer-control.test.mjs`, `python storage-inventory.test.py` and `python direct-transfer.test.py`. The optional `direct-benchmark.py` runs generated synthetic data on loopback after checking free space for both copies. It supports decimal GB and binary GiB, a forced network disconnect after acknowledged chunks and a fresh receiver OS process on the same loopback endpoint. Full machine measurements, hardware enrollment and route approval are separate from these tests.
