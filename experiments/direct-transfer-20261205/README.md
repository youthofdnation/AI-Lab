# 1Q synthetic transfer measurements — 2026-12-05

These are **loopback mTLS measurements on one Windows host**, not an EEM/Mac
device-pair throughput result. No real video, customer data, production grant,
public listener, firewall rule, GPU allocation or existing agent was changed.

## New measured results

All sizes below are decimal GB. Generation and transfer were separately capped
at 128 MiB/s, with low process priority, a 4 GiB available-RAM stop guard and
64 GiB disk reserve beyond source and destination. Files were written densely;
no sparse-file shortcut was used. Transfer time includes source and destination
whole-file hashing, but excludes generation and the final independent recheck.

| Dataset | Transfer seconds | Effective MiB/s | Peak combined sender/receiver RSS | Integrity |
|---|---:|---:|---:|---|
| 1 GB | 8.250 | 115.60 | 56.69 MiB | SHA256 equal |
| 10 GB | 81.484 | 117.04 | 54.83 MiB | SHA256 equal |
| 50 GB | 407.813 | 116.93 | 62.09 MiB | SHA256 equal |
| Integrated candidate, 1 GB | 8.140 | 117.16 | 56.88 MiB | SHA256 equal |

Raw measurements are in `loopback-1GB.json`, `loopback-10GB.json`,
`loopback-50GB.json` and `integrated-1GB.json`. The first three runs exercised
the pre-integration data plane while the upstream project/lease/profile work
was being reviewed. They must not be described as 50 GB validation of every
latest folder/profile feature. The 1 GB integrated run exercised `ff0e579`,
including upstream `87fbf5d`. The earlier runner did not record a loaded-module
hash; this provenance limitation is preserved rather than invented afterward.

The 50 GB run used at most 100 GB of synthetic payload files, completed full
SHA256 checks, and removed its own test files. Its process CPU time was 388.16 s
over 848.83 s including generation and repeated verification. Peak process CPU
112.5% uses the psutil convention (100% is one logical CPU). System CPU peak
80.6% includes all host programs. Lowest available host RAM was about 6429 MiB.
Process I/O byte counters include cached file and socket activity; they are not
physical disk throughput measurements. The 4 GiB test stop condition does not
alter SALPION's existing 8192 MiB supervisor-replacement requirement.

## Fault and approval checks

The integrated Python suite passed 21 cases; its optional legacy benchmark was
skipped because the separate measured benchmark above was run. Cases include
lost chunk response, lost final response with authoritative receipt, bounded
connection retries, receiver restart, corrupt partial recovery, corruption
after the resume scan, disk exhaustion after preflight, expiry/revocation during
final hashing, cancellation, speed limiting, certificate pin mismatch, scoped
renewal, empty directories and zero-length files.

The direct-control suite passed 8 cases. The real WebAuthn assertion flow test
passed, including project manifests and replay denial. Storage inventory passed
2 cases, including a real Windows metadata query. A first sandboxed inventory
attempt was denied access to CIM; the read-only host run succeeded. The original
64 MiB installer had duplicated text and three PowerShell parse errors; these
were repaired and a parse-only CI guard added. The upstream project approval
test had a duplicate `const batchOptions`; its separate project variable was
corrected before the successful assertion-flow run.

## Physical connection status and handoff

Native Tailscale ping observed 1Q → Mac (100.82.226.76) over a direct endpoint in
8 ms. 1Q → S0 (100.92.91.15) returned DERP(tok) in 63–64 ms and no direct path.
These are connectivity probes only. The data plane continues to reject a
DERP-only path. Fleet ONLINE does not prove an enrolled file-transfer profile.

The user assigned physical profile placement, certificate enrollment, external
volume registration and owner-approved routes to the separate RIAN Commander
development session. The handoff was sent to **리안 커맨더 제작 가능3**, with
[draft PR #19](https://github.com/youthofdnation/AI-Lab/pull/19). SALPION will
consume the existing Commander transfer interfaces after those gates are met.
There is no separate SALPION transfer server or authentication system.

At 13:55 KST during the large-file run, the existing supervisor PID 16104 was
unchanged and CCTV state remained NORMAL 8 / FAILED 6, available RAM 7636 MiB.
These are current observations, not a 14-channel stability pass. No CCTV worker
restart, supervisor replacement, restart-budget reset or LLM change was made.
