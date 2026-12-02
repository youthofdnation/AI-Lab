# EEMFO3L mail read regression — 2026-12-03 KST

## Confirmed cause

The live `mail.search` reused the legacy Outlook CLI planner, which rejected an
empty query even with sender/recipient filters. It accepted only full RFC3339
timestamps. Both malformed conditions and valid filtered browsing were reported
as `MAIL_SCOPE_DENIED` before read.policy evaluation. Actual MCP reproduction:
empty query + sender, and a Korean query + date-only range both failed this way.
The existing account/OAuth/device-bound read.policy remained ACTIVE; mail.status
and a nonempty Korean search queued with `approval_required:false`.

The installed PC module also lagged repository HEAD: an empty body cache was
returned as a successful empty string. The index contained 167 messages, 70 empty
body files, inbox and sent metadata, and 24 rows marked as having attachments.
No message content or credentials are included in this report.

## Change

- Dedicated jobs validate search data independently of the unchanged CLI planner.
  Empty query supports bounded metadata browsing with combinable filters. Limits
  remain 20 rows and offset 500; recent offset remains 1000.
- Date-only bounds use UTC: since is inclusive midnight; until includes the entire
  day. Explicit RFC3339 offsets support local-time ranges. Invalid calendar dates,
  reversed ranges, query/filter/limit/offset errors have separate MAIL_*_INVALID
  codes and create no approval request. Existing policy scope is unchanged.
- Search/recent normalize Korean Unicode and case and search local cached body,
  subject, sender and recipient; results still contain metadata only. Body search
  is bounded to the existing 256 KiB local cache. Pagination is deterministic.
- Empty text/plain falls back to HTML, script/style text is removed, and UTF-8 /
  CP949 decoding fallback handles Korean mail. Missing/blank caches return
  BODY_NOT_CACHED; sync repairs them without overwriting populated caches.
- Bridge uses its existing configuration, account, Windows vault and folder list.
  Only EXAMINE/UID SEARCH/BODY.PEEK are used. All folders are enumerated before
  round-robin spending of the shared message cap, preventing inbox starvation of
  sent mail. Legacy message identities are preserved. Duplicate folder memberships
  are retained. Coverage includes per-folder matched/fetched counts and sync window.
- Zero hits distinguish NO_MATCHES from NO_MATCHES_IN_PARTIAL_INDEX; unknown old
  coverage is never claimed complete. Last sync time remains visible.
- Attachment name, decoded byte size and exact count are recorded locally on sync.
  Listings preview two names; one selected mail read returns up to 50 names and
  marks truncated/unknown metadata explicitly. Payloads are neither stored nor
  returned. Old unscanned messages have null count / NOT_INDEXED, not a false zero.

## Local attachment saving assessment

Not enabled by read.policy and not added to the six read tools. A future dedicated
operation needs an explicitly approved PC-local destination root, account/device/
message/attachment binding, traversal/reparse-point checks, no overwrite by default,
atomic save, size and hash verification, and audit metadata. Export to another PC or
cloud and mail sending remain separate permissions. Existing file-transfer work is
not included in this PR14 correction.

## Validation and rollout

Synthetic regression tests cover filter-only queries, strict dates, Unicode body
search without body output, MIME alternatives, attachment metadata, legacy identity,
inbox/sent fairness, policy persistence/reuse and unchanged account/tenant isolation.
Local validation: 25 mail-index tests, 94 Node tests, agent tests (19 passed,
one platform skip), transfer-agent tests (9 passed, one platform skip), and the
73-second real-process crash/restart/OAuth/read-policy E2E passed.

Verified implementation commit: `bcb2cdaf499cfb68e36b1bb63598f75b768137a1`.
All three workflows completed successfully for that exact SHA:

- [V2 durable jobs](https://github.com/youthofdnation/AI-Lab/actions/runs/46927329552):
  Windows/macOS/Linux Python and process E2E, Gateway build/size, Docker and Node.
- [EEMFO3L scoped owner MCP](https://github.com/youthofdnation/AI-Lab/actions/runs/46927337536).
- [Tenant/artifact isolation](https://github.com/youthofdnation/AI-Lab/actions/runs/46927346648).

Railway deployment `fabfee55-8186-4079-a91d-9057d81d2076` is SUCCESS on the
EEMFO3L Mail Stage service, pinned to that SHA. The environment patch changed only
that service's source; no variables, volumes, Gateway, Mac, transfer or production
services changed. PC installed `rian_mail_index.py` SHA256 matches the source:
`155fc269251b6adcf4fc7ab56950ce149b5b8b5ecf1fb953220508f5086537dc`.

## Actual connected MCP regression — PASS for the tested reads

Every valid request below used the existing read.policy and returned
`approval_required:false` / `via_read_policy:true`. No new policy, password,
approval link, or owner action was requested.

| Test | Evidence / result |
| --- | --- |
| 14-day sync | `70664095-c945-41bb-929c-a525f8df6875`: 117 fetched, 12 added, 105 existing, 52 empty bodies repaired, 179 total, zero removed, mailbox_modified false |
| Status | `dca6cf26-3049-4c69-bd74-0f6df05d4adc`: 148 inbox / 31 sent, sync coverage reported, index READY |
| Empty query + sender | `6b808f62-e5d7-43a7-8bfa-dcca6ddfe364`: 77 matches, 5 returned, next offset 5 |
| Sender + recipient + date-only + inbox | `c38ae4fc-926d-43e7-b46a-601126125c54`: 58 matches |
| Sent + date-only | `966d81f8-eec4-4465-9d06-8ab30c21430c`: 22 matches |
| Korean + date-only | `8f881dc0-663b-4e2e-aa64-4eb0b1bedef3`: 11 matches |
| Decomposed Korean Unicode | `3bb7452a-edfb-4c4a-aaf5-2374b4c8376d`: 14 matches, same count as composed query |
| Known-complete range with no match | `1766818a-e8c1-40f7-be1a-39e3b368a71d`: count 0, NO_MATCHES, missing body count 0 |
| Invalid/reversed dates | MAIL_DATE_INVALID / MAIL_DATE_RANGE_INVALID, no job or approval created |
| Repaired selected body | `887c6f43-3836-478b-b4fe-9f1831650047`: 22,970 characters, Korean present, truncated true under existing response cap |
| Attachment metadata and second body | `a12307cf-0f4d-49b7-ac01-dedfe6ec6b3e`: body 4,719 characters; 2 named attachments, 26,609 and 7,497 bytes; COMPLETE metadata; no payload saved/returned |
| Recent pagination | `85fb9159-1c47-42a8-80e8-d4155fbb7c73` / `31cfe0d5-2934-4fc6-a838-4cdd55f5f624`: 5 rows each, no duplicate IDs, next offsets 5 / 10 |
| Explicit +09:00 date range | `28800497-6ca8-4390-975f-b4515231f12d`: 63 matches |
| Korean body-only term | `070615f5-b4bf-4119-b799-208ae0c32143`: selected mail matched a term absent from its subject/from/to; response metadata only |
| Inbox/sent comparison | `c8be7c3c-8686-4052-a462-af3d20e8374e`: 94 candidates, sent_folder_indexed true, heuristic_only true; no claim that subject matching proves a reply |
| Persistence through deployment | Same grant `00e5dcd2-a271-4090-8469-50b0d07b623e`, ACTIVE, expiry `1798280523`, same account/device/six features after service restart |

Remaining limitations: 24 entries still lack usable cached text (23 before the
date-only November 19 boundary; one legacy entry within the recent range was not
returned by current IMAP sync). They are not claimed repaired; body reads return
BODY_NOT_CACHED. Old unscanned attachment metadata remains NOT_INDEXED. Search
coverage is conservative for missing or truncated bodies and outside the sync window.
Attachment PC-local saving is design-reviewed only, not implemented or enabled.
Proton and fleet/Level-1 behavior were not exercised by this mail regression.

The platform's manual volume snapshot is BLOCKED by the current non-Pro plan.
The installed Railway CLI is also blocked by Windows application control; no
bypass was attempted. No volume restore is claimed. Local module and pre-sync
index backups are in `%LOCALAPPDATA%/RIAN-Commander-V2/backups/20261203-mail-query-86e3c7f`,
and sync made its usual rotating index backup. Schema and encryption keys did not change.

Only EEMFO3L Mail Stage and its local V2 mail module are rollout targets. Gateway
OAuth, production services, other PCs, existing account/configuration and grants
remain unchanged. No database schema migration. Roll back the stage source pin to
381e563ec6caa3ef7bb4e6d5c55059a4976641a7 and restore the saved local module. Added index
metadata is backward compatible; restoring index data is not required for code rollback.
