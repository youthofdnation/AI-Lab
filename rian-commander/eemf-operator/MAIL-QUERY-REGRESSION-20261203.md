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
Actual MCP regression and deployment evidence will be added after application.

Only EEMFO3L Mail Stage and its local V2 mail module are rollout targets. Gateway
OAuth, production services, other PCs, existing account/configuration and grants
remain unchanged. No database schema migration. Roll back the stage source pin to
381e563ec6caa3ef7bb4e6d5c55059a4976641a7 and restore the saved local module. Added index
metadata is backward compatible; restoring index data is not required for code rollback.
