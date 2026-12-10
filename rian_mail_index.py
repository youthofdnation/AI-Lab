#!/usr/bin/env python3
"""
RIAN Commander V2 local work-mail index (runs ON the owner's PC only).

* Read-only toward the mailbox: IMAP folders are opened with EXAMINE and
  messages are fetched with BODY.PEEK[] (does not even set \\Seen). The IMAP
  wrapper exposes no STORE, COPY, MOVE, EXPUNGE, APPEND or DELETE, and this
  module has no SMTP code at all: it cannot send or delete mail.
* Sync merges new mail into the existing local index and never drops existing
  entries (a 120-day index stays intact when a 14-day sync runs).
* Before every index write the previous index is copied to backups/ (last 10
  kept) and the new index is written atomically (temp file + fsync + replace).
* The index is bound to an account fingerprint: syncing a different account
  stops with ACCOUNT_MISMATCH before anything is written.
* Message bodies live in bodies/<id>.txt and are only returned by
  read_message() for exactly one validated message ID. search() never returns
  bodies. Metadata is what a general listing would ever show.
* A legacy JSON index can seed the V2 index once; the legacy file is only read.
"""
import argparse
import base64
import datetime as dt
import email
import email.policy
import hashlib
import html
from html.parser import HTMLParser
import importlib.util
import json
import os
import re
import secrets
import sys
import tempfile
import unicodedata
from email.utils import parsedate_to_datetime
from pathlib import Path

INDEX_VERSION = 2
MESSAGE_ID = re.compile(r"^[a-f0-9]{20,64}$")
MAX_SYNC_DAYS = 14
MAX_SYNC_MESSAGES = 1000
MAX_BODY_STORE_BYTES = 256 * 1024
MAX_BODY_RETURN_BYTES = 64 * 1024
MAX_ATTACHMENT_RETURN_BYTES = 48 * 1024
KEEP_BACKUPS = 10
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


class MailError(RuntimeError):
    """Error codes only; never message content, credentials or server replies."""


class MailCancelled(MailError):
    pass


def utcnow():
    return dt.datetime.now(dt.timezone.utc)


def iso(value):
    return value.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso(value):
    try:
        return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    except (TypeError, ValueError):
        return None


def account_fingerprint(account):
    if not isinstance(account, str) or not account.strip() or len(account) > 320:
        raise MailError("INVALID_ACCOUNT")
    return hashlib.sha256(("rian-mail-account-v2|" + account.strip().lower()).encode("utf-8")).hexdigest()


def message_key(account_fp, header_message_id, date, sender, subject):
    """Stable 40-hex id. Prefers the RFC Message-ID; falls back to date/sender/subject."""
    header = (header_message_id or "").strip()
    if header and "@" in header:
        basis = "mid|" + header.strip("<>").lower()
    else:
        minute = iso(date)[:16] if isinstance(date, dt.datetime) else str(date or "")[:16]
        basis = "meta|" + minute + "|" + (sender or "").strip().lower() + "|" + (subject or "").strip()
    return hashlib.sha256(("rian-mail-v2|" + account_fp + "|" + basis).encode("utf-8")).hexdigest()[:40]


def _clip(text, limit):
    text = "" if text is None else str(text)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    return text if len(text) <= limit else text[:limit]


def _fsync_dir(path):
    if os.name == "nt":
        return
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        _fsync_dir(path.parent)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class MailStore:
    def __init__(self, data_dir):
        self.root = Path(data_dir)
        if not str(data_dir):
            raise MailError("MAIL_DATA_DIR_REQUIRED")
        self.index_path = self.root / "index.json"
        self.bodies = self.root / "bodies"
        self.backups = self.root / "backups"
        self.lock_path = self.root / ".sync.lock"

    # -- index -------------------------------------------------------------
    def load(self):
        if not self.index_path.exists():
            return None
        try:
            data = json.loads(self.index_path.read_text("utf-8"))
        except (OSError, UnicodeError, ValueError):
            raise MailError("INDEX_UNREADABLE") from None
        if not isinstance(data, dict) or data.get("version") != INDEX_VERSION or not isinstance(data.get("messages"), dict) \
                or not re.fullmatch(r"[a-f0-9]{64}", str(data.get("account", ""))):
            raise MailError("INDEX_INVALID")
        for key, meta in data["messages"].items():
            if not MESSAGE_ID.fullmatch(key) or not isinstance(meta, dict):
                raise MailError("INDEX_INVALID")
        return data

    def save(self, index):
        payload = json.dumps(index, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        atomic_write(self.index_path, payload)
        reread = self.load()
        if reread is None or len(reread["messages"]) != len(index["messages"]):
            raise MailError("INDEX_READBACK_FAILED")

    def backup(self, now):
        if not self.index_path.exists():
            return None
        self.backups.mkdir(parents=True, exist_ok=True)
        name = "index-" + now.strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3) + ".json"
        atomic_write(self.backups / name, self.index_path.read_bytes())
        # Rotation removes only our own old index backups, never mail or the live index.
        olds = sorted(p for p in self.backups.glob("index-*.json") if p.is_file())
        for stale in olds[:-KEEP_BACKUPS]:
            stale.unlink()
        return name

    # -- bodies ------------------------------------------------------------
    def body_path(self, message_id):
        if not MESSAGE_ID.fullmatch(message_id or ""):
            raise MailError("INVALID_MESSAGE_ID")
        return self.bodies / (message_id + ".txt")

    def has_body(self, message_id):
        path = self.body_path(message_id)
        if not path.is_file():
            return False
        with path.open("rb") as body:
            return bool(body.read(MAX_BODY_STORE_BYTES).strip())

    def put_body(self, message_id, text):
        data = (text or "").encode("utf-8")[:MAX_BODY_STORE_BYTES]
        atomic_write(self.body_path(message_id), data)

    # -- single local writer -------------------------------------------------
    def acquire(self):
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            age = utcnow().timestamp() - self.lock_path.stat().st_mtime
            if age < 2 * 3600:
                raise MailError("SYNC_ALREADY_RUNNING") from None
            self.lock_path.unlink()  # stale lock from a crashed process (>2h)
            fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(str(os.getpid()))

    def release(self):
        try:
            self.lock_path.unlink()
        except FileNotFoundError:
            pass


# ---------------------------------------------------------------- sources
class FixtureSource:
    """Synthetic mailbox for tests and E2E. JSON: {"account": "...", "messages": [...]}"""

    def __init__(self, path, account=None):
        data = json.loads(Path(path).read_text("utf-8"))
        self.account = account or data["account"]
        self.messages = data["messages"]

    def fetch_since(self, since, limit):
        out = []
        for m in self.messages:
            when = parse_iso(m["date"])
            if when and when >= since:
                out.append({"message_id": m.get("message_id"), "date": when, "from": m.get("from", ""), "to": m.get("to", ""),
                            "subject": m.get("subject", ""), "folder": m.get("folder", "INBOX"),
                            "size": len(m.get("body", "").encode("utf-8")), "attachments": int(m.get("attachments", 0)),
                            "body": m.get("body", "")})
        out.sort(key=lambda x: x["date"], reverse=True)
        self.coverage = {"complete": len(out) <= limit, "folders": [
            {"folder": f, "matched": sum(m["folder"] == f for m in out),
             "fetched": sum(m["folder"] == f for m in out[:limit])}
            for f in sorted({m["folder"] for m in out})]}
        return out[:limit]

    def fetch_archive_window(self, since, before, limit, cursor=None):
        folders = sorted({m.get("folder", "INBOX") for m in self.messages})
        if cursor and cursor.get("folders") != folders:
            raise MailError("ARCHIVE_FOLDERS_CHANGED")
        folder_index = cursor.get("folder_index", 0) if cursor else 0
        uid_before = cursor.get("uid_before") if cursor else None
        rows, counts = [], []
        while folder_index < len(folders) and len(rows) < limit:
            folder = folders[folder_index]
            all_rows = [(i + 1, m) for i, m in enumerate(self.messages)
                        if m.get("folder", "INBOX") == folder and since <= parse_iso(m["date"]) < before]
            all_rows.sort(reverse=True)
            eligible = [(uid, m) for uid, m in all_rows if uid_before is None or uid < uid_before]
            take = eligible[:limit - len(rows)]
            counts.append({"folder": folder, "matched": len(all_rows), "fetched": len(take)})
            for _, m in take:
                rows.append({"message_id": m.get("message_id"), "date": parse_iso(m["date"]),
                             "from": m.get("from", ""), "to": m.get("to", ""), "subject": m.get("subject", ""),
                             "folder": folder, "size": len(m.get("body", "").encode("utf-8")),
                             "attachments": int(m.get("attachments", 0)), "body": m.get("body", ""),
                             "attachment_metadata": m.get("attachment_metadata", []),
                             "attachment_metadata_complete": True})
            if len(take) < len(eligible):
                uid_before = take[-1][0]
                break
            folder_index += 1
            uid_before = None
        complete = folder_index == len(folders)
        older = complete and any(parse_iso(m["date"]) < since for m in self.messages)
        return rows, {"folders": folders, "folder_index": folder_index, "uid_before": uid_before}, counts, complete, older


class ReadOnlyImap:
    """Whitelist wrapper: only LOGIN, EXAMINE, UID SEARCH, UID FETCH (PEEK), LOGOUT exist."""

    def __init__(self, conn):
        object.__setattr__(self, "_conn", conn)

    def login(self, user, password):
        typ, _ = self._conn.login(user, password)
        if typ != "OK":
            raise MailError("IMAP_LOGIN_FAILED")

    def examine(self, folder):
        if not isinstance(folder, str) or not re.fullmatch(r"[^\x00-\x1f\"\\]{1,100}", folder):
            raise MailError("INVALID_FOLDER")
        typ, _ = self._conn.select('"' + folder + '"', readonly=True)
        if typ != "OK":
            raise MailError("IMAP_FOLDER_UNAVAILABLE")

    def uid_search_since(self, since):
        stamp = "%02d-%s-%04d" % (since.day, _MONTHS[since.month - 1], since.year)
        typ, data = self._conn.uid("SEARCH", None, "SINCE", stamp)
        if typ != "OK":
            raise MailError("IMAP_SEARCH_FAILED")
        return [x for x in (data[0] or b"").split() if x.isdigit()]

    def uid_search_window(self, since, before):
        start = "%02d-%s-%04d" % (since.day, _MONTHS[since.month - 1], since.year)
        end = "%02d-%s-%04d" % (before.day, _MONTHS[before.month - 1], before.year)
        typ, data = self._conn.uid("SEARCH", None, "SINCE", start, "BEFORE", end)
        if typ != "OK":
            raise MailError("IMAP_SEARCH_FAILED")
        return [x for x in (data[0] or b"").split() if x.isdigit()]

    def uid_search_before(self, before):
        stamp = "%02d-%s-%04d" % (before.day, _MONTHS[before.month - 1], before.year)
        typ, data = self._conn.uid("SEARCH", None, "BEFORE", stamp)
        if typ != "OK":
            raise MailError("IMAP_SEARCH_FAILED")
        return bool((data[0] or b"").split())

    def uid_fetch_peek(self, uid):
        if not isinstance(uid, (bytes, str)) or not str(uid if isinstance(uid, str) else uid.decode()).isdigit():
            raise MailError("INVALID_UID")
        typ, data = self._conn.uid("FETCH", uid, "(RFC822.SIZE BODY.PEEK[])")
        if typ != "OK":
            raise MailError("IMAP_FETCH_FAILED")
        for item in data or []:
            if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
                return bytes(item[1])
        raise MailError("IMAP_FETCH_EMPTY")

    def logout(self):
        try:
            self._conn.logout()
        except Exception:  # noqa: BLE001 - logout failure is irrelevant after read
            pass

    def __getattr__(self, name):
        raise MailError("IMAP_COMMAND_FORBIDDEN")

    def __setattr__(self, name, value):
        raise MailError("IMAP_COMMAND_FORBIDDEN")


def _text_body(msg):
    # Empty text/plain must not hide a populated HTML alternative. get_body
    # excludes attachments and follows multipart/related's designated root.
    for subtype in ("plain", "html"):
        part = msg.get_body(preferencelist=(subtype,))
        if part is None:
            continue
        payload = part.get_payload(decode=True) or b""
        content = None
        for charset in (part.get_content_charset(), "utf-8", "cp949"):
            if not charset:
                continue
            try:
                content = payload.decode(charset)
                break
            except (LookupError, UnicodeError):
                continue
        if content is None:
            content = payload.decode("utf-8", "replace")
        if subtype == "html":
            content = html.unescape(re.sub(r"(?is)<(script|style)\b[^>]*>.*?</\1\s*>|<[^>]+>", " ", content))
        if content.strip():
            return content
    return ""


class _TableParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables, self.rows, self.cells, self.cell = [], None, None, None
        self.depth = 0

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            if self.depth == 0:
                self.rows = []
            self.depth += 1
        elif self.depth == 1 and tag == "tr":
            self.cells = []
        elif self.depth == 1 and tag in ("td", "th") and self.cells is not None:
            self.cell = []

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self.depth == 1 and self.cell is not None:
            if len(self.cells) < 20:
                self.cells.append(_clip(" ".join(" ".join(self.cell).split()), 500))
            self.cell = None
        elif tag == "tr" and self.depth == 1 and self.cells is not None:
            if self.cells and len(self.rows) < 50:
                self.rows.append(self.cells)
            self.cells = None
        elif tag == "table" and self.depth:
            self.depth -= 1
            if self.depth == 0:
                if self.rows and len(self.tables) < 10:
                    self.tables.append(self.rows)
                self.rows = None


def _html_tables(msg):
    parser = _TableParser()
    for part in msg.walk():
        if part.is_multipart() or part.get_content_type() != "text/html" or part.get_content_disposition() == "attachment":
            continue
        raw = part.get_payload(decode=True) or b""
        try:
            markup = raw.decode(part.get_content_charset() or "utf-8", "replace")
        except LookupError:
            markup = raw.decode("utf-8", "replace")
        parser.feed(markup[:512 * 1024])
    bounded, used = [], 0
    for table in parser.tables:
        selected = []
        for row in table:
            size = len(json.dumps(row, ensure_ascii=True))
            if used + size > 20000:
                break
            selected.append(row)
            used += size
        if selected:
            bounded.append(selected)
        if used >= 20000:
            break
    return bounded


def _attachment_metadata(msg):
    items = []
    for part in msg.walk():
        if part.is_multipart() or not (part.get_content_disposition() == "attachment" or part.get_filename()):
            continue
        # Metadata only. Never save, open or return attachment payloads.
        items.append({"name": _clip(part.get_filename() or "(unnamed)", 200),
                      "size": len(part.get_payload(decode=True) or b"")})
    return {"attachments": len(items), "attachment_metadata": items[:50],
            "attachment_metadata_complete": len(items) <= 50}


def parse_rfc822(raw, folder):
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    try:
        when = parsedate_to_datetime(str(msg["date"])) if msg["date"] else None
        when = when.astimezone(dt.timezone.utc) if when and when.tzinfo else (when.replace(tzinfo=dt.timezone.utc) if when else None)
    except (TypeError, ValueError, IndexError):
        when = None
    return {"message_id": str(msg["message-id"] or ""), "date": when or utcnow(), "from": str(msg["from"] or ""),
            "subject": str(msg["subject"] or ""), "to": str(msg["to"] or ""), "folder": folder, "size": len(raw),
            **_attachment_metadata(msg), "body": _text_body(msg), "tables": _html_tables(msg)}


def _fetch_folders(box, folders, since, limit, *, bridge=None, known_refs=None):
    # Enumerate every already-authorized folder before spending the shared cap.
    # Round-robin latest UIDs prevents a busy inbox starving the sent folder.
    queues, coverage, out = [], [], []
    if not folders:
        raise MailError("IMAP_FOLDERS_UNAVAILABLE")
    for folder in dict.fromkeys(folders):
        box.examine(folder)
        uids = box.uid_search_since(since)
        known = (known_refs or {}).get(folder, set())
        remaining = [uid for uid in uids if (uid.decode() if isinstance(uid, bytes) else str(uid)) not in known]
        queues.append((folder, remaining))
        coverage.append({"folder": folder, "matched": len(uids), "fetched": len(uids) - len(remaining),
                         "unchanged_skipped": len(uids) - len(remaining)})
    while len(out) < limit and any(uids for _, uids in queues):
        for i, (folder, uids) in enumerate(queues):
            if not uids or len(out) >= limit:
                continue
            box.examine(folder)
            uid = uids.pop()
            raw = box.uid_fetch_peek(uid)
            row = parse_rfc822(raw, folder)
            row["source_ref"] = {"folder": folder, "uid": uid.decode() if isinstance(uid, bytes) else str(uid)}
            if bridge is not None:
                # Preserve legacy Bridge identity: it used folder/UID hashes,
                # hence V2's metadata fallback, not the RFC Message-ID.
                msg = email.message_from_bytes(raw, policy=email.policy.default)
                row.update(message_id=None, date=parse_iso(bridge.parse_date(msg.get("Date"))) or row["date"],
                           **{"from": bridge.decode_mime(msg.get("From"))[:300],
                              "to": bridge.decode_mime(msg.get("To"))[:300],
                              "subject": bridge.decode_mime(msg.get("Subject"))[:400]})
            out.append(row)
            coverage[i]["fetched"] += 1
    return out, {"complete": all(x["matched"] == x["fetched"] for x in coverage), "folders": coverage}


def _fetch_archive_window(box, folders, since, before, limit, cursor=None, *, bridge=None):
    """Read one bounded UID page; cursor advances only after those rows are committed."""
    folders = list(dict.fromkeys(folders))
    if not folders:
        raise MailError("IMAP_FOLDERS_UNAVAILABLE")
    if cursor and cursor.get("folders") != folders:
        raise MailError("ARCHIVE_FOLDERS_CHANGED")
    folder_index = cursor.get("folder_index", 0) if cursor else 0
    uid_before = cursor.get("uid_before") if cursor else None
    rows, counts = [], []
    while folder_index < len(folders) and len(rows) < limit:
        folder = folders[folder_index]
        box.examine(folder)
        all_uids = sorted((int(x) for x in box.uid_search_window(since, before)), reverse=True)
        eligible = [x for x in all_uids if uid_before is None or x < uid_before]
        take = eligible[:limit - len(rows)]
        counts.append({"folder": folder, "matched": len(all_uids), "fetched": len(take)})
        for uid in take:
            raw = box.uid_fetch_peek(str(uid))
            row = parse_rfc822(raw, folder)
            row["source_ref"] = {"folder": folder, "uid": str(uid)}
            if bridge is not None:
                msg = email.message_from_bytes(raw, policy=email.policy.default)
                row.update(message_id=None, date=parse_iso(bridge.parse_date(msg.get("Date"))) or row["date"],
                           **{"from": bridge.decode_mime(msg.get("From"))[:300],
                              "to": bridge.decode_mime(msg.get("To"))[:300],
                              "subject": bridge.decode_mime(msg.get("Subject"))[:400]})
            rows.append(row)
        if len(take) < len(eligible):
            uid_before = take[-1]
            break
        folder_index += 1
        uid_before = None
    complete = folder_index == len(folders)
    older = False
    if complete:
        for folder in folders:
            box.examine(folder)
            if box.uid_search_before(since):
                older = True
                break
    return rows, {"folders": folders, "folder_index": folder_index, "uid_before": uid_before}, counts, complete, older


class ImapSource:
    """Read-only IMAP over TLS. Credentials come from local config only, never from the relay."""

    def __init__(self, host, user, password, account=None, port=993, folders=("INBOX",), connect=None):
        if not host or not user or not password:
            raise MailError("MAIL_CREDENTIALS_MISSING")
        self.account = account or user
        self._args = (host, int(port))
        self._user, self._password, self._folders = user, password, list(folders)
        self._connect = connect

    def fetch_since(self, since, limit, known_refs=None):
        if self._connect is not None:
            conn = self._connect(*self._args)
        else:
            import imaplib
            import ssl
            conn = imaplib.IMAP4_SSL(self._args[0], self._args[1], ssl_context=ssl.create_default_context(), timeout=60)
        box = ReadOnlyImap(conn)
        out = []
        try:
            box.login(self._user, self._password)
            out, self.coverage = _fetch_folders(box, self._folders, since, limit, known_refs=known_refs)
        finally:
            box.logout()
        out.sort(key=lambda x: x["date"], reverse=True)
        return out[:limit]

    def fetch_archive_window(self, since, before, limit, cursor=None):
        if self._connect is not None:
            conn = self._connect(*self._args)
        else:
            import imaplib
            import ssl
            conn = imaplib.IMAP4_SSL(self._args[0], self._args[1], ssl_context=ssl.create_default_context(), timeout=60)
        box = ReadOnlyImap(conn)
        try:
            box.login(self._user, self._password)
            return _fetch_archive_window(box, self._folders, since, before, limit, cursor)
        finally:
            box.logout()

    def fetch_selected_raw(self, folder, uid):
        if folder not in self._folders:
            raise MailError("MAIL_FOLDER_NOT_ALLOWED")
        if self._connect is not None:
            conn = self._connect(*self._args)
        else:
            import imaplib
            import ssl
            conn = imaplib.IMAP4_SSL(self._args[0], self._args[1], ssl_context=ssl.create_default_context(), timeout=60)
        box = ReadOnlyImap(conn)
        try:
            box.login(self._user, self._password)
            box.examine(folder)
            return box.uid_fetch_peek(uid)
        finally:
            box.logout()


class OutlookBridgeSource:
    """Reuse an owner-installed local Bridge and its Windows vault entry; no secret crosses the relay."""

    def __init__(self, root):
        path = Path(root)
        if not path.is_absolute() or not path.is_dir() or path.is_symlink():
            raise MailError("OUTLOOK_BRIDGE_PATH_INVALID")
        script = path / "outlook_bridge.py"
        if not script.is_file() or script.is_symlink():
            raise MailError("OUTLOOK_BRIDGE_PATH_INVALID")
        spec = importlib.util.spec_from_file_location("rian_owner_outlook_bridge", script)
        if spec is None or spec.loader is None:
            raise MailError("OUTLOOK_BRIDGE_PATH_INVALID")
        bridge = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(bridge)
            config = bridge.validate_config(bridge.load_json(bridge.CONFIG, {}))
        except Exception:
            raise MailError("OUTLOOK_BRIDGE_CONFIG_INVALID") from None
        if not bridge.secret_present():
            raise MailError("MAIL_CREDENTIALS_MISSING")
        # Reuse local configuration/vault and folder discovery. The V2 read-only
        # wrapper handles MIME parsing without modifying the installed Bridge.
        self.account = config["username"]
        self._bridge = bridge
        self._host, self._port = config["host"], config["port"]

    def fetch_since(self, since, limit, known_refs=None):
        try:
            with self._bridge.imaplib.IMAP4_SSL(self._host, self._port, timeout=25) as imap:
                box = ReadOnlyImap(imap)
                box.login(self.account, self._bridge.get_secret())
                rows, self.coverage = _fetch_folders(box, self._bridge.list_mailboxes(imap), since, limit,
                                                     bridge=self._bridge, known_refs=known_refs)
                imap.logout()
        except Exception:
            raise MailError("OUTLOOK_BRIDGE_FETCH_FAILED") from None
        return [row for row in rows if row["date"] >= since][:limit]

    def fetch_archive_window(self, since, before, limit, cursor=None):
        try:
            with self._bridge.imaplib.IMAP4_SSL(self._host, self._port, timeout=25) as imap:
                box = ReadOnlyImap(imap)
                box.login(self.account, self._bridge.get_secret())
                result = _fetch_archive_window(box, self._bridge.list_mailboxes(imap), since, before, limit, cursor, bridge=self._bridge)
                imap.logout()
                return result
        except MailError:
            raise
        except Exception:
            raise MailError("OUTLOOK_BRIDGE_FETCH_FAILED") from None

    def fetch_selected_raw(self, folder, uid):
        try:
            with self._bridge.imaplib.IMAP4_SSL(self._host, self._port, timeout=25) as imap:
                box = ReadOnlyImap(imap)
                box.login(self.account, self._bridge.get_secret())
                if folder not in self._bridge.list_mailboxes(imap):
                    raise MailError("MAIL_FOLDER_NOT_ALLOWED")
                box.examine(folder)
                raw = box.uid_fetch_peek(uid)
                imap.logout()
                return raw
        except MailError:
            raise
        except Exception:
            raise MailError("OUTLOOK_BRIDGE_FETCH_FAILED") from None


def source_from_config(cfg):
    kind = (cfg or {}).get("type")
    if kind == "fixture":
        return FixtureSource(cfg["path"], cfg.get("account"))
    if kind == "outlook_bridge_v1":
        if set(cfg) != {"type", "root"}:
            raise MailError("OUTLOOK_BRIDGE_CONFIG_INVALID")
        return OutlookBridgeSource(cfg["root"])
    if kind == "imap":
        password = None
        if cfg.get("password_env"):
            password = os.environ.get(cfg["password_env"])
        elif cfg.get("password_file"):
            password = Path(cfg["password_file"]).read_text("utf-8").strip()
        return ImapSource(cfg.get("host"), cfg.get("user"), password, cfg.get("account"), cfg.get("port", 993), cfg.get("folders", ["INBOX"]))
    raise MailError("MAIL_SOURCE_NOT_CONFIGURED")


# ---------------------------------------------------------------- legacy
_LEGACY_FIELDS = {"id": ("message_id", "msgid", "Message-ID", "messageId"), "date": ("date", "received", "received_at", "sent_at"),
                  "from": ("from", "sender", "from_addr"), "subject": ("subject", "title")}


def _legacy_entries(data):
    if isinstance(data, dict):
        data = data.get("messages", data.get("items", data))
    if isinstance(data, dict):
        data = list(data.values())
    if not isinstance(data, list):
        raise MailError("LEGACY_INDEX_UNSUPPORTED")
    return data


def seed_from_legacy(path, account_fp, expected_account_field=None, bodies=None):
    """Read-only import of an older JSON index. Returns {id: metadata}. Never writes the legacy file."""
    try:
        data = json.loads(Path(path).read_text("utf-8"))
    except (OSError, UnicodeError, ValueError):
        raise MailError("LEGACY_INDEX_UNREADABLE") from None
    if expected_account_field:
        if not isinstance(data, dict) or not data.get("account") or account_fingerprint(str(data["account"])) != account_fp:
            raise MailError("ACCOUNT_MISMATCH")
    out = {}
    for entry in _legacy_entries(data):
        if not isinstance(entry, dict):
            continue
        pick = {k: next((entry[f] for f in fields if entry.get(f)), None) for k, fields in _LEGACY_FIELDS.items()}
        when = parse_iso(pick["date"]) if pick["date"] else None
        if when is None and pick["date"]:
            try:
                when = parsedate_to_datetime(str(pick["date"])).astimezone(dt.timezone.utc)
            except (TypeError, ValueError, IndexError):
                when = None
        if when is None:
            continue
        key = message_key(account_fp, pick["id"], when, pick["from"], pick["subject"])
        out[key] = {"date": iso(when), "from": _clip(pick["from"], 200), "subject": _clip(pick["subject"], 300),
                    "folder": _clip(entry.get("folder", "INBOX"), 100), "to": _clip(entry.get("to"), 300),
                    "size": 0, "attachments": 0, "legacy": True}
        if bodies is not None and isinstance(entry.get("body"), str) and entry["body"]:
            bodies[key] = entry["body"]
    return out


# ---------------------------------------------------------------- operations
def _bounded_int(value, low, high, code):
    if not isinstance(value, int) or isinstance(value, bool) or not (low <= value <= high):
        raise MailError(code)
    return value


def sync(data_dir, source, days, max_messages, *, now=None, legacy_index=None, progress=None, should_cancel=None):
    days = _bounded_int(days, 1, MAX_SYNC_DAYS, "SYNC_SCOPE_EXCEEDED")
    max_messages = _bounded_int(max_messages, 1, MAX_SYNC_MESSAGES, "SYNC_SCOPE_EXCEEDED")
    now = now or utcnow()
    progress = progress or (lambda **_: None)
    should_cancel = should_cancel or (lambda: False)
    store = MailStore(data_dir)
    account_fp = account_fingerprint(source.account)
    store.acquire()
    try:
        progress(stage="checking_index", percent=1)
        index = store.load()
        seeded = 0
        if index is not None and index["account"] != account_fp:
            raise MailError("ACCOUNT_MISMATCH")
        legacy_bodies = {}
        legacy_meta = seed_from_legacy(legacy_index, account_fp, expected_account_field=True,
                                       bodies=legacy_bodies) if legacy_index else {}
        if index is None:
            index = {"version": INDEX_VERSION, "account": account_fp, "created_at": iso(now), "messages": {}}
            index["messages"] = legacy_meta
            seeded = len(legacy_meta)
        else:
            # Older V2 imports omitted recipients. Restore only missing metadata
            # from the same-account local legacy index, including older messages
            # outside this sync window.
            for key, old in legacy_meta.items():
                if key in index["messages"] and not index["messages"][key].get("to") and old.get("to"):
                    index["messages"][key]["to"] = old["to"]
        before = len(index["messages"])
        progress(stage="fetching", percent=5)
        known_refs = {}
        if index.get("archive", {}).get("complete"):
            for key, meta in index["messages"].items():
                if "attachment_metadata" in meta and store.has_body(key):
                    for folder, uid in (meta.get("source_refs") or {}).items():
                        known_refs.setdefault(folder, set()).add(uid)
        fetched = source.fetch_since(now - dt.timedelta(days=days), max_messages, known_refs=known_refs) if known_refs \
            else source.fetch_since(now - dt.timedelta(days=days), max_messages)
        added = unchanged = backfilled = 0
        progress(stage="merging", percent=5, done=0, total=len(fetched))
        for i, m in enumerate(fetched, 1):
            if should_cancel():
                raise MailCancelled("CANCELLED")
            key = message_key(account_fp, m.get("message_id"), m["date"], m.get("from"), m.get("subject"))
            body = m.get("body") or legacy_bodies.get(key, "")
            if key in index["messages"]:
                unchanged += 1
                if not index["messages"][key].get("to"):
                    recipient = _clip(m.get("to"), 300)
                    if recipient:
                        index["messages"][key]["to"] = recipient
                body_path = store.body_path(key)
                if not body_path.is_file() or (body and not body_path.read_text("utf-8").strip()):
                    store.put_body(key, body)
                    backfilled += 1
            else:
                store.put_body(key, body)
                index["messages"][key] = {"date": iso(m["date"]), "from": _clip(m.get("from"), 200), "subject": _clip(m.get("subject"), 300),
                                          "folder": _clip(m.get("folder", "INBOX"), 100), "to": _clip(m.get("to"), 300), "size": int(m.get("size", 0)),
                                          "attachments": int(m.get("attachments", 0))}
                added += 1
            meta = index["messages"][key]
            meta["folders"] = sorted(set(meta.get("folders", [meta.get("folder", "INBOX")]) + [m.get("folder", "INBOX")]))
            if "attachment_metadata" in m:
                meta.update({k: m[k] for k in ("attachments", "attachment_metadata", "attachment_metadata_complete")})
            if "tables" in m:
                meta["tables"] = m["tables"]
            if "source_ref" in m:
                ref = m["source_ref"]
                meta.setdefault("source_refs", {})[ref["folder"]] = ref["uid"]
            progress(stage="merging", percent=5 + int(85 * i / max(1, len(fetched))), done=i, total=len(fetched))
        if should_cancel():
            raise MailCancelled("CANCELLED")
        progress(stage="backing_up", percent=92)
        backup = store.backup(now)
        index["updated_at"] = iso(now)
        index["sync_coverage"] = {"since": iso(now - dt.timedelta(days=days)), "until": iso(now),
                                  **getattr(source, "coverage", {"complete": False, "folders": []})}
        progress(stage="writing_index", percent=96)
        store.save(index)
        dates = sorted(v["date"] for v in index["messages"].values())
        return {"ok": True, "account_match": True, "days": days, "max_messages": max_messages, "fetched": len(fetched),
                "added": added, "unchanged": unchanged, "bodies_backfilled": backfilled, "legacy_seeded": seeded,
                "before": before, "total": len(index["messages"]), "removed": 0, "backup": backup,
                "oldest": dates[0] if dates else None, "newest": dates[-1] if dates else None,
                "sync_coverage": index["sync_coverage"], "mailbox_modified": False}
    finally:
        store.release()


def sync_full(data_dir, source, max_messages, *, now=None, progress=None, should_cancel=None):
    """Resume owner-approved, read-only 14-day windows from the last committed UID."""
    max_messages = _bounded_int(max_messages, 1, MAX_SYNC_MESSAGES, "SYNC_SCOPE_EXCEEDED")
    if not callable(getattr(source, "fetch_archive_window", None)):
        raise MailError("ARCHIVE_SOURCE_UNSUPPORTED")
    now = now or utcnow()
    progress = progress or (lambda **_: None)
    should_cancel = should_cancel or (lambda: False)
    store = MailStore(data_dir)
    account_fp = account_fingerprint(source.account)
    store.acquire()
    try:
        progress(stage="checking_index", percent=1)
        index = store.load()
        if index and index["account"] != account_fp:
            raise MailError("ACCOUNT_MISMATCH")
        if index is None:
            index = {"version": INDEX_VERSION, "account": account_fp, "created_at": iso(now), "messages": {}}
        before = len(index["messages"])
        archive = index.get("archive")
        if archive is None:
            upper = (now + dt.timedelta(days=1)).date()
            archive = {"complete": False, "upper": upper.isoformat(), "cursor": None,
                       "window_folders": {}, "windows": []}
        if archive.get("complete"):
            return {"ok": True, "archive_complete": True, "fetched": 0, "added": 0,
                    "before": before, "total": before, "archive_window_count": len(archive["windows"]),
                    "archive_oldest_boundary": archive["windows"][-1]["since"] if archive["windows"] else None,
                    "mailbox_modified": False}
        fetched = added = backfilled = windows_this_run = 0
        coverage_inconsistent = False
        while fetched < max_messages and windows_this_run < 32:
            if should_cancel():
                raise MailCancelled("CANCELLED")
            upper = dt.datetime.fromisoformat(archive["upper"]).replace(tzinfo=dt.timezone.utc)
            lower = upper - dt.timedelta(days=14)
            progress(stage="fetching", percent=min(90, 5 + int(85 * fetched / max_messages)), done=fetched, total=max_messages)
            rows, cursor, counts, window_complete, older = source.fetch_archive_window(
                lower, upper, min(50, max_messages - fetched), archive.get("cursor"))
            progress(stage="merging", percent=min(90, 5 + int(85 * fetched / max_messages)), done=fetched, total=max_messages)
            for row in rows:
                if should_cancel():
                    raise MailCancelled("CANCELLED")
                key = message_key(account_fp, row.get("message_id"), row["date"], row.get("from"), row.get("subject"))
                body = row.get("body", "")
                meta = index["messages"].get(key)
                if meta is None:
                    store.put_body(key, body)
                    meta = {"date": iso(row["date"]), "from": _clip(row.get("from"), 200),
                            "subject": _clip(row.get("subject"), 300), "folder": _clip(row.get("folder"), 100),
                            "to": _clip(row.get("to"), 300), "size": int(row.get("size", 0)),
                            "attachments": int(row.get("attachments", 0))}
                    index["messages"][key] = meta
                    added += 1
                elif body and not store.has_body(key):
                    store.put_body(key, body)
                    backfilled += 1
                meta["folders"] = sorted(set(meta.get("folders", [meta.get("folder", "INBOX")]) + [row.get("folder", "INBOX")]))
                if row.get("to") and not meta.get("to"):
                    meta["to"] = _clip(row["to"], 300)
                if "attachment_metadata" in row:
                    meta.update({k: row[k] for k in ("attachments", "attachment_metadata", "attachment_metadata_complete")})
                if "tables" in row:
                    meta["tables"] = row["tables"]
                if "source_ref" in row:
                    ref = row["source_ref"]
                    meta.setdefault("source_refs", {})[ref["folder"]] = ref["uid"]
            fetched += len(rows)
            folder_counts = archive["window_folders"]
            for count in counts:
                entry = folder_counts.setdefault(count["folder"], {"matched": count["matched"], "fetched": 0})
                entry["matched"] = count["matched"]
                entry["fetched"] += count["fetched"]
            archive["cursor"] = cursor
            if window_complete:
                window_ok = all(x["fetched"] == x["matched"] for x in folder_counts.values())
                if window_ok:
                    archive["windows"].append({"since": iso(lower), "until": iso(upper),
                                               "folders": [{"folder": name, **values} for name, values in folder_counts.items()],
                                               "complete": True})
                    archive["upper"] = lower.date().isoformat()
                    archive["complete"] = not older
                else:
                    coverage_inconsistent = True
                archive["window_folders"] = {}
                archive["cursor"] = None
                windows_this_run += 1
            progress(stage="writing_index", percent=min(95, 5 + int(85 * fetched / max_messages)), done=fetched, total=max_messages)
            store.backup(now)
            index["updated_at"] = iso(now)
            index["archive"] = archive
            store.save(index)
            if archive["complete"] or coverage_inconsistent:
                break
        return {"ok": True, "archive_complete": archive["complete"], "fetched": fetched,
                "added": added, "bodies_backfilled": backfilled, "before": before,
                "total": len(index["messages"]), "archive_window_count": len(archive["windows"]),
                "archive_oldest_boundary": archive["windows"][-1]["since"] if archive["windows"] else None,
                "coverage_inconsistent": coverage_inconsistent,
                "mailbox_modified": False}
    finally:
        store.release()


def validate_search_params(query, limit=20, offset=0, since=None, until=None, sender=None, recipient=None, folder=None):
    if not isinstance(query, str) or len(query) > 120 or query.lstrip().startswith("-") or re.search(r"[\x00-\x1f\x7f]", query):
        raise MailError("MAIL_QUERY_INVALID")
    _bounded_int(limit, 1, 20, "MAIL_LIMIT_INVALID")
    _bounded_int(offset, 0, 500, "MAIL_OFFSET_INVALID")
    for value in (sender, recipient, folder):
        if value is not None and (not isinstance(value, str) or not value.strip() or len(value) > 120 or re.search(r"[\x00-\x1f\x7f]", value)):
            raise MailError("MAIL_FILTER_INVALID")
    start, end = _date_bound(since), _date_bound(until, end=True)
    if start is not None and end is not None and start > end:
        raise MailError("MAIL_DATE_RANGE_INVALID")


def _date_bound(value, end=False):
    if value is None:
        return None
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\d(?:T\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d))?", value):
        raise MailError("MAIL_DATE_INVALID")
    try:
        if len(value) == 10:
            result = dt.datetime.fromisoformat(value).replace(tzinfo=dt.timezone.utc)
            return result + dt.timedelta(days=1, microseconds=-1) if end else result
        if not value.endswith("Z") and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
            raise ValueError("invalid offset")
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    except (ValueError, OverflowError):
        raise MailError("MAIL_DATE_INVALID") from None


def _normalized(value):
    return " ".join(unicodedata.normalize("NFC", str(value or "")).casefold().split())


def _matches_text(store, key, meta, query):
    needle = _normalized(query)
    if not needle or needle in _normalized(" ".join(str(meta.get(k, "")) for k in ("subject", "from", "to"))):
        return True
    path = store.body_path(key)
    if not path.is_file():
        return False
    with path.open("rb") as body:
        return needle in _normalized(body.read(MAX_BODY_STORE_BYTES).decode("utf-8", "replace"))


def _folders(meta):
    return meta.get("folders") or [meta.get("folder", "INBOX")]


def _matches_folder(meta, requested):
    return requested is None or _normalized(requested) == "all" or any(
        _normalized(requested) == _normalized(f) or _normalized(requested) == _mail_direction(f) for f in _folders(meta))


def _attachments(meta, limit=2):
    known = "attachment_metadata" in meta
    items = meta.get("attachment_metadata", [])
    return {"attachment_count": meta.get("attachments") if known else None,
            "has_attachments": bool(meta.get("attachments")), "attachments": items[:limit],
            "attachment_metadata_state": "COMPLETE" if known and meta.get("attachment_metadata_complete") and len(items) <= limit else "PARTIAL" if known else "NOT_INDEXED"}


def _index_quality(index, *, since=None, until=None, folder=None):
    coverage = index.get("sync_coverage")
    complete = bool(coverage and coverage.get("complete") and coverage.get("folders"))
    # A completed sync covers a bounded window, never the entire mailbox history.
    covered = bool(complete and since is not None and since >= parse_iso(coverage["since"]) and
                   until is not None and until <= parse_iso(coverage["until"]) and
                   (folder is None or _normalized(folder) == "all" or any(_matches_folder({"folder": f["folder"]}, folder) for f in coverage["folders"])))
    archive = index.get("archive") or {}
    windows = archive.get("windows") or []
    archive_complete = bool(archive.get("complete") and windows and all(w.get("complete") for w in windows))
    if archive_complete:
        archive_since = parse_iso(windows[-1]["since"])
        archive_until = parse_iso(windows[0]["until"])
        folders = {f["folder"] for w in windows for f in w.get("folders", [])}
        archive_covers = (since is None or since >= archive_since) and (until is None or until <= archive_until) and (
            folder is None or _normalized(folder) == "all" or any(_matches_folder({"folder": f}, folder) for f in folders))
        covered = covered or archive_covers
    return {"index_state": "READY" if complete or archive_complete else "PARTIAL" if coverage or windows else "COVERAGE_UNKNOWN",
            "sync_coverage": coverage, "archive_complete": archive_complete,
            "archive_window_count": len(windows), "archive_oldest_boundary": windows[-1]["since"] if windows else None,
            "archive_latest_boundary": windows[0]["until"] if windows else None,
            "search_scope_complete": covered}


def search(data_dir, query, limit=20, offset=0, since=None, until=None, sender=None, recipient=None, folder=None, *, expected_account_fingerprint=None):
    validate_search_params(query, limit, offset, since, until, sender, recipient, folder)
    index = verify_mail_account(data_dir, expected_account_fingerprint) if expected_account_fingerprint is not None else MailStore(data_dir).load()
    if index is None:
        raise MailError("INDEX_NOT_FOUND")
    store = MailStore(data_dir)
    start, end = _date_bound(since), _date_bound(until, end=True)
    hits = []
    missing = truncated = 0
    for key, meta in index["messages"].items():
        date = parse_iso(meta.get("date"))
        if start is not None and (date is None or date < start):
            continue
        if end is not None and (date is None or date > end):
            continue
        if sender is not None and _normalized(sender) not in _normalized(meta.get("from")):
            continue
        if recipient is not None and _normalized(recipient) not in _normalized(meta.get("to")):
            continue
        if not _matches_folder(meta, folder):
            continue
        if not store.has_body(key):
            missing += 1
        elif store.body_path(key).stat().st_size >= MAX_BODY_STORE_BYTES:
            truncated += 1
        if not _matches_text(store, key, meta, query):
            continue
        hits.append((key, meta))
    hits.sort(key=lambda kv: (kv[1].get("date", ""), kv[0]), reverse=True)
    quality = _index_quality(index, since=start, until=end, folder=folder)
    if query.strip() and (missing or truncated):
        quality["search_scope_complete"] = False
    return {"ok": True, "query": query, "count": len(hits), "offset": offset,
            "next_offset": offset + limit if offset + limit < len(hits) and offset + limit <= 500 else None,
            "results": [{"message_id": k, "date": v.get("date"), "from": v.get("from"), "to": v.get("to"),
                         "subject": v.get("subject"), "folder": v.get("folder"), "folders": _folders(v),
                         **_attachments(v)} for k, v in hits[offset:offset + limit]],
            "updated_at": index.get("updated_at"), "synced_at": index.get("updated_at"),
            **quality, "body_search_missing_count": missing, "body_search_truncated_count": truncated,
            "searched_fields": ["subject", "from", "to", "cached_body"],
            "body_search_max_bytes": MAX_BODY_STORE_BYTES,
            "search_status": "MATCHES" if hits else "NO_MATCHES" if quality["search_scope_complete"] else "NO_MATCHES_IN_PARTIAL_INDEX",
            "date_only_timezone": "UTC", "bodies_included": False, "mailbox_modified": False}


def _mail_direction(folder):
    # Folder names are deliberately conservative; unknown/localized folders need explicit configuration.
    name = str(folder or "").strip().lower().replace("\\\\", "/")
    tail = name.rsplit("/", 1)[-1]
    if name in ("inbox", "받은 편지함", "받은편지함", "받은메일함"):
        return "inbox"
    if tail in ("sent", "sent items", "sent mail", "보낸 편지함", "보낸편지함", "보낸메일함", "보낸 메일함"):
        return "sent"
    return "unknown"


def validate_recent_params(days, limit=20, offset=0, folder="all", sender=None, recipient=None, query=None):
    _bounded_int(days, 1, MAX_SYNC_DAYS, "INVALID_DAYS")
    _bounded_int(limit, 1, 20, "INVALID_LIMIT")
    _bounded_int(offset, 0, 1000, "INVALID_OFFSET")
    if folder not in ("all", "inbox", "sent"):
        raise MailError("INVALID_FOLDER")
    for value in (sender, recipient):
        if value is not None and (not isinstance(value, str) or not value.strip() or len(value) > 120 or re.search(r"[\x00-\x1f\x7f]", value)):
            raise MailError("INVALID_FILTER")
    if query is not None:
        validate_search_params(query)


def verify_mail_account(data_dir, expected_account_fingerprint):
    if not isinstance(expected_account_fingerprint, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_account_fingerprint):
        raise MailError("MAIL_ACCOUNT_PIN_REQUIRED")
    index = MailStore(data_dir).load()
    if index is not None and index["account"] != expected_account_fingerprint:
        raise MailError("ACCOUNT_MISMATCH")
    return index


def status(data_dir, coverage_offset=0, coverage_limit=20, *, expected_account_fingerprint):
    _bounded_int(coverage_offset, 0, 10000, "INVALID_OFFSET")
    _bounded_int(coverage_limit, 1, 20, "INVALID_LIMIT")
    index = verify_mail_account(data_dir, expected_account_fingerprint)
    messages = index["messages"] if index is not None else {}
    counts = {"inbox": 0, "sent": 0, "unknown": 0}
    for meta in messages.values():
        for direction in {_mail_direction(f) for f in _folders(meta)}:
            counts[direction] += 1
    archive = (index or {}).get("archive") or {}
    windows = archive.get("windows") or []
    coverage_by_window = []
    for window in windows[coverage_offset:coverage_offset + coverage_limit]:
        start, end = parse_iso(window["since"]), parse_iso(window["until"])
        per_folder = []
        for folder_row in window.get("folders", []):
            name = folder_row["folder"]
            local = [(key, meta) for key, meta in messages.items()
                     if (stamp := parse_iso(meta.get("date"))) is not None and start <= stamp < end
                     and name in _folders(meta)]
            per_folder.append({**folder_row, "indexed_by_message_date": len(local),
                               "body_missing_count": sum(not MailStore(data_dir).has_body(key) for key, _ in local),
                               "attachment_metadata_missing_count": sum("attachment_metadata" not in meta for _, meta in local),
                               "unfetched_count": max(0, folder_row["matched"] - folder_row["fetched"])})
        coverage_by_window.append({"since": window["since"], "until": window["until"],
                                   "complete": window["complete"], "folders": per_folder})
    return {"ok": True, "index_exists": index is not None, "messages": len(messages),
            "updated_at": index.get("updated_at") if index is not None else None,
            "synced_at": index.get("updated_at") if index is not None else None,
            "folder_counts": counts, "recipient_metadata_available": sum(bool(v.get("to")) for v in messages.values()),
            "archive_window_coverage": coverage_by_window,
            "archive_window_total": len(windows), "archive_coverage_offset": coverage_offset,
            "archive_next_offset": coverage_offset + coverage_limit if coverage_offset + coverage_limit < len(windows) else None,
            **(_index_quality(index) if index else {"index_state": "NOT_READY", "sync_coverage": None}),
            "body_missing_count": sum(not MailStore(data_dir).has_body(k) for k in messages),
            "attachment_metadata_missing_count": sum("attachment_metadata" not in v for v in messages.values()),
            "mailbox_modified": False, "bodies_included": False}


def recent(data_dir, days, limit=20, offset=0, folder="all", sender=None, recipient=None, query=None, *,
           expected_account_fingerprint, now=None):
    validate_recent_params(days, limit, offset, folder, sender, recipient, query)
    index = verify_mail_account(data_dir, expected_account_fingerprint)
    if index is None:
        raise MailError("INDEX_NOT_FOUND")
    now = now or utcnow()
    earliest = now - dt.timedelta(days=days)
    matches, unknown_recipient, unknown_folder = [], 0, 0
    for key, meta in index["messages"].items():
        date = parse_iso(meta.get("date"))
        if date is None or not earliest <= date <= now + dt.timedelta(minutes=5):
            continue
        direction = _mail_direction(meta.get("folder"))
        if direction == "unknown":
            unknown_folder += 1
        if not _matches_folder(meta, folder):
            continue
        if sender is not None and _normalized(sender) not in _normalized(meta.get("from")):
            continue
        if query is not None and not _matches_text(MailStore(data_dir), key, meta, query):
            continue
        if not meta.get("to"):
            unknown_recipient += 1
        if recipient is not None and _normalized(recipient) not in _normalized(meta.get("to")):
            continue
        matches.append((date, key, {"message_id": key, "date": meta.get("date"), "from": meta.get("from"),
                        "to": meta.get("to"), "subject": meta.get("subject"), "folder": meta.get("folder"),
                        "direction": folder if folder != "all" else direction, "folders": _folders(meta),
                        **_attachments(meta), "body_cached": MailStore(data_dir).has_body(key)}))
    matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
    page = matches[offset:offset + limit]
    return {"ok": True, "days": days, "count": len(matches), "offset": offset,
            "next_offset": offset + limit if offset + limit < len(matches) and offset + limit <= 1000 else None,
            "results": [item[2] for item in page], "updated_at": index.get("updated_at"),
            "synced_at": index.get("updated_at"),
            **_index_quality(index, since=earliest, until=now, folder=folder),
            "unknown_recipient_count": unknown_recipient, "unknown_folder_count": unknown_folder,
            "pagination_limit": 1000, "bodies_included": False, "mailbox_modified": False,
            "pending_status": "NOT_DETERMINED_METADATA_ONLY"}


def review_pending(data_dir, days, limit=20, offset=0, *, expected_account_fingerprint, now=None):
    validate_recent_params(days, limit, offset)
    index = verify_mail_account(data_dir, expected_account_fingerprint)
    if index is None:
        raise MailError("INDEX_NOT_FOUND")
    sent = []
    for meta in index["messages"].values():
        if _matches_folder(meta, "sent"):
            sent.append((parse_iso(meta.get("date")), str(meta.get("subject", "")).casefold()))
    def subject(value):
        return re.sub(r"^(?:(?:re|fw|fwd)\s*:\s*)+", "", str(value or "").strip(), flags=re.I).casefold()
    # This is only a candidate list: matching subjects do not prove a reply.
    matches = []
    for key, meta in index["messages"].items():
        if not _matches_folder(meta, "inbox"):
            continue
        received = parse_iso(meta.get("date"))
        current = now or utcnow()
        if received is None or not current - dt.timedelta(days=days) <= received <= current + dt.timedelta(minutes=5):
            continue
        matched = bool(sent) and any(d is not None and d >= received and subject(s) == subject(meta.get("subject")) for d, s in sent)
        matches.append((received, key, {"message_id": key, "date": meta.get("date"), "from": meta.get("from"),
                                       "to": meta.get("to"), "subject": meta.get("subject"),
                                       "reply_check": "POSSIBLE_REPLY_FOUND" if matched else "REVIEW_CANDIDATE" if sent else "SENT_NOT_INDEXED"}))
    matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return {"ok": True, "count": len(matches), "offset": offset,
            "next_offset": offset + limit if offset + limit < len(matches) and offset + limit <= 1000 else None,
            "results": [item[2] for item in matches[offset:offset + limit]], "sent_folder_indexed": bool(sent),
            "updated_at": index.get("updated_at"), "bodies_included": False, "mailbox_modified": False,
            "heuristic_only": True, "pending_status": "CANDIDATES_ONLY" if sent else "SENT_NOT_INDEXED"}


def read_message(data_dir, message_id, max_bytes=MAX_BODY_RETURN_BYTES):
    if not isinstance(message_id, str) or not MESSAGE_ID.fullmatch(message_id):
        raise MailError("INVALID_MESSAGE_ID")
    store = MailStore(data_dir)
    index = store.load()
    if index is None:
        raise MailError("INDEX_NOT_FOUND")
    meta = index["messages"].get(message_id)
    if meta is None:
        raise MailError("MESSAGE_NOT_FOUND")
    path = store.body_path(message_id)
    if not path.is_file():
        raise MailError("BODY_NOT_CACHED")
    raw = path.read_bytes()
    if not raw.strip():
        raise MailError("BODY_NOT_CACHED")
    body = raw[:max_bytes].decode("utf-8", "ignore")
    return {"ok": True, "message_id": message_id, "date": meta.get("date"), "from": meta.get("from"), "subject": meta.get("subject"),
            "body": body, "body_state": "AVAILABLE", "to": meta.get("to"), "folders": _folders(meta),
            **_attachments(meta, 50), "tables": meta.get("tables", []),
            "truncated": len(raw) > max_bytes, "messages_returned": 1}


def read_attachment(data_dir, source, message_id, attachment_index, *, expected_account_fingerprint):
    """Fetch one selected attachment by pinned folder/UID without mailbox writes."""
    if not MESSAGE_ID.fullmatch(str(message_id)):
        raise MailError("INVALID_MESSAGE_ID")
    _bounded_int(attachment_index, 0, 49, "INVALID_ATTACHMENT_INDEX")
    index = verify_mail_account(data_dir, expected_account_fingerprint)
    if index is None or message_id not in index["messages"]:
        raise MailError("MESSAGE_NOT_INDEXED")
    if account_fingerprint(source.account) != expected_account_fingerprint:
        raise MailError("ACCOUNT_MISMATCH")
    refs = index["messages"][message_id].get("source_refs") or {}
    if not refs or not callable(getattr(source, "fetch_selected_raw", None)):
        raise MailError("ATTACHMENT_SOURCE_NOT_INDEXED")
    folder, uid = next(iter(refs.items()))
    if not isinstance(folder, str) or not isinstance(uid, str) or not uid.isdigit():
        raise MailError("ATTACHMENT_SOURCE_INVALID")
    raw = source.fetch_selected_raw(folder, uid)
    row = parse_rfc822(raw, folder)
    if isinstance(source, OutlookBridgeSource):
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        row.update(message_id=None, date=parse_iso(source._bridge.parse_date(msg.get("Date"))) or row["date"],
                   **{"from": source._bridge.decode_mime(msg.get("From"))[:300],
                      "subject": source._bridge.decode_mime(msg.get("Subject"))[:400]})
    if message_key(expected_account_fingerprint, row.get("message_id"), row["date"], row.get("from"), row.get("subject")) != message_id:
        raise MailError("ATTACHMENT_MESSAGE_MISMATCH")
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    parts = [part for part in msg.walk() if not part.is_multipart() and
             (part.get_content_disposition() == "attachment" or part.get_filename())]
    if attachment_index >= len(parts):
        raise MailError("ATTACHMENT_NOT_FOUND")
    part = parts[attachment_index]
    payload = part.get_payload(decode=True) or b""
    if len(payload) > MAX_ATTACHMENT_RETURN_BYTES:
        raise MailError("ATTACHMENT_TOO_LARGE")
    return {"ok": True, "message_id": message_id, "attachment_index": attachment_index,
            "name": _clip(part.get_filename() or "(unnamed)", 200),
            "content_type": _clip(part.get_content_type(), 100), "size": len(payload),
            "content_base64": base64.b64encode(payload).decode("ascii"),
            "mailbox_modified": False}


def doctor(data_dir):
    store = MailStore(data_dir)
    index = store.load()
    return {"ok": True, "index_present": index is not None, "messages": len(index["messages"]) if index else 0,
            "backups": len(list(store.backups.glob("index-*.json"))) if store.backups.exists() else 0}


def main(argv=None):
    p = argparse.ArgumentParser(description="RIAN Commander V2 local mail index (read-only mailbox)")
    p.add_argument("--data", required=True)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync")
    s.add_argument("--source-config", required=True)
    s.add_argument("--days", type=int, required=True)
    s.add_argument("--max-messages", type=int, required=True)
    s.add_argument("--legacy-index")
    q = sub.add_parser("search")
    q.add_argument("query")
    q.add_argument("--limit", type=int, default=20)
    r = sub.add_parser("read")
    r.add_argument("message_id")
    sub.add_parser("doctor")
    a = p.parse_args(argv)
    try:
        if a.cmd == "sync":
            src = source_from_config(json.loads(Path(a.source_config).read_text("utf-8")))
            out = sync(a.data, src, a.days, a.max_messages, legacy_index=a.legacy_index)
        elif a.cmd == "search":
            out = search(a.data, a.query, a.limit)
        elif a.cmd == "read":
            out = read_message(a.data, a.message_id)
        else:
            out = doctor(a.data)
        print(json.dumps(out, ensure_ascii=False))
        return 0
    except MailError as err:
        print(json.dumps({"ok": False, "error": str(err)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
