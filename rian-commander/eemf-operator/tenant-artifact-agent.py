#!/usr/bin/env python3
"""
RIAN Commander tenant artifact agent (prototype, no auto-install / no auto-execute).
A source agent uploads an approved manifest. A destination agent downloads only
to an explicitly configured inbox and verifies SHA-256 before acknowledgment.

No direct PC-to-PC ports, firewall edits, Tailscale configuration, shell, or
AI-Hub/D23 access. A signed owner consent is required *before* the server creates
the transfer. The agent never receives the owner signing key.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import socket
import stat
import sys
import time
from contextlib import contextmanager
import urllib.error
import urllib.parse
import urllib.request
from uuid import UUID

CHUNK_BYTES = 65536
MAX_BYTES = 8 * 1024 * 1024
LARGE_MAX_BYTES = 64 * 1024 * 1024


def validate_limit(value):
    if type(value) is not int or value not in (MAX_BYTES, LARGE_MAX_BYTES):
        raise TransferError("INVALID_ARTIFACT_LIMIT")
    return value
SHA = re.compile(r"^[a-f0-9]{64}$")
NAME = re.compile(r"^[^/\\\x00-\x1f\x7f<>:\"|?*]{1,120}$")


class TransferError(RuntimeError):
    pass


RELAY_ERROR = re.compile(r"^[A-Z][A-Z0-9_]{1,80}(:[0-9a-f-]{36})?$")


def answered_by_relay(err):
    """True only when an HTTP error comes from the RIAN relay itself.

    While the relay is redeploying or removed, the hosting edge answers instead
    (Railway: 404 'Application not found' with x-railway-fallback; proxies: 502/503
    HTML). Such answers mean "relay unavailable" and must be retried, never read
    as an authoritative "lease lost" or "job not found".
    """
    if err.code == 413:
        return True  # the relay sends 413 with an empty body; too large is too large either way
    try:
        if str(err.headers.get("x-railway-fallback", "")).lower() == "true":
            return False
        body = json.loads(err.read(4096).decode("utf-8"))
    except Exception:  # noqa: BLE001 - any unreadable body is not a relay answer
        return False
    return (isinstance(body, dict) and isinstance(body.get("error"), str) and bool(RELAY_ERROR.fullmatch(body["error"]))
            and "status" not in body and "message" not in body)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise TransferError("REDIRECT_BLOCKED")


def sha256(payload):
    return hashlib.sha256(payload).hexdigest()


def valid_id(raw):
    try:
        value = str(UUID(raw))
    except (TypeError, ValueError, AttributeError):
        raise TransferError("INVALID_TRANSFER_ID") from None
    if value != raw.lower():
        raise TransferError("INVALID_TRANSFER_ID")
    return value


def safe_name(raw):
    if not isinstance(raw, str) or not NAME.fullmatch(raw) or raw in (".", ".."):
        raise TransferError("INVALID_FILENAME")
    # Windows rejects reserved basenames and names ending in a dot or space.
    base = raw.split(".", 1)[0].upper()
    if base in {"CON", "PRN", "AUX", "NUL"} or re.fullmatch(r"(COM|LPT)[1-9]", base) or raw.endswith((".", " ")):
        raise TransferError("INVALID_FILENAME")
    if raw.casefold() in {".ssh", ".aws", ".azure", ".kube", ".docker", ".git", "appdata", "credentials", "secrets",
                          "rian-secure-backups", "ntuser.dat", "id_rsa", "id_ed25519"} or re.search(r"(^\.env(?:\.|$)|\.(pem|pfx|p12|key|kdbx|ost|pst|eml|msg)$)", raw, re.I):
        raise TransferError("SENSITIVE_PATH_DENIED")
    return raw


def authorized_path(root, relative, *, must_exist):
    if not root or not Path(root).is_absolute():
        raise TransferError("APPROVED_ROOT_REQUIRED")
    raw_root = Path(root)
    if raw_root.is_symlink() or (hasattr(raw_root, "is_junction") and raw_root.is_junction()):
        raise TransferError("SYMLINK_NOT_ALLOWED")
    try:
        root = raw_root.resolve(strict=True)
    except OSError:
        raise TransferError("APPROVED_ROOT_NOT_DIRECTORY") from None
    if not root.is_dir():
        raise TransferError("APPROVED_ROOT_NOT_DIRECTORY")
    if not isinstance(relative, str) or not relative or "\x00" in relative:
        raise TransferError("INVALID_RELATIVE_PATH")
    user_path = Path(relative)
    if user_path.is_absolute() or any(part in ("..", "", ".") for part in user_path.parts):
        raise TransferError("PATH_OUTSIDE_APPROVED_ROOT")
    for part in user_path.parts:
        safe_name(part)
    candidate = root / user_path
    # Disallow symlink components even when they point back inside the root.
    walk = root
    for part in user_path.parts:
        walk = walk / part
        if walk.is_symlink() or (hasattr(walk, "is_junction") and walk.is_junction()):
            raise TransferError("SYMLINK_NOT_ALLOWED")
    try:
        result = candidate.resolve(strict=must_exist)
        result.relative_to(root)
    except (ValueError, OSError):
        raise TransferError("PATH_OUTSIDE_APPROVED_ROOT") from None
    return result


def read_source_file(source_root, relative_name, max_bytes=MAX_BYTES):
    """Bind each read to the checked file identity, then recheck the path."""
    max_bytes = validate_limit(max_bytes)
    path = authorized_path(source_root, relative_name, must_exist=True)
    try:
        before = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or not (1 <= before.st_size <= max_bytes):
            raise TransferError("SOURCE_FILE_INVALID")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as reader:
            opened = os.fstat(reader.fileno())
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise TransferError("SOURCE_FILE_INVALID")
            checked = authorized_path(source_root, relative_name, must_exist=True)
            after_path = checked.stat(follow_symlinks=False)
            if (after_path.st_dev, after_path.st_ino) != (opened.st_dev, opened.st_ino):
                raise TransferError("SOURCE_FILE_INVALID")
            content = reader.read(max_bytes + 1)
            after_read = os.fstat(reader.fileno())
            if (after_read.st_dev, after_read.st_ino, after_read.st_size, after_read.st_mtime_ns) != (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns):
                raise TransferError("SOURCE_FILE_INVALID")
        if len(content) != before.st_size:
            raise TransferError("SOURCE_FILE_INVALID")
        return path, content
    except (OSError, ValueError):
        raise TransferError("SOURCE_FILE_INVALID") from None


class Client:
    def __init__(self, endpoint, bearer, *, allow_test_loopback=False, timeout=20):
        url = urllib.parse.urlsplit(endpoint)
        local_test = (allow_test_loopback and url.scheme == "http" and url.hostname in ("127.0.0.1", "localhost"))
        if (url.scheme != "https" and not local_test) or not url.hostname or url.username or url.password or url.query or url.fragment or url.path not in ("", "/"):
            raise TransferError("HTTPS_RELAY_REQUIRED")
        if not isinstance(bearer, str) or not re.fullmatch(r"[A-Za-z0-9_-]{40,256}", bearer):
            raise TransferError("DEVICE_BEARER_REQUIRED")
        self.url = endpoint.rstrip("/")
        self.bearer = bearer
        self.timeout = timeout
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        # No test override outside a clearly bound loopback endpoint.
        if local_test and not allow_test_loopback:
            raise TransferError("HTTPS_RELAY_REQUIRED")

    def request(self, method, path, payload=None):
        if not path.startswith("/v2/") or "//" in path or "?" in path or "#" in path:
            raise TransferError("INVALID_API_PATH")
        data = None if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            self.url + path,
            data=data,
            method=method,
            headers={"Authorization": "Bearer " + self.bearer, "Content-Type": "application/json", "Cache-Control": "no-store"},
        )
        try:
            with self.opener.open(req, timeout=self.timeout) as response:
                body = response.read(112000)
                obj = json.loads(body.decode("utf-8"))
                if not isinstance(obj, dict):
                    raise TransferError("INVALID_BROKER_RESPONSE")
                return obj
        except urllib.error.HTTPError as err:
            # Do not include response bodies: they may include confidential detail.
            prefix = "BROKER_HTTP_" if answered_by_relay(err) else "BROKER_EDGE_HTTP_"
            raise TransferError(prefix + str(err.code)) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise TransferError("BROKER_UNREACHABLE") from None
        except (UnicodeError, ValueError, json.JSONDecodeError):
            raise TransferError("INVALID_BROKER_RESPONSE") from None


def fetch_manifest(client, transfer_id, max_bytes=MAX_BYTES):
    max_bytes = validate_limit(max_bytes)
    t = client.request("GET", "/v2/transfers/" + valid_id(transfer_id))
    required = ("transferId", "state", "name", "sizeBytes", "sha256", "chunkBytes", "totalChunks")
    if not all(field in t for field in required):
        raise TransferError("INVALID_MANIFEST")
    if t["transferId"] != transfer_id or not SHA.fullmatch(str(t["sha256"])):
        raise TransferError("INVALID_MANIFEST")
    if not isinstance(t["sizeBytes"], int) or not (1 <= t["sizeBytes"] <= max_bytes) or t["chunkBytes"] != CHUNK_BYTES:
        raise TransferError("UNSUPPORTED_MANIFEST")
    if t["totalChunks"] != (t["sizeBytes"] + CHUNK_BYTES - 1) // CHUNK_BYTES:
        raise TransferError("INVALID_MANIFEST")
    safe_name(t["name"])
    return t


def upload(client, source_root, relative_name, transfer_id, max_bytes=MAX_BYTES):
    # Capture a bounded immutable in-memory snapshot before sending any bytes.
    path, content = read_source_file(source_root, relative_name, max_bytes)
    manifest = fetch_manifest(client, transfer_id, max_bytes)
    if manifest["state"] not in ("UPLOADING", "READY"):
        raise TransferError("TRANSFER_NOT_UPLOADABLE")
    if manifest["name"] != path.name:
        raise TransferError("MANIFEST_FILENAME_MISMATCH")
    if len(content) != manifest["sizeBytes"] or sha256(content) != manifest["sha256"]:
        raise TransferError("SOURCE_HASH_MISMATCH")
    if manifest["state"] == "READY":
        return {"state": "READY", "transferId": transfer_id}
    for i in range(manifest["totalChunks"]):
        block = content[i * CHUNK_BYTES:(i + 1) * CHUNK_BYTES]
        outcome = client.request("PUT", f"/v2/transfers/{transfer_id}/chunks/{i}", {
            "base64": base64.b64encode(block).decode("ascii"),
            "chunkSha256": sha256(block),
        })
        if outcome.get("state") not in ("STORED", "ALREADY_PRESENT"):
            raise TransferError("UPLOAD_CHUNK_REJECTED")
    ready = client.request("POST", f"/v2/transfers/{transfer_id}/finalize")
    if ready.get("state") != "READY":
        raise TransferError("BROKER_FINALIZE_FAILED")
    return {"state": "READY", "transferId": transfer_id}


def inspect_source(source_root, relative_name, max_bytes=MAX_BYTES):
    path, content = read_source_file(source_root, relative_name, max_bytes)
    safe_name(path.name)
    return {"size_bytes": len(content), "sha256": sha256(content), "name": path.name}


@contextmanager
def single_agent_lock(state_dir, role):
    """One worker per device role; state lives outside the read-only source root."""
    if not state_dir or not Path(state_dir).is_absolute() or role not in ("source", "destination"):
        raise TransferError("AGENT_STATE_DIR_REQUIRED")
    state = Path(state_dir).resolve(strict=True)
    if not state.is_dir():
        raise TransferError("AGENT_STATE_DIR_REQUIRED")
    lock_path = state / (".rian-transfer-" + role + ".lock")
    with open(lock_path, "a+b") as lock:
        lock.write(b"0")
        lock.flush()
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise TransferError("AGENT_ALREADY_RUNNING") from None
        try:
            yield
        finally:
            lock.seek(0)
            if os.name == "nt":
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def run_once(client, role, root, max_bytes=MAX_BYTES):
    if role not in ("source", "destination"):
        raise TransferError("AGENT_DEVICE_ROLE_MISMATCH")
    task = client.request("GET", "/v2/transfer-requests/next/" + role)
    if task.get("kind") == "idle":
        return {"state": "IDLE"}
    kind = task.get("kind")
    if kind not in (("inspect", "upload") if role == "source" else ("download",)):
        raise TransferError("UNEXPECTED_AGENT_TASK")
    request_id = valid_id(task.get("request_id"))
    try:
        if kind == "inspect":
            manifest = inspect_source(root, task.get("source_path"), max_bytes)
            return client.request("POST", f"/v2/transfer-requests/{request_id}/manifest", manifest)
        if kind == "upload":
            return upload(client, root, task.get("source_path"), valid_id(task.get("transfer_id")), max_bytes)
        return download(client, root, valid_id(task.get("transfer_id")), max_bytes)
    except OSError:
        err = TransferError("SOURCE_FILE_INVALID" if role == "source" else "APPROVED_INBOX_INVALID")
        client.request("POST", f"/v2/transfer-requests/{request_id}/fail", {"code": str(err)})
        raise err from None
    except TransferError as err:
        failure = str(err)
        allowed = {"SOURCE_FILE_INVALID", "SOURCE_HASH_MISMATCH", "PATH_OUTSIDE_APPROVED_ROOT",
                   "SYMLINK_NOT_ALLOWED", "SENSITIVE_PATH_DENIED", "DESTINATION_EXISTS_DIFFERENT_CONTENT",
                   "APPROVED_ROOT_NOT_DIRECTORY", "APPROVED_INBOX_INVALID",
                   "ATOMIC_COMMIT_UNAVAILABLE", "FULL_FILE_HASH_MISMATCH"}
        if failure in allowed:
            client.request("POST", f"/v2/transfer-requests/{request_id}/fail", {"code": failure})
        raise


def load_agent_config(filename):
    if not filename or not Path(filename).is_absolute():
        raise TransferError("AGENT_CONFIG_REQUIRED")
    try:
        config_path = Path(filename).resolve(strict=True)
    except OSError:
        raise TransferError("AGENT_CONFIG_INVALID") from None
    try:
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        raise TransferError("AGENT_CONFIG_INVALID") from None
    required = {"device_id", "role", "relay_url", "root", "state_dir", "token_file", "poll_seconds"}
    if not isinstance(cfg, dict) or not required <= set(cfg) or set(cfg) - required - {"max_file_bytes"}:
        raise TransferError("AGENT_CONFIG_INVALID")
    cfg["max_file_bytes"] = validate_limit(cfg.get("max_file_bytes", MAX_BYTES))
    # Role and root are explicitly provisioned by the owner on each host.
    # The broker independently enforces the device token and directed pair.
    local_device = os.environ.get("COMPUTERNAME", "") if os.name == "nt" else socket.gethostname()
    if (cfg["role"] not in ("source", "destination") or
            not isinstance(cfg["device_id"], str) or
            not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", cfg["device_id"]) or
            not local_device or local_device.casefold() != cfg["device_id"].casefold()):
        raise TransferError("AGENT_DEVICE_ROLE_MISMATCH")
    if type(cfg["poll_seconds"]) is not int or not 3 <= cfg["poll_seconds"] <= 60 or not isinstance(cfg["relay_url"], str):
        raise TransferError("AGENT_CONFIG_INVALID")
    for key in ("root", "state_dir", "token_file"):
        if not isinstance(cfg[key], str) or not Path(cfg[key]).is_absolute():
            raise TransferError("AGENT_CONFIG_INVALID")
    try:
        token_path = Path(cfg["token_file"]).resolve(strict=True)
    except OSError:
        raise TransferError("AGENT_TOKEN_FILE_INVALID") from None
    if token_path.parent != config_path.parent or not token_path.is_file():
        raise TransferError("AGENT_TOKEN_FILE_INVALID")
    try:
        token = token_path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        raise TransferError("AGENT_TOKEN_FILE_INVALID") from None
    return cfg, token


def hash_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as reader:
        for block in iter(lambda: reader.read(CHUNK_BYTES), b''):
            digest.update(block)
    return digest.hexdigest()


def download(client, approved_inbox_root, transfer_id, max_bytes=MAX_BYTES):
    if not approved_inbox_root or not Path(approved_inbox_root).is_absolute():
        raise TransferError("APPROVED_INBOX_INVALID")
    try:
        root = Path(approved_inbox_root).resolve(strict=True)
    except OSError:
        raise TransferError("APPROVED_INBOX_INVALID") from None
    if not root.is_dir():
        raise TransferError("APPROVED_INBOX_INVALID")
    manifest = fetch_manifest(client, transfer_id, max_bytes)
    if manifest["state"] != "READY":
        raise TransferError("TRANSFER_NOT_READY")
    final = authorized_path(root, manifest["name"], must_exist=False)
    if final.exists() or final.is_symlink():
        if final.is_file() and not final.is_symlink() and final.stat().st_size == manifest["sizeBytes"] and hash_file(final) == manifest["sha256"]:
            acknowledged = client.request("POST", f"/v2/transfers/{transfer_id}/ack", {"receivedSha256": manifest["sha256"]})
            return {"state": acknowledged.get("state"), "alreadyPresent": True}
        raise TransferError("DESTINATION_EXISTS_DIFFERENT_CONTENT")
    partial = authorized_path(root, ".rian-" + valid_id(transfer_id) + ".part", must_exist=False)
    if partial.exists() and not partial.is_file():
        raise TransferError("INVALID_PARTIAL_FILE")
    # Only the approved inbox root is writable. No unrestricted destination path.
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(partial, flags, 0o600)
    try:
        with os.fdopen(fd, "r+b") as file:
            for i in range(manifest["totalChunks"]):
                resp = client.request("GET", f"/v2/transfers/{transfer_id}/chunks/{i}")
                if resp.get("index") != i or not SHA.fullmatch(str(resp.get("sha256", ""))):
                    raise TransferError("INVALID_CHUNK")
                try:
                    block = base64.b64decode(resp["base64"], validate=True)
                except (KeyError, TypeError, ValueError, base64.binascii.Error):
                    raise TransferError("INVALID_CHUNK") from None
                expected = min(CHUNK_BYTES, manifest["sizeBytes"] - i * CHUNK_BYTES)
                if len(block) != expected or sha256(block) != resp["sha256"]:
                    raise TransferError("CHUNK_HASH_OR_LENGTH_MISMATCH")
                file.seek(i * CHUNK_BYTES)
                existing = file.read(expected)
                if existing != block:
                    file.seek(i * CHUNK_BYTES)
                    file.write(block)
            file.truncate(manifest["sizeBytes"])
            file.flush()
            os.fsync(file.fileno())
        if hash_file(partial) != manifest["sha256"]:
            raise TransferError("FULL_FILE_HASH_MISMATCH")
        # Hard link commits the verified data without overwriting an existing name.
        # Source and destination are both in one approved inbox filesystem.
        try:
            os.link(partial, final)
        except FileExistsError:
            raise TransferError("DESTINATION_CREATED_CONCURRENTLY") from None
        except OSError:
            raise TransferError("ATOMIC_COMMIT_UNAVAILABLE") from None
        partial.unlink()
    except Exception:
        # Leave partial file for safe resume after network loss.
        raise
    acknowledged = client.request("POST", f"/v2/transfers/{transfer_id}/ack", {"receivedSha256": manifest["sha256"]})
    if acknowledged.get("state") != "DELIVERED":
        raise TransferError("DESTINATION_ACK_FAILED")
    return {"state": "DELIVERED", "transferId": transfer_id}


def main(argv=None):
    parser = argparse.ArgumentParser(description="RIAN Commander exact-grant artifact transfer")
    parser.add_argument("action", choices=["upload", "download", "serve", "once"])
    parser.add_argument("--transfer-id")
    parser.add_argument("--file", help="Relative file under approved source root; upload only")
    parser.add_argument("--role", choices=["source", "destination"], help="Required for serve/once")
    parser.add_argument("--poll-seconds", type=int, default=10)
    parser.add_argument("--config", help="Absolute, ACL-protected device profile for serve/once")
    opts = parser.parse_args(argv)
    try:
        cfg = None
        if opts.config:
            if opts.action not in ("serve", "once"):
                raise TransferError("INVALID_AGENT_OPTIONS")
            cfg, token = load_agent_config(opts.config)
            if opts.role and opts.role != cfg["role"]:
                raise TransferError("AGENT_DEVICE_ROLE_MISMATCH")
            role = cfg["role"]
            client = Client(cfg["relay_url"], token)
        else:
            role = opts.role
            client = Client(os.environ.get("RIAN_ARTIFACT_RELAY_URL", ""), os.environ.get("RIAN_ARTIFACT_DEVICE_TOKEN", ""))
        if opts.action in ("serve", "once"):
            poll_seconds = cfg["poll_seconds"] if cfg else opts.poll_seconds
            if not role or opts.file or opts.transfer_id or not 3 <= poll_seconds <= 60:
                raise TransferError("INVALID_AGENT_OPTIONS")
            root = cfg["root"] if cfg else os.environ.get("RIAN_ARTIFACT_SOURCE_ROOT" if role == "source" else "RIAN_ARTIFACT_INBOX_ROOT", "")
            state_dir = cfg["state_dir"] if cfg else os.environ.get("RIAN_ARTIFACT_STATE_DIR", "")
            max_bytes = cfg["max_file_bytes"] if cfg else MAX_BYTES
            with single_agent_lock(state_dir, role):
                if opts.action == "once":
                    result = run_once(client, role, root, max_bytes)
                else:
                    while True:
                        try:
                            run_once(client, role, root, max_bytes)
                        except TransferError as err:
                            print(json.dumps({"error": str(err)}), file=sys.stderr)
                        time.sleep(poll_seconds)
        elif opts.action == "upload":
            if not opts.transfer_id:
                raise TransferError("TRANSFER_ID_REQUIRED")
            if not opts.file:
                raise TransferError("SOURCE_FILE_REQUIRED")
            result = upload(client, os.environ.get("RIAN_ARTIFACT_SOURCE_ROOT", ""), opts.file, opts.transfer_id)
        else:
            if not opts.transfer_id:
                raise TransferError("TRANSFER_ID_REQUIRED")
            if opts.file:
                raise TransferError("DOWNLOAD_FILENAME_COMES_FROM_APPROVED_MANIFEST")
            result = download(client, os.environ.get("RIAN_ARTIFACT_INBOX_ROOT", ""), opts.transfer_id)
        print(json.dumps(result))
    except TransferError as err:
        print(json.dumps({"error": str(err)}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
