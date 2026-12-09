#!/usr/bin/env python3
"""RIAN Commander V2 direct data plane (opt-in; no listener is started here).

The existing Railway transfer service remains the control plane. It must issue
short-lived grants only after checking an approved device/root policy. This
module never sends file bytes to Railway. A caller supplies a mutually
authenticated TLS socket bound to an approved tailnet address.
"""

import base64
from contextlib import nullcontext
import hashlib
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import http.client
import ipaddress
import json
import os
import re
from pathlib import Path, PurePosixPath
import shutil
import ssl
import stat
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
import urllib.error
import urllib.request
from uuid import UUID, uuid4

CHUNK = 4 * 1024 * 1024
LOCAL_VERIFY_WINDOW = 16 * 1024 * 1024
MAX_FILE = 512 * 1024**3
TAILNET = ipaddress.ip_network("100.64.0.0/10")


class DirectError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise DirectError("CONTROL_REDIRECT_DENIED")


class ControlClient:
    """Existing Railway V2 control API; JSON metadata only, never file bytes."""

    def __init__(self, origin, bearer, *, allow_test_loopback=False):
        url = urlsplit(origin)
        local = allow_test_loopback and url.scheme == "http" and url.hostname in ("127.0.0.1", "localhost")
        if (url.scheme != "https" and not local) or not url.hostname or url.path not in ("", "/") or url.query or url.fragment or url.username:
            raise DirectError("HTTPS_CONTROL_REQUIRED")
        if not isinstance(bearer, str) or not 40 <= len(bearer) <= 256 or not all(c.isalnum() or c in "_-" for c in bearer):
            raise DirectError("DEVICE_BEARER_REQUIRED")
        self.origin, self.bearer = origin.rstrip("/"), bearer
        self.opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))

    def request(self, method, path, data=None):
        if not path.startswith("/v2/direct-requests/") or "?" in path or "#" in path or "//" in path:
            raise DirectError("INVALID_CONTROL_PATH")
        payload = None if data is None else json.dumps(data, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(self.origin + path, data=payload, method=method,
                                     headers={"Authorization": "Bearer " + self.bearer,
                                              "Content-Type": "application/json", "Cache-Control": "no-store"})
        try:
            with self.opener.open(req, timeout=20) as response:
                obj = json.loads(response.read(4096))
                if not isinstance(obj, dict):
                    raise DirectError("INVALID_CONTROL_RESPONSE")
                return obj
        except urllib.error.HTTPError:
            raise DirectError("CONTROL_DENIED") from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            raise DirectError("CONTROL_UNAVAILABLE") from None

    def active(self, transfer_id, grant_sha256):
        result = self.request("GET", "/v2/direct-requests/" + str(UUID(transfer_id)) + "/active")
        return result.get("active") is True and result.get("grant_sha256") == grant_sha256

    def delivered(self, transfer_id, digest):
        result = self.request("POST", "/v2/direct-requests/" + str(UUID(transfer_id)) + "/ack", {"sha256": digest})
        return result.get("state") == "DELIVERED"


def run_source_once(control, source_roots, tls_context, *, public_key, source_device, tailscale_binary=None, peers=None, bytes_per_second=0, releases=None, peer_active=None, source_verified=None, cancel_event=None):
    """Process one exact V2 direct task under separately configured local roots."""
    task = control.request("GET", "/v2/direct-requests/next")
    if task.get("kind") == "idle":
        return {"state": "IDLE"}
    try:
        return _source_task(control,task,source_roots,tls_context,tailscale_binary,peers,bytes_per_second,releases,peer_active,source_verified,cancel_event,public_key,source_device)
    except (OSError,http.client.HTTPException,DirectError) as exc:
        code = str(exc) if isinstance(exc,DirectError) else "NETWORK_UNAVAILABLE"
        if code == "RECONNECT_LIMIT_REACHED":
            code = "NETWORK_UNAVAILABLE"
        reportable = {"DIRECT_CONNECTIVITY_UNVERIFIED","INSUFFICIENT_SPACE","EXTERNAL_MOUNT_ATTESTATION_FAILED",
                      "DESTINATION_MOUNT_LOST","TRANSFER_IO_ERROR","RELEASE_NOT_APPROVED","RELEASE_HASH_MISMATCH",
                      "SOURCE_HASH_MISMATCH","SOURCE_CHANGED","SOURCE_FILE_INVALID","SOURCE_ROOT_NOT_APPROVED",
                      "PEER_NOT_ENROLLED","PEER_CERTIFICATE_MISMATCH","PEER_CERTIFICATE_REVOKED","DESTINATION_EXISTS",
                      "SYMLINK_NOT_ALLOWED","RELEASE_SIZE_LIMIT","SENSITIVE_PATH_DENIED","NETWORK_UNAVAILABLE"}
        if code in reportable:
            control.request("POST","/v2/direct-requests/"+str(UUID(task["request_id"]))+"/pause",{"code":code})
        raise


def _source_task(control,task,source_roots,tls_context,tailscale_binary,peers,bytes_per_second,releases,peer_active,source_verified,cancel_event,public_key,source_device):
    root_id = task.get("source_root_id")
    if not isinstance(source_roots, dict) or root_id not in source_roots:
        raise DirectError("SOURCE_ROOT_NOT_APPROVED")
    def verify_source():
        role, volume = task.get("source_role"), task.get("source_volume_id")
        if source_verified is not None:
            if not source_verified(root_id, role, volume):
                raise DirectError("EXTERNAL_MOUNT_ATTESTATION_FAILED")
        elif role is not None or volume is not None:
            raise DirectError("EXTERNAL_MOUNT_ATTESTATION_FAILED")
    def local_release(tag):
        record = (releases or {}).get(root_id, {}).get(tag["project"], {}).get(tag["version"])
        if isinstance(record,dict) and "models" in record:
            return record["models"].get(task.get("model_id"))
        return record
    verify_source()
    relative = task.get("source_path")
    request_id = str(UUID(task["request_id"]))
    if task.get("kind") == "direct_inspect_project":
        release = local_release(task)
        if not isinstance(release, dict) or release.get("directory") != relative:
            raise DirectError("RELEASE_NOT_APPROVED")
        entries = inspect_release(source_roots[root_id], relative, release["files"], release.get("directories", []))
        verify_source()
        if len(json.dumps({"entries": entries}, separators=(",", ":"))) > 192*1024:
            raise DirectError("RELEASE_SIZE_LIMIT")
        return control.request("POST", "/v2/direct-requests/" + request_id + "/project-manifest", {"entries": entries})
    path = scoped_path(source_roots[root_id], relative)

    if task.get("kind") == "direct_inspect":
        size = path.stat(follow_symlinks=False).st_size
        if not path.is_file() or not 1 <= size <= MAX_FILE:
            raise DirectError("SOURCE_FILE_INVALID")
        return control.request("POST", "/v2/direct-requests/" + request_id + "/manifest",
                               {"size_bytes": size, "sha256": file_sha(path)})
    if task.get("kind") != "direct_send":
        raise DirectError("UNEXPECTED_DIRECT_TASK")
    claims = signed_claims(public_key, task["grant"])
    if (claims.get("id"), claims.get("source_device"), claims.get("source_root_id"), claims.get("relative_path"), claims.get("target_endpoint")) != (
            request_id, source_device, root_id, relative, task["target_endpoint"]):
        raise DirectError("SOURCE_SCOPE_MISMATCH")
    if "release" in task:
        tag = task["release"]
        release = local_release(tag)
        if not isinstance(release, dict):
            raise DirectError("RELEASE_NOT_APPROVED")
        approved = safe_relative(release["directory"])
        rel = safe_relative(relative)
        if rel != approved and approved not in rel.parents:
            raise DirectError("RELEASE_PATH_MISMATCH")
        if claims.get("entry_type") == "file":
            if release.get("files", {}).get(relative) != claims["sha256"]:
                raise DirectError("RELEASE_HASH_MISMATCH")
        elif rel != approved and relative not in release.get("directories", []) and not any(
                rel in safe_relative(p).parents for p in [*release.get("files", {}), *release.get("directories", [])]):
            raise DirectError("RELEASE_PATH_MISMATCH")
    peer = None
    if peers is not None:
        peer = peers.get(task["target_endpoint"])
        if not isinstance(peer,str) or len(peer)!=64:
            raise DirectError("PEER_NOT_ENROLLED")
    def renew(claims):
        return control.request("POST", "/v2/direct-requests/"+request_id+"/renew",
                               {"sha256":claims["sha256"]})["grant"]
    last_report = 0.0

    def progress(index, count, _seconds):
        nonlocal last_report
        now = time.monotonic()
        total = min((index + 1) * CHUNK, path.stat().st_size)
        if total < task.get("progress_bytes", 0):
            return
        if total == path.stat().st_size or total % (64 * 1024**2) == 0 or now - last_report >= 5:
            control.request("POST", "/v2/direct-requests/" + request_id + "/progress", {"bytes": total})
            last_report = now

    return send_file(public_key=public_key, address=task["target_endpoint"], tls_context=tls_context, grant=task["grant"],
                     source_root=source_roots[root_id], relative_path=relative, progress=progress,
                     tailscale_binary=tailscale_binary, peer_certificate=peer, renew=renew, bytes_per_second=bytes_per_second, peer_active=peer_active, cancel_event=cancel_event, source_verified=verify_source,
                     delivery_receipt=lambda: control.request("GET", "/v2/direct-requests/" + request_id + "/receipt"))


def tailnet_preflight(address, *, tailscale_binary=None):
    """Require an observed direct tailnet path; never silently use DERP/Funnel."""
    url = urlsplit(address)
    if url.hostname in ("127.0.0.1", "localhost"):
        return "LOOPBACK_TEST"
    if not tailscale_binary or not Path(tailscale_binary).is_absolute() or not Path(tailscale_binary).is_file():
        raise DirectError("TAILSCALE_BINARY_REQUIRED")
    try:
        ip = ipaddress.ip_address(url.hostname)
        if ip not in TAILNET:
            raise DirectError("TAILNET_PEER_REQUIRED")
        result = subprocess.run([tailscale_binary, "ping", "--c", "3", str(ip)],
                                capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        raise DirectError("DIRECT_CONNECTIVITY_UNVERIFIED") from None
    lines = [line for line in result.stdout.splitlines() if "pong from " in line]
    # A successful ping alone can also mean DERP or a peer relay. Require the
    # observed UDP endpoint, not merely the absence of the word DERP.
    endpoint = re.search(r" via (\d{1,3}(?:\.\d{1,3}){3}:\d+|\[[0-9a-fA-F:]+\]:\d+)(?: |$)", lines[-1]) if lines else None
    if result.returncode != 0 or not endpoint or "direct connection not established" in result.stdout:
        raise DirectError("DIRECT_CONNECTIVITY_UNVERIFIED")
    endpoint = re.search(r"\bvia (?:\[([0-9a-fA-F:]+)\]|([0-9.]+)):(\d+)(?:\s|$)",lines[-1])
    if not endpoint or not 0 < int(endpoint.group(3)) < 65536:
        raise DirectError("DIRECT_CONNECTIVITY_UNVERIFIED")
    try:
        ipaddress.ip_address(endpoint.group(1) or endpoint.group(2))
    except ValueError:
        raise DirectError("DIRECT_CONNECTIVITY_UNVERIFIED") from None
    return "DIRECT"


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(raw):
    return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))


def safe_relative(value):
    if not isinstance(value, str) or not value or len(value) > 1024 or "\\" in value:
        raise DirectError("INVALID_RELATIVE_PATH")
    path = PurePosixPath(value)
    if path.is_absolute() or any(p in ("", ".", "..") for p in value.split("/")):
        raise DirectError("INVALID_RELATIVE_PATH")
    for part in path.parts:
        if part.endswith((" ", ".")) or any(ord(c) < 32 or c in '<>:"|?*' for c in part):
            raise DirectError("INVALID_RELATIVE_PATH")
        base = part.split(".", 1)[0].upper()
        if base in {"CON", "PRN", "AUX", "NUL"} or (len(base) == 4 and base[:3] in ("COM", "LPT") and base[3] in "123456789"):
            raise DirectError("INVALID_RELATIVE_PATH")
        if part.casefold() in {".rian-direct-incomplete", ".ssh", ".aws", ".azure", ".kube", ".docker", ".git", "appdata", "credentials", "secrets"}:
            raise DirectError("SENSITIVE_PATH_DENIED")
        if part.lower().endswith((".pem", ".pfx", ".p12", ".key", ".kdbx", ".ost", ".pst", ".eml", ".msg")) or part.lower().startswith(".env"):
            raise DirectError("SENSITIVE_PATH_DENIED")
    return path


def scoped_path(root, relative, *, source=False):
    root = Path(root)
    if not root.is_absolute() or not root.is_dir() or root.is_symlink() or getattr(root, "is_junction", lambda: False)():
        raise DirectError("APPROVED_ROOT_NOT_DIRECTORY")
    root = root.resolve(strict=True)
    parts = safe_relative(relative).parts
    cursor = root
    for part in parts:
        cursor = cursor / part
        if cursor.is_symlink() or (hasattr(cursor, "is_junction") and cursor.is_junction()):
            raise DirectError("SYMLINK_NOT_ALLOWED")
    if source and not cursor.is_file():
        raise DirectError("SOURCE_FILE_INVALID")
    try:
        cursor.resolve(strict=source).relative_to(root)
    except (OSError, ValueError):
        raise DirectError("PATH_OUTSIDE_APPROVED_ROOT") from None
    return cursor


def file_sha(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def inspect_tree(source_root, relative_directory, *, max_files=10000):
    """Prepare a folder manifest for policy review; do not transmit file bytes."""
    directory = scoped_path(source_root, relative_directory)
    if not directory.is_dir():
        raise DirectError("SOURCE_DIRECTORY_INVALID")
    root = Path(source_root).resolve(strict=True)
    manifest = []
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(root).as_posix()
        scoped_path(root, relative, source=path.is_file())
        if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
            raise DirectError("SYMLINK_NOT_ALLOWED")
        if path.is_dir():
            continue
        if not path.is_file() or len(manifest) >= max_files:
            raise DirectError("SOURCE_TREE_INVALID")
        size = path.stat(follow_symlinks=False).st_size
        if size < 1 or size > MAX_FILE:
            raise DirectError("SOURCE_FILE_INVALID")
        manifest.append({"relative_path": relative, "size": size, "sha256": file_sha(path)})
    if not manifest:
        raise DirectError("SOURCE_TREE_EMPTY")
    return manifest


def inspect_release(root, folder, files, directories):
    """Inventory only the paths and content hashes released by the data owner locally."""
    approved = safe_relative(folder)
    if not isinstance(files, dict) or not isinstance(directories, list) or len(files) + len(directories) > 256:
        raise DirectError("RELEASE_SIZE_LIMIT")
    dirs = {approved}
    result = []
    for name in [*directories, *files]:
        rel = safe_relative(name)
        if rel != approved and approved not in rel.parents:
            raise DirectError("RELEASE_PATH_MISMATCH")
        path = scoped_path(root, name)
        if name in files:
            if not path.is_file() or not stat.S_ISREG(path.stat().st_mode):
                raise DirectError("SOURCE_FILE_INVALID")
            size = path.stat().st_size
            if size > MAX_FILE:
                raise DirectError("RELEASE_SIZE_LIMIT")
            digest = file_sha(path)
            if digest != files[name]:
                raise DirectError("RELEASE_HASH_MISMATCH")
            result.append(dict(path=name, type="file", size=size, sha256=digest))
        else:
            dirs.add(rel)
        dirs.update(p for p in rel.parents if p == approved or approved in p.parents)
        if len(dirs) + len(result) > 256:
            raise DirectError("RELEASE_SIZE_LIMIT")
    if sum(e["size"] for e in result) > MAX_FILE:
        raise DirectError("RELEASE_SIZE_LIMIT")
    for p in dirs:
        if not scoped_path(root, p.as_posix()).is_dir():
            raise DirectError("SOURCE_DIRECTORY_INVALID")
        result.append(dict(path=p.as_posix(), type="directory", size=0, sha256=hashlib.sha256(b"").hexdigest()))
    return sorted(result, key=lambda e:e["path"])


def signed_claims(public_key, token):
    try:
        if not isinstance(public_key, Ed25519PublicKey) or not isinstance(token, str) or len(token) > 16384:
            raise ValueError
        payload, signature = token.split(".")
        raw, sig = _unb64(payload), _unb64(signature)
        if _b64(raw) != payload or _b64(sig) != signature or len(sig) != 64:
            raise ValueError
        public_key.verify(sig, raw)
        claims = json.loads(raw)
        if not isinstance(claims, dict):
            raise ValueError
        return claims
    except (ValueError, UnicodeError, InvalidSignature):
        raise DirectError("GRANT_DENIED") from None


def verify_grant(public_key, token, target_device, root_id, peer_cert_sha, revoked):
    try:
        g = signed_claims(public_key, token)
        if set(g) - {"entry_type", "destination_path", "reuse_id", "reuse_path", "storage_role", "volume_id"} != {"id", "target_endpoint", "source_root_id", "source_device", "target_device", "root_id", "relative_path", "size", "sha256", "expires", "source_cert_sha256"}:
            raise ValueError
        entry = g.get("entry_type")
        if "entry_type" in g and entry not in ("file", "directory"):
            raise ValueError
        if (entry == "directory" or g["size"] == 0) and (not entry or g["size"] != 0 or g["sha256"] != hashlib.sha256(b"").hexdigest()):
            raise ValueError
        if "storage_role" in g or "volume_id" in g:
            if (entry is None or "destination_path" not in g or g.get("storage_role") not in ("CENTRAL","COMPUTE")
                    or not isinstance(g.get("volume_id"), str) or not g["volume_id"]):
                raise ValueError
        if "destination_path" in g:
            safe_relative(g["destination_path"])
            if entry is None:
                raise ValueError
        if "reuse_path" in g:
            if entry!="file" or "volume_id" not in g:
                raise ValueError
            safe_relative(g["reuse_path"])
        if "reuse_id" in g and (entry != "file" or str(UUID(g["reuse_id"])) != g["reuse_id"]):
            raise ValueError
        if str(UUID(g["id"])) != g["id"] or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", g["source_root_id"]):
            raise ValueError
        safe_relative(g["relative_path"])
        if g["target_device"] != target_device or g["root_id"] != root_id or g["source_cert_sha256"] != peer_cert_sha:
            raise ValueError
        if (not isinstance(g["source_device"], str) or not g["source_device"] or
                type(g["size"]) is not int or not 0 <= g["size"] <= MAX_FILE or
                type(g["expires"]) is not int or not time.time() < g["expires"] <= time.time() + 900):
            raise ValueError
        if not isinstance(g["sha256"], str) or len(g["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in g["sha256"]):
            raise ValueError
        if g["id"] in revoked:
            raise ValueError
        return g
    except (ValueError, KeyError, TypeError, UnicodeError, IndexError):
        raise DirectError("GRANT_DENIED") from None


class DirectReceiver(ThreadingHTTPServer):
    def __init__(self, address, *, tls_context, public_key, target_device, root_id, destination_root,
                 mount_anchor, grant_active=None, mount_verified=None, on_delivered=None,
                 allow_loopback=False,peer_active=None, storage_role="CENTRAL", volume_id=None):
        ip = ipaddress.ip_address(address[0])
        if ip not in TAILNET and not (allow_loopback and ip.is_loopback):
            raise DirectError("TAILNET_BIND_REQUIRED")
        if tls_context.verify_mode != ssl.CERT_REQUIRED:
            raise DirectError("MUTUAL_TLS_REQUIRED")
        if not isinstance(public_key, Ed25519PublicKey):
            raise DirectError("ED25519_PUBLIC_KEY_REQUIRED")
        if not allow_loopback and not callable(grant_active):
            raise DirectError("CONTROL_PLANE_CHECK_REQUIRED")
        if not allow_loopback and not callable(mount_verified):
            raise DirectError("EXTERNAL_MOUNT_ATTESTATION_REQUIRED")
        if not allow_loopback and not callable(on_delivered):
            raise DirectError("DELIVERY_AUDIT_REQUIRED")
        anchor = Path(mount_anchor).resolve(strict=True)
        root = Path(destination_root).resolve(strict=True)
        if not os.path.ismount(anchor) or not root.is_dir() or not root.is_relative_to(anchor) or root.stat().st_dev != anchor.stat().st_dev:
            raise DirectError("DESTINATION_MOUNT_REQUIRED")
        if storage_role not in ("CENTRAL","COMPUTE") or storage_role=="COMPUTE" and (not volume_id or root==anchor or not callable(mount_verified)):
            raise DirectError("APPROVED_PROJECT_ROOT_REQUIRED")
        self.storage_role, self.volume_id = storage_role, volume_id
        if not allow_loopback and storage_role=="CENTRAL" and anchor == Path(Path.home().anchor).resolve():
            raise DirectError("SYSTEM_VOLUME_DENIED")
        self.public_key, self.target_device, self.root_id = public_key, target_device, root_id
        self.root, self.anchor = root, anchor
        self.grant_active = grant_active
        self.mount_verified = mount_verified
        self.on_delivered = on_delivered
        self.peer_active = peer_active
        self.local_hashes = {}
        self.resume_scans = {}
        self.revoked = set()
        self.lock = threading.RLock()
        super().__init__(address, _Handler)
        self.socket = tls_context.wrap_socket(self.socket, server_side=True)

    def check_mount(self):
        # A detached /Volumes disk can leave a normal directory behind. Fail
        # before creating even an incomplete file on the underlying disk.
        if (not os.path.ismount(self.anchor) or self.root.is_symlink() or not self.root.is_dir() or
                self.root.stat().st_dev != self.anchor.stat().st_dev):
            raise DirectError("DESTINATION_MOUNT_LOST")
        if self.mount_verified is not None:
            try:
                if self.mount_verified(self.anchor) is not True:
                    raise DirectError("EXTERNAL_MOUNT_ATTESTATION_FAILED")
            except DirectError:
                raise
            except Exception:
                raise DirectError("EXTERNAL_MOUNT_ATTESTATION_FAILED") from None


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass  # Never log bearer grants or paths.

    def _reply(self, status, obj):
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _verify_window(self, g, token, path):
        # Keep each status call bounded so the sender can renew its grant or resume.
        state = path.stat()
        stamp = (str(path),state.st_dev,state.st_ino,state.st_size,state.st_mtime_ns,state.st_ctime_ns)
        key = g["id"]
        cache = self.server.local_hashes
        entry = cache.get(key)
        if entry is None or entry[0]!=stamp:
            if len(cache)>=64:
                cache.pop(next(iter(cache)))
            entry = (stamp,0,hashlib.sha256())
        _,offset,digest = entry
        with path.open("rb") as src:
            src.seek(offset)
            end = min(state.st_size,offset+LOCAL_VERIFY_WINDOW)
            while offset < end:
                self._still_authorized(g,token)
                block = src.read(min(CHUNK,end-offset))
                if not block:
                    cache.pop(key,None)
                    return "MISMATCH"
                digest.update(block)
                offset += len(block)
        if offset < state.st_size:
            cache[key]=(stamp,offset,digest)
            return "LOCAL_VERIFYING"
        cache.pop(key,None)
        after=path.stat()
        if (state.st_size!=g["size"] or after.st_size!=state.st_size or after.st_mtime_ns!=state.st_mtime_ns
                or after.st_ctime_ns!=state.st_ctime_ns or after.st_ino!=state.st_ino):
            return "MISMATCH"
        return "VERIFIED" if digest.hexdigest()==g["sha256"] else "MISMATCH"

    def _copy_verified_local(self, g, token, candidate, final, meta):
        # A received version must retain independent bytes when training resumes on its source.
        if not candidate.is_file() or candidate.stat().st_size!=g["size"]:
            return "MISSING"
        tmp = meta.with_suffix(".reuse")
        bad = meta.with_suffix(".reuse-rejected")
        for item in (tmp,bad):
            if item.is_symlink() or getattr(item,"is_junction",lambda:False)():
                raise DirectError("SYMLINK_NOT_ALLOWED")
        if bad.exists():
            return "MISMATCH"
        offset = tmp.stat().st_size if tmp.exists() else 0
        if offset>g["size"]:
            raise DirectError("RESUME_STATE_INVALID")
        if shutil.disk_usage(self.server.root).free < g["size"]-offset+CHUNK:
            raise DirectError("INSUFFICIENT_SPACE")
        # A crash leaves a prefix. The complete staged output is independently hashed before publication.
        if offset<g["size"] or not tmp.exists():
            with tmp.open("ab") as out,candidate.open("rb") as src:
                src.seek(offset)
                end=min(g["size"],offset+LOCAL_VERIFY_WINDOW)
                while offset<end:
                    self._still_authorized(g,token)
                    block=src.read(min(CHUNK,end-offset))
                    if not block:
                        break
                    out.write(block)
                    offset+=len(block)
                out.flush()
                os.fsync(out.fileno())
            if offset<end:
                self._still_authorized(g,token)
                bad.touch(exist_ok=True)
                tmp.unlink()
                return "MISMATCH"
            if offset<g["size"]:
                return "LOCAL_VERIFYING"
        status=self._verify_window(g,token,tmp)
        if status=="LOCAL_VERIFYING":
            return status
        self._still_authorized(g,token)
        if status=="VERIFIED":
            final.parent.mkdir(parents=True,exist_ok=True)
            try:
                os.link(tmp,final,follow_symlinks=False)
            except FileExistsError:
                pass
        else:
            bad.touch(exist_ok=True)
        tmp.unlink()
        return status

    def _confirm_delivery(self, grant):
        if self.server.on_delivered is None:
            return
        try:
            if self.server.on_delivered(grant["id"], grant["sha256"]) is not True:
                raise DirectError("CONTROL_PLANE_UNAVAILABLE")
        except DirectError:
            raise
        except Exception:
            raise DirectError("CONTROL_PLANE_UNAVAILABLE") from None

    def _paths(self, grant):
        final = scoped_path(self.server.root, grant.get("destination_path", grant["relative_path"]))
        partdir = self.server.root / ".rian-direct-incomplete"
        if partdir.is_symlink() or getattr(partdir,"is_junction",lambda:False)():
            raise DirectError("SYMLINK_NOT_ALLOWED")
        partdir.mkdir(mode=0o700, exist_ok=True)
        part, meta = partdir / (grant["id"] + ".part"), partdir / (grant["id"] + ".json")
        if any(p.is_symlink() or getattr(p,"is_junction",lambda:False)() for p in (part, meta, meta.with_suffix(".hashes"))):
            raise DirectError("SYMLINK_NOT_ALLOWED")
        return final, part, meta

    def _journal(self, grant, part, meta, *, verify_prefix=False):
        if not meta.exists():
            if part.exists():
                # No chunk was committed to the journal yet. Discard only
                # this transfer's incomplete bytes and restart at offset 0.
                with open(part, "r+b") as stream:
                    stream.truncate(0)
            return {"id": grant["id"], "sha256": grant["sha256"], "size": grant["size"], "next": 0}
        data = json.loads(meta.read_text("utf-8"))
        if any(data.get(k) != grant[k] for k in ("id", "sha256", "size")):
            raise DirectError("RESUME_SCOPE_MISMATCH")
        if type(data.get("next")) is not int or not 0 <= data["next"] <= (grant["size"] + CHUNK - 1) // CHUNK:
            raise DirectError("RESUME_STATE_INVALID")
        expected = min(data["next"] * CHUNK, grant["size"])
        if verify_prefix and data["next"]:
            valid = 0
            ledger = meta.with_suffix(".hashes")
            if part.is_file() and ledger.is_file():
                windowed = self.headers.get("X-RIAN-Verify-Windows") == "1"
                scan_key = grant["id"]
                scans = self.server.resume_scans
                if windowed:
                    def stamp(path):
                        st = path.stat()
                        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
                    identity = (stamp(part), stamp(ledger), data["next"])
                    previous = scans.pop(scan_key, None)
                    if previous and previous[0] == identity:
                        valid = previous[1]
                limit = min(data["next"], valid + max(1, LOCAL_VERIFY_WINDOW // CHUNK)) if windowed else data["next"]
                with part.open("rb") as payload, ledger.open("rb") as hashes:
                    payload.seek(valid * CHUNK)
                    hashes.seek(valid * 32)
                    while valid < limit:
                        length = min(CHUNK, grant["size"] - valid * CHUNK)
                        block = payload.read(length)
                        if len(block) != length or hashlib.sha256(block).digest() != hashes.read(32):
                            break
                        valid += 1
                if valid == limit and valid < data["next"]:
                    if len(scans) >= 64:
                        scans.pop(next(iter(scans)))
                    scans[scan_key] = (identity, valid)
                    return None
            if valid != data["next"]:
                expected = min(valid * CHUNK, grant["size"])
                if part.is_file():
                    with part.open("r+b") as payload:
                        payload.truncate(expected)
                data["next"] = valid
                self._save(meta, data)
        if (expected and not part.is_file()) or (part.is_file() and part.stat().st_size < expected):
            raise DirectError("RESUME_STATE_INVALID")
        # A crash may leave an unjournaled tail; only journaled bytes are trusted.
        if part.is_file() and part.stat().st_size > expected:
            with open(part, "r+b") as stream:
                stream.truncate(expected)
        return data

    def _save(self, meta, data):
        temp = meta.with_name(meta.name + "." + uuid4().hex + ".tmp")
        with open(temp, "x", encoding="utf-8") as stream:
            json.dump(data, stream, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, meta)

    def _receipt(self, grant, meta):
        if grant.get("entry_type") == "file" and "destination_path" in grant:
            self._save(meta.with_suffix(".receipt"), {"path":grant["destination_path"],"sha256":grant["sha256"]})

    def _still_authorized(self, grant, token):
        self.server.check_mount()
        if self.server.peer_active and not self.server.peer_active(self.connection.getpeercert(binary_form=True)):
            raise DirectError("PEER_CERTIFICATE_REVOKED")
        if time.time() >= grant["expires"] or grant["id"] in self.server.revoked:
            raise DirectError("GRANT_DENIED")
        if self.server.grant_active:
            digest = hashlib.sha256(token.encode("ascii")).hexdigest()
            try:
                active = self.server.grant_active(grant["id"], digest)
            except Exception:
                raise DirectError("CONTROL_PLANE_UNAVAILABLE") from None
            if active is not True:
                raise DirectError("GRANT_REVOKED")

    def _serve(self):
        try:
            pieces = self.path.split("/")
            if len(pieces) != 6 or pieces[:3] != ["", "direct", "v1"]:
                raise DirectError("INVALID_ROUTE")
            # /direct/v1/{id}/{operation}/{index}; status/commit use index 0.
            transfer_id, operation, index = pieces[3], pieces[4], pieces[5]
            if operation not in ("status", "chunk", "commit") or not index.isdecimal():
                raise DirectError("INVALID_ROUTE")
            peer = self.connection.getpeercert(binary_form=True)
            if not peer:
                raise DirectError("CLIENT_CERT_REQUIRED")
            token = self.headers.get("X-RIAN-Grant", "")
            g = verify_grant(self.server.public_key, token, self.server.target_device, self.server.root_id,
                             hashlib.sha256(peer).hexdigest(), self.server.revoked)
            if "storage_role" in g or self.server.storage_role=="COMPUTE":
                if g.get("storage_role")!=self.server.storage_role or g.get("volume_id")!=self.server.volume_id:
                    raise DirectError("GRANT_DENIED")
            if transfer_id != g["id"]:
                raise DirectError("GRANT_DENIED")
            with self.server.lock:
                self._still_authorized(g, token)
                final, part, meta = self._paths(g)
                if g.get("entry_type") == "directory":
                    if self.command != "GET" or operation != "status" or index != "0":
                        raise DirectError("INVALID_DIRECTORY_OPERATION")
                    final.mkdir(parents=True, exist_ok=True)
                    if not scoped_path(self.server.root,g.get("destination_path",g["relative_path"])).is_dir():
                        raise DirectError("DESTINATION_EXISTS")
                    self._confirm_delivery(g)
                    return self._reply(200, {"state": "ALREADY_PRESENT", "next": 0})
                if operation=="status" and self.command=="GET" and not final.exists() and "reuse_path" in g:
                    candidate=scoped_path(self.server.root,g["reuse_path"])
                    if self._copy_verified_local(g,token,candidate,final,meta)=="LOCAL_VERIFYING":
                        return self._reply(200,{"state":"LOCAL_VERIFYING"})
                if operation == "status" and self.command == "GET" and not final.exists() and "reuse_id" in g:
                    receipt = meta.with_name(g["reuse_id"]+".receipt")
                    if receipt.is_file() and not receipt.is_symlink():
                        prior = json.loads(receipt.read_text("utf-8"))
                        if prior.get("sha256") == g["sha256"]:
                            candidate = scoped_path(self.server.root,prior["path"])
                            if "storage_role" in g:
                                if self._copy_verified_local(g,token,candidate,final,meta)=="LOCAL_VERIFYING":
                                    return self._reply(200,{"state":"LOCAL_VERIFYING"})
                            elif candidate.is_file() and candidate.stat().st_size == g["size"] and file_sha(candidate) == g["sha256"]:
                                self._still_authorized(g, token)
                                final.parent.mkdir(parents=True, exist_ok=True)
                                try:
                                    os.link(candidate,final,follow_symlinks=False)
                                except FileExistsError:
                                    pass
                if final.exists():
                    verified=False
                    if final.is_file() and final.stat().st_size==g["size"]:
                        if "storage_role" in g:
                            state=self._verify_window(g,token,final)
                            if state=="LOCAL_VERIFYING":
                                return self._reply(200,{"state":state})
                            verified=state=="VERIFIED"
                        else:
                            verified=file_sha(final)==g["sha256"]
                    if verified:
                        self._still_authorized(g, token)
                        self._receipt(g, meta)
                        self._confirm_delivery(g)
                        return self._reply(200, {"state": "ALREADY_PRESENT", "next": (g["size"] + CHUNK - 1) // CHUNK})
                    raise DirectError("DESTINATION_EXISTS")
                if self.command == "GET" and operation == "status" and index == "0":
                    j = self._journal(g, part, meta, verify_prefix=True)
                    if j is None:
                        return self._reply(200, {"state": "LOCAL_VERIFYING"})
                    remaining = g["size"] - min(j["next"] * CHUNK, g["size"])
                    if shutil.disk_usage(self.server.root).free < remaining + CHUNK:
                        raise DirectError("INSUFFICIENT_SPACE")
                    return self._reply(200, {"state": "READY", "next": j["next"], "chunk_bytes": CHUNK})
                if self.command == "PUT" and operation == "chunk":
                    j = self._journal(g, part, meta)
                    n = int(index)
                    expected = min(CHUNK, g["size"] - n * CHUNK)
                    length = int(self.headers.get("Content-Length", "-1"))
                    if n != j["next"] or expected <= 0 or length != expected:
                        raise DirectError("CHUNK_POSITION_INVALID")
                    if shutil.disk_usage(self.server.root).free < expected + CHUNK:
                        raise DirectError("INSUFFICIENT_SPACE")
                    block = self.rfile.read(length)
                    if len(block) != length or hashlib.sha256(block).hexdigest() != self.headers.get("X-Chunk-SHA256"):
                        raise DirectError("CHUNK_HASH_MISMATCH")
                    self._still_authorized(g, token)
                    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
                    with os.fdopen(os.open(part, flags, 0o600), "ab") as stream:
                        stream.write(block)
                        stream.flush()
                        os.fsync(stream.fileno())
                    ledger = meta.with_suffix(".hashes")
                    with os.fdopen(os.open(ledger, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600), "r+b") as hashes:
                        hashes.seek(n * 32)
                        hashes.write(hashlib.sha256(block).digest())
                        hashes.flush()
                        os.fsync(hashes.fileno())
                    j["next"] += 1
                    self._save(meta, j)
                    return self._reply(200, {"state": "STORED", "next": j["next"]})
                if self.command == "POST" and operation == "commit" and index == "0":
                    j = self._journal(g, part, meta)
                    if g["size"] == 0 and not part.exists():
                        with part.open("xb"):
                            pass
                    if j["next"] != (g["size"] + CHUNK - 1) // CHUNK:
                        raise DirectError("FULL_FILE_HASH_MISMATCH")
                    if self.headers.get("X-RIAN-Verify-Windows") == "1":
                        verification = self._verify_window(g, token, part)
                        if verification == "LOCAL_VERIFYING":
                            return self._reply(200, {"state": verification})
                        verified = verification == "VERIFIED"
                    else:
                        verified = file_sha(part) == g["sha256"]
                    if not verified:
                        raise DirectError("FULL_FILE_HASH_MISMATCH")
                    self._still_authorized(g, token)
                    final.parent.mkdir(parents=True, exist_ok=True)
                    scoped_path(self.server.root, g.get("destination_path",g["relative_path"]))
                    # A hard link is an atomic exclusive commit on the same volume.
                    # It avoids copying tens of GB and never replaces an existing file.
                    try:
                        os.link(part, final, follow_symlinks=False)
                    except FileExistsError:
                        raise DirectError("DESTINATION_EXISTS") from None
                    part.unlink()
                    meta.unlink(missing_ok=True)
                    meta.with_suffix(".hashes").unlink(missing_ok=True)
                    self._receipt(g, meta)
                    self._confirm_delivery(g)
                    return self._reply(200, {"state": "DELIVERED", "sha256": g["sha256"]})
            raise DirectError("INVALID_ROUTE")
        except DirectError as exc:
            # A denied PUT may have an unread body; never parse it as another
            # request on this connection.
            self.close_connection = True
            self._reply(409 if str(exc) in {"DESTINATION_EXISTS", "CHUNK_POSITION_INVALID"} else 403, {"error": str(exc)})
        except (OSError, ValueError, json.JSONDecodeError):
            self.close_connection = True
            self._reply(500, {"error": "TRANSFER_IO_ERROR"})

    do_GET = do_PUT = do_POST = _serve


def send_file(*, public_key, address, tls_context, grant, source_root, relative_path, timeout=60,
              stop_after_chunks=None, progress=None, tailscale_binary=None,
              rate_limit_bps=None, telemetry=None, cancel_event=None,
              max_reconnects=3, retry_delay=1.0, delivery_receipt=None,
              peer_certificate=None, renew=None, bytes_per_second=0, peer_active=None, source_verified=None):
    """Bounded streaming; reconcile durable receiver position after a lost ACK.

    Reconnection never expands approval or retries an authorization/integrity
    denial. Lease renewal, when supplied by the existing control plane, must
    preserve all scope fields. Legacy progress callbacks remain supported. Telemetry is metadata
    only; ``sent_bytes`` includes retries and ``committed_bytes`` does not.
    """
    if (type(max_reconnects) is not int or not 0 <= max_reconnects <= 10 or
            not 0 <= retry_delay <= 30 or not 0 < timeout <= 60 or
            (rate_limit_bps is not None and (type(rate_limit_bps) is not int or rate_limit_bps <= 0))):
        raise DirectError("INVALID_TRANSFER_LIMITS")
    if tls_context.verify_mode != ssl.CERT_REQUIRED or not tls_context.check_hostname:
        raise DirectError("VERIFIED_PEER_TLS_REQUIRED")
    if type(bytes_per_second) is not int or bytes_per_second < 0:
        raise DirectError("INVALID_RATE_LIMIT")
    if bytes_per_second:
        rate_limit_bps = min(rate_limit_bps, bytes_per_second) if rate_limit_bps else bytes_per_second
    url = urlsplit(address)
    if url.scheme != "https" or not url.hostname or url.path or url.query or url.fragment or url.username:
        raise DirectError("HTTPS_PEER_REQUIRED")
    ip = ipaddress.ip_address(url.hostname)
    if ip not in TAILNET and not ip.is_loopback:
        raise DirectError("TAILNET_PEER_REQUIRED")
    if not ip.is_loopback and not peer_certificate:
        raise DirectError("PEER_CERTIFICATE_PIN_REQUIRED")
    raw = signed_claims(public_key, grant)
    if raw.get("target_endpoint") != address or raw.get("relative_path") != relative_path:
        raise DirectError("SOURCE_SCOPE_MISMATCH")
    path_kind = tailnet_preflight(address, tailscale_binary=tailscale_binary)
    started_at = time.monotonic()
    sent_bytes = committed_bytes = resumed_bytes = reconnects = 0
    last_path_check = started_at
    last_renew_check = float('-inf')

    def check_scope():
        nonlocal grant, raw, last_renew_check
        if cancel_event is not None and cancel_event.is_set():
            raise DirectError("TRANSFER_CANCELLED")
        if renew and time.time() + 60 >= raw["expires"] and time.monotonic() - last_renew_check >= 5:
            refreshed = renew(raw)
            new = signed_claims(public_key, refreshed)
            if ({k:v for k,v in new.items() if k != "expires"} != {k:v for k,v in raw.items() if k != "expires"} or
                    type(new.get("expires")) is not int or not time.time() < new["expires"] <= time.time() + 900):
                raise DirectError("RENEWAL_SCOPE_MISMATCH")
            grant, raw, last_renew_check = refreshed, new, time.monotonic()
        if time.time() >= raw["expires"]:
            raise DirectError("GRANT_EXPIRED")

    def wait_bounded(seconds):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            check_scope()
            time.sleep(max(0, min(0.1, until - time.monotonic())))
        check_scope()

    def report(state):
        if telemetry is None:
            return
        elapsed = time.monotonic() - started_at
        speed = max(0, committed_bytes - resumed_bytes) / elapsed if elapsed > 0 else 0
        telemetry({"state": state, "transport": path_kind, "size_bytes": raw["size"],
                   "committed_bytes": committed_bytes, "sent_bytes": sent_bytes,
                   "resumed_bytes": resumed_bytes, "reconnects": reconnects,
                   "elapsed_seconds": elapsed, "bytes_per_second": speed,
                   "eta_seconds": (raw["size"] - committed_bytes) / speed if speed else None})

    check_scope()
    directory = raw.get("entry_type") == "directory"
    path = scoped_path(source_root, relative_path, source=not directory)
    if directory and not path.is_dir():
        raise DirectError("SOURCE_DIRECTORY_INVALID")
    before = path.stat(follow_symlinks=False)
    if not directory and (not stat.S_ISREG(before.st_mode) or before.st_size != raw["size"] or file_sha(path) != raw["sha256"]):
        raise DirectError("SOURCE_HASH_MISMATCH")
    conn = None
    base = "/direct/v1/" + raw["id"]

    def call(method, route, data=None, digest=None):
        nonlocal conn, last_path_check
        check_scope()
        if source_verified:
            source_verified()
        if not ip.is_loopback and (conn is None or conn.sock is None or time.monotonic() - last_path_check >= 5):
            tailnet_preflight(address, tailscale_binary=tailscale_binary)
            last_path_check = time.monotonic()
        if conn is None:
            conn = http.client.HTTPSConnection(url.hostname, url.port, context=tls_context,
                                               timeout=min(timeout, max(0.1, raw["expires"] - time.time())))
        if conn.sock is None:
            conn.connect()
            if peer_certificate and hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() != peer_certificate:
                raise DirectError("PEER_CERTIFICATE_MISMATCH")
        if peer_active and not peer_active(conn.sock.getpeercert(binary_form=True)):
            raise DirectError("PEER_CERTIFICATE_REVOKED")
        headers = {"X-RIAN-Grant": grant, "X-RIAN-Verify-Windows": "1", "Content-Length": str(len(data) if data else 0)}
        if digest:
            headers["X-Chunk-SHA256"] = digest
        conn.request(method, base + route, body=data, headers=headers)
        reply = conn.getresponse()
        body = reply.read(4097)
        if len(body) > 4096:
            raise DirectError("INVALID_PEER_RESPONSE")
        try:
            obj = json.loads(body)
        except ValueError:
            raise DirectError("INVALID_PEER_RESPONSE") from None
        if not isinstance(obj, dict):
            raise DirectError("INVALID_PEER_RESPONSE")
        if reply.status != 200:
            raise DirectError(obj.get("error", "PEER_ERROR"))
        return obj

    def position(status):
        index = status.get("next")
        if (status.get("state") not in ("READY", "STORED", "ALREADY_PRESENT") or
                type(index) is not int or not 0 <= index <= (raw["size"] + CHUNK - 1) // CHUNK):
            raise DirectError("INVALID_PEER_POSITION")
        return index

    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        with nullcontext(None) if directory else os.fdopen(os.open(path, flags), "rb") as src:
            if src is not None:
                opened = os.fstat(src.fileno())
                if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                    raise DirectError("SOURCE_CHANGED")
            while True:
                try:
                    # Status can acknowledge a verified duplicate or an empty directory.
                    committing = True
                    status = call("GET", "/status/0")
                    while status.get("state") == "LOCAL_VERIFYING":
                        status = call("GET", "/status/0")
                    committing = False
                    index = position(status)
                    committed_bytes = min(index * CHUNK, raw["size"])
                    if reconnects == 0:
                        resumed_bytes = committed_bytes
                    if status["state"] == "ALREADY_PRESENT":
                        report("ALREADY_PRESENT")
                        return status
                    if directory:
                        raise DirectError("INVALID_DIRECTORY_ACK")
                    report("TRANSFERRING")
                    src.seek(index * CHUNK)
                    while index * CHUNK < raw["size"]:
                        check_scope()
                        if stop_after_chunks is not None and index >= stop_after_chunks:
                            report("INTERRUPTED")
                            return {"state": "INTERRUPTED", "next": index}
                        block = src.read(min(CHUNK, raw["size"] - index * CHUNK))
                        if len(block) != min(CHUNK, raw["size"] - index * CHUNK):
                            raise DirectError("SOURCE_CHANGED")
                        if rate_limit_bps:
                            # Count attempted payload too, including retries. One
                            # chunk is the largest burst; never buffer a whole file.
                            wait_bounded(max(0, (sent_bytes + len(block)) / rate_limit_bps -
                                             (time.monotonic() - started_at)))
                        started = time.perf_counter()
                        sent_bytes += len(block)
                        status = call("PUT", "/chunk/" + str(index), block, hashlib.sha256(block).hexdigest())
                        if position(status) != index + 1:
                            raise DirectError("INVALID_PEER_POSITION")
                        committed_bytes = min((index + 1) * CHUNK, raw["size"])
                        if progress is not None:
                            progress(index, len(block), time.perf_counter() - started)
                        index += 1
                        report("TRANSFERRING")
                    after = path.stat(follow_symlinks=False)
                    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                        raise DirectError("SOURCE_CHANGED")
                    report("VERIFYING")
                    committing = True
                    result = call("POST", "/commit/0")
                    while result.get("state") == "LOCAL_VERIFYING":
                        result = call("POST", "/commit/0")
                    if result.get("state") != "DELIVERED" or result.get("sha256") != raw["sha256"]:
                        raise DirectError("INVALID_DELIVERY_ACK")
                    report("DELIVERED")
                    return result
                except ssl.SSLCertVerificationError:
                    raise DirectError("PEER_CERTIFICATE_REJECTED") from None
                except (OSError, http.client.HTTPException):
                    if conn is not None:
                        conn.close()
                        conn = None
                    if committing and delivery_receipt is not None:
                        receipt = delivery_receipt()
                        if receipt.get("state") == "DELIVERED":
                            if (receipt.get("request_id") != raw["id"] or
                                    receipt.get("sha256") != raw["sha256"] or
                                    receipt.get("size_bytes") != raw["size"] or
                                    receipt.get("target_device") != raw["target_device"]):
                                raise DirectError("DELIVERY_RECEIPT_MISMATCH")
                            committed_bytes = raw["size"]
                            report("DELIVERED")
                            return {"state": "DELIVERED", "sha256": raw["sha256"],
                                    "confirmed_by": "CONTROL_PLANE_RECEIPT"}
                    check_scope()
                    if reconnects >= max_reconnects:
                        raise DirectError("RECONNECT_LIMIT_REACHED") from None
                    reconnects += 1
                    report("RECONNECTING")
                    wait_bounded(min(30, retry_delay * 2 ** (reconnects - 1)))
                    tailnet_preflight(address, tailscale_binary=tailscale_binary)
    finally:
        if conn is not None:
            conn.close()


def send_batch(*, public_key, address, tls_context, source_root, files, progress=None, tailscale_binary=None,
               rate_limit_bps=None, telemetry=None, cancel_event=None):
    """Send individually approved files; each grant binds its preserved path."""
    if not isinstance(files, list) or not files or len(files) > 10000:
        raise DirectError("INVALID_BATCH")
    paths = [item["relative_path"] for item in files]
    if len(set(paths)) != len(paths):
        raise DirectError("DUPLICATE_SOURCE_PATH")
    results = []
    overall = hashlib.sha256()
    for item in files:
        path = str(safe_relative(item["relative_path"]))
        result = send_file(public_key=public_key, address=address, tls_context=tls_context, grant=item["grant"],
                           source_root=source_root, relative_path=path, progress=progress,
                           tailscale_binary=tailscale_binary, rate_limit_bps=rate_limit_bps,
                           telemetry=telemetry, cancel_event=cancel_event)
        if result["state"] not in ("DELIVERED", "ALREADY_PRESENT"):
            return {"state": "PARTIAL", "files": results, "pending": path}
        digest = signed_claims(public_key, item["grant"])["sha256"]
        overall.update(path.encode("utf-8") + b"\0" + digest.encode("ascii") + b"\n")
        results.append({"relative_path": path, "state": result["state"], "sha256": digest})
    return {"state": "DELIVERED", "files": results, "manifest_sha256": overall.hexdigest()}
