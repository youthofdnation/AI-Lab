#!/usr/bin/env python3
"""
RIAN Commander V2 — Local PC Defense-in-Depth Runner for:
  - exec.command  (argv array, shell=False, allowlisted executable & cwd)
  - file.write    (atomic write inside allowed_paths, backup on overwrite, SHA-256 verify)
  - app.launch    (allowlisted program, shell=False, optional wait)
  - web.site      (origin-pinned IPC dispatch to Chrome extension via Native Messaging;
                   never extracts browser cookies, passwords, or auth tokens)
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from urllib.parse import urlparse

MAX_FILE_BYTES = 64 * 1024
MAX_ATTACH_BYTES = 5 * 1024 * 1024
MAX_STDOUT_CHARS = 24000
MAX_STDERR_CHARS = 12000

SHELL_INTERPRETER_BLOCK = {
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "bash", "sh", "zsh", "wscript", "wscript.exe", "cscript", "cscript.exe",
    "mshta", "mshta.exe", "rundll32", "rundll32.exe", "reg", "reg.exe",
    "regedit", "regedit.exe", "schtasks", "schtasks.exe", "sc", "sc.exe",
}

SENSITIVE_PATH_RE = [
    re.compile(r"(?:^|[\\/])\.ssh(?:[\\/]|$)", re.I),
    re.compile(r"(?:^|[\\/])\.gnupg(?:[\\/]|$)", re.I),
    re.compile(r"(?:^|[\\/])\.aws(?:[\\/]|$)", re.I),
    re.compile(r"(?:^|[\\/])\.rian(?:[\\/]|$)", re.I),
    re.compile(r"(?:^|[\\/])\.railway(?:[\\/]|$)", re.I),
    re.compile(r"google[\\/]chrome[\\/]user data", re.I),
    re.compile(r"microsoft[\\/]edge[\\/]user data", re.I),
    re.compile(r"^c:[\\/]windows(?:[\\/]|$)", re.I),
    re.compile(r"^c:[\\/]program files(?: \(x86\))?(?:[\\/]|$)", re.I),
    re.compile(r"^/(?:etc|proc|sys|dev|boot|root)(?:/|$)", re.I),
    re.compile(r"(?:^|[\\/])(?:cookies|login data|web data|local state|id_rsa|id_ed25519|\.env(?:\.[^\\/]+)?)$", re.I),
]

FORBIDDEN_WEB_PATH_RE = [
    re.compile(r"/mail/(?:send|manual)\b", re.I),
    re.compile(r"/inspection/(?:sign|inspector-sign|invite|reporter-invite|external-signed-copy|reopen)\b", re.I),
    re.compile(r"/inspection-(?:reporter-)?sign\b", re.I),
    re.compile(r"/auth/(?:change-password|recover|register)\b", re.I),
    re.compile(r"/delete\b", re.I),
]

FORBIDDEN_STATUS = {"completed", "closed", "deleted", "signed"}
ALLOWED_WEB_ACTIONS = {"open", "list", "read", "inspect_form", "fill_draft", "preview", "submit", "verify"}
READONLY_WEB_ACTIONS = {"open", "list", "read", "inspect_form", "preview", "verify"}


class RemoteExecError(Exception):
    pass


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _resolve_checked_path(raw: str, allowed_paths: list[str], *, must_exist: bool = False) -> Path:
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw or ".." in Path(raw).parts:
        raise RemoteExecError("PATH_TRAVERSAL_DENIED")
    p = Path(raw)
    if not p.is_absolute():
        raise RemoteExecError("ABSOLUTE_PATH_REQUIRED")
    resolved = p.resolve(strict=must_exist)
    norm_str = str(resolved)
    for pat in SENSITIVE_PATH_RE:
        if pat.search(norm_str):
            raise RemoteExecError("SENSITIVE_PATH_DENIED")
    if not allowed_paths:
        raise RemoteExecError("LOCAL_ALLOWED_PATHS_NOT_CONFIGURED")
    ok = False
    for root_raw in allowed_paths:
        try:
            root = Path(root_raw).resolve(strict=False)
            if resolved == root or resolved.is_relative_to(root):
                ok = True
                break
        except Exception:
            continue
    if not ok:
        raise RemoteExecError("PATH_OUTSIDE_LOCAL_ALLOWLIST")
    return resolved


def _check_executable(exe_token: str, allowed_programs: list[str]) -> str:
    if not isinstance(exe_token, str) or not exe_token.strip():
        raise RemoteExecError("INVALID_PROGRAM")
    base = Path(exe_token).name.lower()
    stem = base[:-4] if base.endswith(".exe") else base
    if base in SHELL_INTERPRETER_BLOCK or stem in SHELL_INTERPRETER_BLOCK:
        raise RemoteExecError("SHELL_INTERPRETER_BLOCKED")
    allow_set = set()
    for p in (allowed_programs or []):
        bn = Path(str(p)).name.lower()
        allow_set.add(bn)
        allow_set.add(bn[:-4] if bn.endswith(".exe") else bn)
    if not allow_set or (base not in allow_set and stem not in allow_set):
        raise RemoteExecError("PROGRAM_NOT_IN_LOCAL_ALLOWLIST")
    found = shutil.which(exe_token) or shutil.which(base)
    if not found:
        raise RemoteExecError("EXECUTABLE_NOT_FOUND")
    return found


def _check_no_forbidden_payload(obj, depth=0):
    if depth > 10:
        raise RemoteExecError("WEB_PAYLOAD_TOO_DEEP")
    if isinstance(obj, list):
        for x in obj:
            _check_no_forbidden_payload(x, depth + 1)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            lk = str(k).lower()
            if lk == "method" and isinstance(v, str) and v.upper() == "DELETE":
                raise RemoteExecError("WEB_FORBIDDEN_DELETE")
            if lk == "status" and isinstance(v, str) and v.lower() in FORBIDDEN_STATUS:
                raise RemoteExecError("WEB_FORBIDDEN_STATUS_TRANSITION")
            if re.fullmatch(r"(?:signature|customer_?sign|inspector_?sign|send_?mail|delete_?report)", lk) and v:
                raise RemoteExecError("WEB_FORBIDDEN_ACTION")
            _check_no_forbidden_payload(v, depth + 1)


def _check_origin(origin: str, allowed_origins: list[str]) -> str:
    if not isinstance(origin, str) or not origin.strip():
        raise RemoteExecError("INVALID_ORIGIN")
    u = urlparse(origin)
    if u.scheme not in ("https", "http") or not u.netloc or u.path not in ("", "/") or u.query or u.fragment:
        raise RemoteExecError("INVALID_ORIGIN")
    if u.scheme == "http" and u.hostname not in ("127.0.0.1", "localhost"):
        raise RemoteExecError("HTTPS_ORIGIN_REQUIRED")
    canonical = f"{u.scheme}://{u.netloc}"
    if canonical not in set(allowed_origins or []):
        raise RemoteExecError("ORIGIN_OUTSIDE_LOCAL_ALLOWLIST")
    return canonical


def validate_remote_exec_local(kind: str, params: dict, cfg: dict) -> None:
    rcfg = cfg.get("remote_exec") or {}
    allowed_paths = rcfg.get("allowed_paths") or []
    allowed_programs = rcfg.get("allowed_programs") or []
    allowed_origins = rcfg.get("allowed_origins") or []

    if kind == "exec.command":
        argv = params.get("argv")
        if not isinstance(argv, list) or not (1 <= len(argv) <= 25) or not all(isinstance(a, str) and a for a in argv):
            raise RemoteExecError("INVALID_ARGV")
        _check_executable(argv[0], allowed_programs)
        _resolve_checked_path(params.get("cwd", ""), allowed_paths, must_exist=True)
    elif kind == "file.write":
        content = params.get("content")
        if not isinstance(content, str) or "\x00" in content or len(content.encode("utf-8")) > MAX_FILE_BYTES:
            raise RemoteExecError("INVALID_CONTENT")
        _resolve_checked_path(params.get("path", ""), allowed_paths, must_exist=False)
    elif kind == "app.launch":
        _check_executable(params.get("program", ""), allowed_programs)
        if params.get("cwd"):
            _resolve_checked_path(params["cwd"], allowed_paths, must_exist=True)
    elif kind == "web.site":
        _check_origin(params.get("origin", ""), allowed_origins)
        action = params.get("action")
        if action not in ALLOWED_WEB_ACTIONS:
            raise RemoteExecError("WEB_ACTION_NOT_ALLOWED")
        path = params.get("path") or "/"
        if not isinstance(path, str) or not path.startswith("/") or ".." in path:
            raise RemoteExecError("INVALID_WEB_PATH")
        for pat in FORBIDDEN_WEB_PATH_RE:
            if pat.search(path):
                raise RemoteExecError("WEB_FORBIDDEN_PATH")
        if params.get("payload") is not None:
            _check_no_forbidden_payload(params["payload"])
            if isinstance(params["payload"], dict) and params["payload"].get("uploadViaApi") is True and action != "submit":
                raise RemoteExecError("WEB_UPLOAD_NOT_ALLOWED_IN_ACTION")
        att_paths = params.get("attachmentPaths") or []
        if att_paths and action in READONLY_WEB_ACTIONS:
            raise RemoteExecError("WEB_READONLY_ATTACHMENTS_FORBIDDEN")
        for ap in att_paths:
            fp = _resolve_checked_path(ap, allowed_paths, must_exist=True)
            if not fp.is_file() or fp.stat().st_size > MAX_ATTACH_BYTES:
                raise RemoteExecError("INVALID_ATTACHMENT")
    else:
        raise RemoteExecError("UNKNOWN_REMOTE_EXEC_KIND")


def run_exec_command(params: dict, cfg: dict, *, progress, should_cancel) -> dict:
    rcfg = cfg.get("remote_exec") or {}
    argv = list(params["argv"])
    exe = _check_executable(argv[0], rcfg.get("allowed_programs") or [])
    cwd = _resolve_checked_path(params["cwd"], rcfg.get("allowed_paths") or [], must_exist=True)
    timeout = min(int(params.get("timeoutSeconds", 60)), 300)
    progress(stage="starting", percent=10)
    t0 = time.monotonic()
    proc = subprocess.Popen(
        [exe, *argv[1:]],
        cwd=str(cwd),
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    progress(stage="running", percent=40)
    while proc.poll() is None:
        if should_cancel() or (time.monotonic() - t0) >= timeout:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            raise RemoteExecError("EXEC_CANCELLED_OR_TIMEOUT")
        time.sleep(0.2)
    out, err = proc.communicate(timeout=2)
    duration_ms = int((time.monotonic() - t0) * 1000)
    progress(stage="finished", percent=100)
    return {
        "ok": proc.returncode == 0,
        "kind": "exec.command",
        "exit_code": proc.returncode,
        "cwd": str(cwd),
        "argv": argv,
        "duration_ms": duration_ms,
        "stdout": out[:MAX_STDOUT_CHARS],
        "stderr": err[:MAX_STDERR_CHARS],
        "stdout_truncated": len(out) > MAX_STDOUT_CHARS,
        "stderr_truncated": len(err) > MAX_STDERR_CHARS,
    }


def run_file_write(params: dict, cfg: dict, *, progress) -> dict:
    rcfg = cfg.get("remote_exec") or {}
    target = _resolve_checked_path(params["path"], rcfg.get("allowed_paths") or [], must_exist=False)
    content = params["content"]
    raw_bytes = content.encode("utf-8")
    if len(raw_bytes) > MAX_FILE_BYTES:
        raise RemoteExecError("CONTENT_TOO_LARGE")
    overwrite = bool(params.get("overwrite", False))
    create_parents = bool(params.get("createParents", False))
    expected_sha = params.get("expectedSha256")

    if not target.parent.exists():
        if not create_parents:
            raise RemoteExecError("PARENT_DIR_MISSING")
        target.parent.mkdir(parents=True, exist_ok=True)
    _resolve_checked_path(str(target), rcfg.get("allowed_paths") or [], must_exist=False)

    backup_path = None
    if target.exists():
        if not overwrite:
            raise RemoteExecError("FILE_EXISTS_OVERWRITE_DENIED")
        old_bytes = target.read_bytes()
        if expected_sha and _sha256_bytes(old_bytes) != expected_sha.lower():
            raise RemoteExecError("EXPECTED_SHA256_MISMATCH")
        backup_path = str(target) + f".rian-bak-{int(time.time())}"
        Path(backup_path).write_bytes(old_bytes)

    progress(stage="writing", percent=50)
    tmp = target.with_name(target.name + f".tmp-{os.getpid()}-{int(time.time() * 1000)}")
    try:
        tmp.write_bytes(raw_bytes)
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass

    verified_bytes = target.read_bytes()
    actual_sha = _sha256_bytes(verified_bytes)
    expected_new_sha = _sha256_bytes(raw_bytes)
    if actual_sha != expected_new_sha:
        raise RemoteExecError("WRITE_VERIFICATION_MISMATCH")
    progress(stage="verified", percent=100)
    return {
        "ok": True,
        "kind": "file.write",
        "path": str(target),
        "bytes": len(verified_bytes),
        "sha256": actual_sha,
        "verified": True,
        "backup_path": backup_path,
    }


def run_app_launch(params: dict, cfg: dict, *, progress, should_cancel) -> dict:
    rcfg = cfg.get("remote_exec") or {}
    exe = _check_executable(params["program"], rcfg.get("allowed_programs") or [])
    args = list(params.get("args") or [])
    cwd = _resolve_checked_path(params["cwd"], rcfg.get("allowed_paths") or [], must_exist=True) if params.get("cwd") else None
    wait = bool(params.get("wait", True))
    timeout = min(int(params.get("timeoutSeconds", 60)), 300)
    progress(stage="launching", percent=20)
    t0 = time.monotonic()
    if not wait:
        proc = subprocess.Popen(
            [exe, *args],
            cwd=str(cwd) if cwd else None,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=(os.name != "nt"),
        )
        progress(stage="launched", percent=100)
        return {
            "ok": True,
            "kind": "app.launch",
            "program": params["program"],
            "pid": proc.pid,
            "detached": True,
        }
    proc = subprocess.Popen(
        [exe, *args],
        cwd=str(cwd) if cwd else None,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    while proc.poll() is None:
        if should_cancel() or (time.monotonic() - t0) >= timeout:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            raise RemoteExecError("LAUNCH_CANCELLED_OR_TIMEOUT")
        time.sleep(0.2)
    out, err = proc.communicate(timeout=2)
    progress(stage="finished", percent=100)
    return {
        "ok": proc.returncode == 0,
        "kind": "app.launch",
        "program": params["program"],
        "exit_code": proc.returncode,
        "stdout": out[:MAX_STDOUT_CHARS],
        "stderr": err[:MAX_STDERR_CHARS],
    }


def run_web_site(job_id: str, params: dict, cfg: dict, *, progress, should_cancel) -> dict:
    """
    Dispatches an approved business-website action to the local Chrome extension
    (RIAN BizWeb V2) via owner-only local IPC directory polled by Native Messaging host.
    No cookies or auth tokens ever leave Chrome.
    """
    rcfg = cfg.get("remote_exec") or {}
    origin = _check_origin(params["origin"], rcfg.get("allowed_origins") or [])
    validate_remote_exec_local("web.site", params, cfg)

    ipc_dir_raw = rcfg.get("bizweb_ipc_dir")
    if not ipc_dir_raw:
        raise RemoteExecError("BIZWEB_IPC_DIR_NOT_CONFIGURED")
    ipc_dir = Path(ipc_dir_raw)
    ipc_dir.mkdir(parents=True, exist_ok=True)

    attachments = []
    for ap in (params.get("attachmentPaths") or []):
        fp = _resolve_checked_path(ap, rcfg.get("allowed_paths") or [], must_exist=True)
        raw = fp.read_bytes()
        attachments.append({
            "filename": fp.name,
            "size": len(raw),
            "sha256": _sha256_bytes(raw),
            "base64": base64.b64encode(raw).decode("ascii"),
        })

    req_file = ipc_dir / f"req-{job_id}.json"
    res_file = ipc_dir / f"res-{job_id}.json"
    req_payload = {
        "job_id": job_id,
        "origin": origin,
        "action": params["action"],
        "path": params.get("path") or "/",
        "query": params.get("query") or {},
        "payload": params.get("payload"),
        "preview_plan_hash": params.get("previewPlanHash"),
        "attachments": attachments,
        "allow_upload": bool(attachments and params["action"] == "submit"),
        "purpose": params.get("purpose", ""),
        "created_at": int(time.time()),
    }
    tmp_req = ipc_dir / f".req-{job_id}.tmp"
    tmp_req.write_text(json.dumps(req_payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp_req, req_file)
    progress(stage="waiting_chrome", percent=25)

    timeout = min(int(rcfg.get("bizweb_timeout_seconds", 120)), 180)
    t0 = time.monotonic()
    try:
        while (time.monotonic() - t0) < timeout:
            if should_cancel():
                raise RemoteExecError("WEB_SITE_CANCELLED")
            if res_file.exists():
                raw_res = res_file.read_text(encoding="utf-8")
                data = json.loads(raw_res)
                progress(stage="completed", percent=100)
                return {
                    "ok": bool(data.get("ok")),
                    "kind": "web.site",
                    "origin": origin,
                    "action": params["action"],
                    "path": params.get("path") or "/",
                    "browser_verified": bool(data.get("browser_verified", False)),
                    "verification_status": data.get("verification_status"),
                    "result": data.get("result"),
                    "error": data.get("error"),
                }
            time.sleep(0.25)
        raise RemoteExecError("BIZWEB_CHROME_EXTENSION_OFFLINE_OR_TIMEOUT")
    finally:
        for f in (req_file, res_file, tmp_req):
            if f.exists():
                try:
                    f.unlink()
                except OSError:
                    pass
