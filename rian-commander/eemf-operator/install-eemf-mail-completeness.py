#!/usr/bin/env python3
"""Owner-approved, single-PC update of the EEMFO3L V2 mail agent files.

Downloads two files from one pinned commit, verifies both hashes, saves a local
rollback copy, and changes only this PC's V2 agent/config. No mailbox content,
credential value, existing grant, or other device is read or changed.
"""
import hashlib
import json
import os
import py_compile
import re
import subprocess
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEVICE = "DESKTOP-EEMFO3L"
TASK = "RIAN Commander V2 Agent"
COMMIT = "584afeb7708a729fae1714ea0e2ae38fd66f3a25"
FILES = {
    "rian-v2-agent.py": "8e44b4a0878d5b6aedd7413a138285f45728e2589b900c780db12e438ece513f",
    "rian_mail_index.py": "0da48d05b2ae3de3ffcb50e84f5d27d4786cba52ca7591737d35ed46ecac00f3",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def task_action(verb):
    command = f"{verb}-ScheduledTask -TaskName '{TASK}' -ErrorAction Stop"
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)


def atomic_replace(path, data):
    fd, temp = tempfile.mkstemp(prefix="." + path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def main():
    if os.environ.get("COMPUTERNAME", "").upper() != DEVICE:
        raise RuntimeError("WRONG_DEVICE")
    base = Path(os.environ["LOCALAPPDATA"]) / "RIAN-Commander-V2"
    agent_dir, config_path = base / "agent", base / "agent.json"
    if not base.is_dir() or not agent_dir.is_dir() or not config_path.is_file():
        raise RuntimeError("V2_INSTALL_NOT_FOUND")
    config_bytes = config_path.read_bytes()
    config = json.loads(config_bytes)
    mail = config.get("mail") or {}
    if config.get("device_id", "").upper() != DEVICE or mail.get("source", {}).get("type") != "outlook_bridge_v1" or not re.fullmatch(
            r"[a-f0-9]{64}", str(mail.get("account_fingerprint", ""))):
        raise RuntimeError("V2_ACCOUNT_OR_SOURCE_MISMATCH")
    old_files = {name: (agent_dir / name).read_bytes() for name in FILES}
    if not set(("mail.sync", "mail.search", "mail.read", "mail.status")) <= set(config.get("allowed_kinds", [])):
        raise RuntimeError("V2_MAIL_ALLOWLIST_MISMATCH")
    downloaded = {}
    for name, expected in FILES.items():
        url = ("https://raw.githubusercontent.com/youthofdnation/AI-Lab/" + COMMIT +
               "/rian-commander/eemf-operator/" + name)
        with urllib.request.urlopen(url, timeout=20) as response:
            content = response.read(256 * 1024 + 1)
        if len(content) > 256 * 1024 or sha(content) != expected:
            raise RuntimeError("PINNED_SOURCE_HASH_MISMATCH:" + name)
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp) / name
            candidate.write_bytes(content)
            py_compile.compile(str(candidate), doraise=True)
        downloaded[name] = content
    new_config = dict(config)
    new_mail = dict(mail)
    new_mail["allow_full_archive"] = True
    new_config["mail"] = new_mail
    new_config["allowed_kinds"] = list(dict.fromkeys([*config["allowed_kinds"], "mail.attachment.open"]))
    new_config_bytes = json.dumps(new_config, ensure_ascii=False, indent=2).encode("utf-8")
    backup = base / "backups" / ("20261203-mail-completeness-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    backup.mkdir(parents=True, exist_ok=False)
    for name, data in old_files.items():
        (backup / name).write_bytes(data)
    (backup / "agent.json").write_bytes(config_bytes)
    task_action("Stop")
    try:
        for name, data in downloaded.items():
            atomic_replace(agent_dir / name, data)
        atomic_replace(config_path, new_config_bytes)
        task_action("Start")
    except BaseException:
        for name, data in old_files.items():
            atomic_replace(agent_dir / name, data)
        atomic_replace(config_path, config_bytes)
        task_action("Start")
        raise
    print(json.dumps({"device": DEVICE, "result": "INSTALLED", "module_sha256": FILES,
                      "backup": str(backup), "full_archive_pc_flag": True,
                      "attachment_kind_added": True, "mailbox_modified": False}))


if __name__ == "__main__":
    main()
